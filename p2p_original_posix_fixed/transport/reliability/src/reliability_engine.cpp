#include "reliability_engine.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdio>

namespace p2p {

// ============================================================================ small helpers
std::string PeerIdentity::toString() const {
    char buf[40];
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u:%u", (ip >> 24) & 0xFF, (ip >> 16) & 0xFF, (ip >> 8) & 0xFF,
                  ip & 0xFF, static_cast<unsigned>(port));
    return std::string(buf);
}

const char* sendStatusName(SendStatus status) {
    switch (status) {
        case SendStatus::OK: return "OK";
        case SendStatus::TEMPORARY_FAILURE: return "TEMPORARY_FAILURE";
        case SendStatus::PERMANENT_FAILURE: return "PERMANENT_FAILURE";
    }
    return "?";
}

SendStatus sendStatusFromErrno(int error_number) {
    switch (error_number) {
        // Programming/configuration errors: retrying the same call can never succeed.
        case EBADF: case ENOTSOCK: case EINVAL: case EFAULT: case EAFNOSUPPORT: case EDESTADDRREQ:
        case EMSGSIZE: case EACCES: case EPERM:
            return SendStatus::PERMANENT_FAILURE;
        // Everything else (EAGAIN, ENOBUFS, ENOMEM, EINTR, ENETDOWN, ENETUNREACH, EHOSTUNREACH, ...)
        // may disappear by itself: retry a bounded number of times.
        default:
            return SendStatus::TEMPORARY_FAILURE;
    }
}

const char* errorCodeName(ErrorCode code) {
    switch (code) {
        case ErrorCode::MALFORMED_PACKET: return "MALFORMED_PACKET";
        case ErrorCode::UNKNOWN_PEER: return "UNKNOWN_PEER";
        case ErrorCode::INVALID_ACK: return "INVALID_ACK";
        case ErrorCode::TOO_MANY_STREAMS: return "TOO_MANY_STREAMS";
        case ErrorCode::PEER_UNREACHABLE: return "PEER_UNREACHABLE";
        case ErrorCode::DELIVERY_FAILED: return "DELIVERY_FAILED";
        case ErrorCode::LOCAL_SEND_FAILURE: return "LOCAL_SEND_FAILURE";
        case ErrorCode::SESSION_MISMATCH: return "SESSION_MISMATCH";
        case ErrorCode::AUTH_FAILED: return "AUTH_FAILED";
    }
    return "?";
}

const char* sendResultName(SendResult result) {
    switch (result) {
        case SendResult::OK: return "OK";
        case SendResult::UNKNOWN_PEER: return "UNKNOWN_PEER";
        case SendResult::PEER_UNREACHABLE: return "PEER_UNREACHABLE";
        case SendResult::STREAM_CLOSED: return "STREAM_CLOSED";
        case SendResult::INVALID_ARGUMENT: return "INVALID_ARGUMENT";
        case SendResult::PAYLOAD_TOO_LARGE: return "PAYLOAD_TOO_LARGE";
        case SendResult::BACKLOG_FULL: return "BACKLOG_FULL";
        case SendResult::TOO_MANY_STREAMS: return "TOO_MANY_STREAMS";
        case SendResult::ENGINE_STOPPED: return "ENGINE_STOPPED";
        case SendResult::LOCAL_SEND_ERROR: return "LOCAL_SEND_ERROR";
    }
    return "?";
}

namespace {

constexpr uint32_t MAX_ACK_EVERY_N = WINDOW_SIZE / 2;       // waiting for more would stall a 32-packet window
constexpr uint32_t MISMATCH_REPORT_THRESHOLD = 8;           // unfitting packets in a row before SESSION_MISMATCH

EngineConfig sanitize(EngineConfig c) {
    c.max_in_flight = std::min<uint32_t>(WINDOW_SIZE, std::max<uint32_t>(1, c.max_in_flight));
    c.max_payload_size = std::min<size_t>(MAX_PAYLOAD_SIZE, std::max<size_t>(1, c.max_payload_size));
    if (c.max_backlog_per_stream < 1) c.max_backlog_per_stream = 1;
    if (c.max_streams_per_peer < 1) c.max_streams_per_peer = 1;
    if (c.max_retransmissions < 1) c.max_retransmissions = 1;
    c.ack_every_n_packets = std::min<uint32_t>(MAX_ACK_EVERY_N, std::max<uint32_t>(1, c.ack_every_n_packets));
    if (!(c.max_ack_delay_ms >= 0.0)) c.max_ack_delay_ms = 0.0;
    if (!(c.send_retry_delay_ms >= 0.0)) c.send_retry_delay_ms = 0.0;
    if (c.max_consecutive_send_failures < 1) c.max_consecutive_send_failures = 1;
    return c;
}

Clock::duration msToDuration(double ms) {
    return std::chrono::duration_cast<Clock::duration>(std::chrono::duration<double, std::milli>(ms));
}

} // namespace

// ============================================================================ construction
ReliabilityEngine::ReliabilityEngine(const EngineConfig& config, SendCallback send_callback,
                                     DeliverCallback deliver_callback, ErrorCallback error_callback, PrivateTag)
    : config_(sanitize(config)),
      send_callback_(std::move(send_callback)),
      deliver_callback_(std::move(deliver_callback)),
      error_callback_(std::move(error_callback)) {
    if (authEnabled()) control_key_ = deriveControlKey(config_.group_key);
}

ReliabilityEngine::~ReliabilityEngine() { stop(); }

void ReliabilityEngine::stop() {
    std::lock_guard<std::mutex> lock(mutex_);
    stopped_ = true;
    peers_.clear();
    peers_with_send_failures_ = 0;
}

// Callbacks run here, outside the lock: a callback may call sendReliable() / removePeer() again
// without deadlocking, and a slow application callback never blocks the timers.
// The SendCallback's answer is fed back into the engine (applySendOutcomes) so that a local sendto()
// failure is handled as a LOCAL problem and not mistaken for packet loss in the network.
SendStatus ReliabilityEngine::flush(Outbox& out) {
    SendStatus worst = SendStatus::OK;
    std::vector<SendStatus> statuses;
    statuses.reserve(out.sends.size());
    bool any_failure = false;
    for (const Outbox::Send& s : out.sends) {
        SendStatus status = send_callback_ ? send_callback_(s.peer, s.datagram) : SendStatus::OK;
        statuses.push_back(status);
        if (status != SendStatus::OK) {
            any_failure = true;
            if (worst == SendStatus::OK || status == SendStatus::PERMANENT_FAILURE) worst = status;
        }
    }

    Outbox followup;
    followup.now = out.now;
    // Take the lock again only if something failed now, or some peer is still in a failure streak
    // (a success must clear the streak). In the normal all-OK case flush() never locks.
    if (any_failure || peers_with_send_failures_.load() > 0) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!stopped_) applySendOutcomes(out, statuses, followup);
    }

    if (deliver_callback_) {
        for (const Outbox::Delivery& d : out.deliveries) deliver_callback_(d.peer, d.packet, d.reliable);
    }
    if (error_callback_) {
        for (const Outbox::Error& e : out.errors) error_callback_(e.peer, e.stream_id, e.code, e.message);
        for (const Outbox::Error& e : followup.errors) error_callback_(e.peer, e.stream_id, e.code, e.message);
    }
    return worst;
}

// ============================================================================ membership notifications
void ReliabilityEngine::refreshKeys(PeerState& ps) {
    if (!authEnabled()) { ps.send_key.clear(); ps.recv_key.clear(); return; }
    // One key per direction and per session pair: authentic packets of an OLD session never verify.
    ps.send_key = deriveSessionKey(config_.group_key, ps.local_session, ps.incarnation);
    ps.recv_key = deriveSessionKey(config_.group_key, ps.incarnation, ps.local_session);
}

bool ReliabilityEngine::registerPeer(const PeerIdentity& peer, uint32_t incarnation,uint32_t local_session) {
    if(!local_session)local_session=config_.local_incarnation;
    std::lock_guard<std::mutex> lock(mutex_);
    if (stopped_) return false;
    auto it = peers_.find(peer);
    if (it == peers_.end()) {
        PeerState state(config_.rtt);
        state.incarnation = incarnation;state.local_session=local_session;
        refreshKeys(state);
        peers_.emplace(peer, std::move(state));
        return true;
    }
    if (it->second.incarnation == incarnation&&it->second.local_session==local_session) return false;     // duplicate registration: keep state
    resetSessionLocked(it->second, incarnation,local_session);                 // peer restarted: old state is garbage
    return true;
}

void ReliabilityEngine::removePeer(const PeerIdentity& peer) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = peers_.find(peer);
    if (it == peers_.end()) return;
    if (it->second.consecutive_send_failures > 0) peers_with_send_failures_--;
    peers_.erase(it);    // streams, rings, timers all disappear together (timers are polled, not scheduled)
}

bool ReliabilityEngine::resetPeerSession(const PeerIdentity& peer, uint32_t incarnation,uint32_t local_session) {
    if(!local_session)local_session=config_.local_incarnation;
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = peers_.find(peer);
    if (stopped_ || it == peers_.end()) return false;
    resetSessionLocked(it->second, incarnation,local_session);
    return true;
}

void ReliabilityEngine::resetSessionLocked(PeerState& ps, uint32_t incarnation,uint32_t local_session) {
    ps.streams.clear();
    ps.closed_streams.clear();
    ps.rtt.reset();
    ps.unreachable = false;
    ps.local_failure = false;
    if (ps.consecutive_send_failures > 0) { ps.consecutive_send_failures = 0; peers_with_send_failures_--; }
    ps.incarnation = incarnation;ps.local_session=local_session;
    refreshKeys(ps);                                  // new incarnation => new sequence space and new keys
    ps.stats.session_resets++;
}

bool ReliabilityEngine::isPeerRegistered(const PeerIdentity& peer) const {
    std::lock_guard<std::mutex> lock(mutex_);
    return peers_.find(peer) != peers_.end();
}

size_t ReliabilityEngine::peerCount() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return peers_.size();
}

// ============================================================================ stream bookkeeping
ReliabilityEngine::StreamState* ReliabilityEngine::findStream(PeerState& peer, uint16_t stream_id) {
    auto it = peer.streams.find(stream_id);
    return it == peer.streams.end() ? nullptr : &it->second;
}

ReliabilityEngine::StreamState* ReliabilityEngine::getOrCreateStream(PeerState& peer, uint16_t stream_id) {
    StreamState* existing = findStream(peer, stream_id);
    if (existing != nullptr) return existing;
    if (peer.streams.size() >= config_.max_streams_per_peer) return nullptr;
    uint32_t send_initial, recv_initial;
    if (config_.fixed_initial_sequence_for_testing) {
        send_initial = recv_initial = *config_.fixed_initial_sequence_for_testing;
    } else {
        // Both peers compute the same numbers from the two incarnations (protocol_spec.md 5.4).
        send_initial = deriveInitialSequence(peer.local_session, peer.incarnation, stream_id);
        recv_initial = deriveInitialSequence(peer.incarnation, peer.local_session, stream_id);
    }
    auto result = peer.streams.emplace(stream_id, StreamState(send_initial, recv_initial));
    return &result.first->second;
}

bool ReliabilityEngine::cancelStream(const PeerIdentity& peer, uint16_t stream_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = peers_.find(peer);
    if (it == peers_.end()) return false;
    it->second.streams.erase(stream_id);
    it->second.closed_streams.insert(stream_id);   // tombstone: late packets must not recreate the stream
    return true;
}

bool ReliabilityEngine::resetStream(const PeerIdentity& peer, uint16_t stream_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = peers_.find(peer);
    if (it == peers_.end()) return false;
    it->second.streams.erase(stream_id);
    it->second.closed_streams.erase(stream_id);
    return true;
}

size_t ReliabilityEngine::pendingOf(const StreamState& s) {
    return s.backlog.size() + static_cast<size_t>(s.next_seq - s.send_base);
}

size_t ReliabilityEngine::getPendingPackets(const PeerIdentity& peer, uint16_t stream_id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    auto pit = peers_.find(peer);
    if (pit == peers_.end()) return 0;
    auto sit = pit->second.streams.find(stream_id);
    return sit == pit->second.streams.end() ? 0 : pendingOf(sit->second);
}

bool ReliabilityEngine::getPeerStatistics(const PeerIdentity& peer, PeerStatistics& out) const {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = peers_.find(peer);
    if (it == peers_.end()) return false;
    const PeerState& ps = it->second;
    out = ps.stats;
    out.srtt_ms = ps.rtt.srttMs();
    out.rttvar_ms = ps.rtt.rttvarMs();
    out.rto_ms = ps.rtt.rtoMs();
    out.active_streams = ps.streams.size();
    out.unreachable = ps.unreachable;
    out.local_failure = ps.local_failure;
    out.pending_packets = 0;
    for (const auto& entry : ps.streams) out.pending_packets += pendingOf(entry.second);
    return true;
}

EngineStatistics ReliabilityEngine::getEngineStatistics() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return engine_stats_;
}

// ============================================================================ sending
// Build a datagram (with an HMAC tag when authentication is on) and put it into the outbox.
// Session traffic (reliable data, ACKs) uses the per-session key of the peer; everything else the control key.
ReliabilityEngine::Outbox::Send* ReliabilityEngine::queueDatagram(
    const PeerIdentity& peer, const PeerState* ps, uint8_t msg_type, uint8_t flags, uint16_t stream_id,
    uint32_t seq, uint32_t ack, const std::vector<uint8_t>& payload, SendKind kind, Outbox& out) {
    std::vector<uint8_t> datagram;
    bool ok;
    if (authEnabled()) {
        const bool session_traffic = (flags & F_RELIABLE) != 0 || msg_type == DATA_ACK;
        const std::vector<uint8_t>& key = (session_traffic && ps != nullptr) ? ps->send_key : control_key_;
        ok = encodeAuthenticatedPacket(msg_type, flags, stream_id, seq, ack, payload.data(), payload.size(), key, datagram);
    } else {
        ok = encodePacket(msg_type, flags, stream_id, seq, ack, payload, datagram);
    }
    if (!ok) return nullptr;                                         // sizes were checked earlier
    Outbox::Send s;
    s.peer = peer;
    s.datagram = std::move(datagram);
    s.kind = kind;
    s.stream_id = stream_id;
    s.seq = seq;
    out.sends.push_back(std::move(s));
    return &out.sends.back();
}

void ReliabilityEngine::queueSlotTransmission(const PeerIdentity& peer, PeerState& ps, uint16_t stream_id,
                                              const SendSlot& slot, bool as_retransmission, bool counted,
                                              bool first_transmission, Outbox& out) {
    uint8_t flags = static_cast<uint8_t>(slot.flags | F_RELIABLE | (as_retransmission ? F_RETX : 0));
    Outbox::Send* s = queueDatagram(peer, &ps, slot.msg_type, flags, stream_id, slot.seq, 0, slot.payload,
                                    SendKind::DATA, out);
    if (s != nullptr) { s->counted_retransmission = counted; s->first_transmission = first_transmission; }
}

SendResult ReliabilityEngine::sendReliable(const PeerIdentity& peer, uint16_t stream_id, uint8_t msg_type,
                                           const std::vector<uint8_t>& payload, uint8_t flags, TimePoint now) {
    // ---- argument checks that need no state
    if (stream_id == STREAM_CONTROL) return SendResult::INVALID_ARGUMENT;
    if (!isValidMsgType(msg_type) || deliveryModeOf(msg_type) == DeliveryMode::UNRELIABLE_ONLY)
        return SendResult::INVALID_ARGUMENT;
    if ((flags & (F_RELIABLE | F_RETX | F_AUTH | F_ENC)) != 0 || (flags & ~FLAG_MASK) != 0) return SendResult::INVALID_ARGUMENT;
    if (payload.size() > config_.max_payload_size) return SendResult::PAYLOAD_TOO_LARGE;
    if (!isPayloadSizeValid(msg_type, payload.size())) return SendResult::INVALID_ARGUMENT;

    Outbox out;
    out.now = now;
    SendResult result = SendResult::OK;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto pit = peers_.find(peer);
        if (stopped_) result = SendResult::ENGINE_STOPPED;
        else if (pit == peers_.end()) result = SendResult::UNKNOWN_PEER;
        else if (pit->second.unreachable) result = SendResult::PEER_UNREACHABLE;
        else if (pit->second.closed_streams.count(stream_id) != 0) result = SendResult::STREAM_CLOSED;
        else {
            PeerState& ps = pit->second;
            StreamState* s = getOrCreateStream(ps, stream_id);
            if (s == nullptr) result = SendResult::TOO_MANY_STREAMS;
            else if (s->backlog.size() >= config_.max_backlog_per_stream) result = SendResult::BACKLOG_FULL;
            else {
                s->backlog.push_back(QueuedMessage{msg_type, flags, payload});
                pumpBacklog(peer, ps, stream_id, *s, now, out);
            }
        }
    }
    flush(out);
    return result;
}

SendResult ReliabilityEngine::sendUnreliable(const PeerIdentity& peer, uint16_t stream_id, uint8_t msg_type,
                                             const std::vector<uint8_t>& payload, uint8_t flags) {
    if (!isValidMsgType(msg_type) || deliveryModeOf(msg_type) == DeliveryMode::RELIABLE_ONLY)
        return SendResult::INVALID_ARGUMENT;
    if (msg_type == DATA_ACK) return SendResult::INVALID_ARGUMENT;          // ACKs are generated by the engine
    if ((flags & (F_RELIABLE | F_RETX | F_AUTH | F_ENC)) != 0 || (flags & ~FLAG_MASK) != 0) return SendResult::INVALID_ARGUMENT;
    if (payload.size() > config_.max_payload_size) return SendResult::PAYLOAD_TOO_LARGE;
    if (!isPayloadSizeValid(msg_type, payload.size())) return SendResult::INVALID_ARGUMENT;

    Outbox out;
    out.now = Clock::now();
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (stopped_) return SendResult::ENGINE_STOPPED;
        queueDatagram(peer, nullptr, msg_type, flags, stream_id, 0, 0, payload, SendKind::OTHER, out);
    }
    return flush(out) == SendStatus::OK ? SendResult::OK : SendResult::LOCAL_SEND_ERROR;
}

// Move queued messages into the window while there is room (in-flight < max_in_flight).
void ReliabilityEngine::pumpBacklog(const PeerIdentity& peer, PeerState& ps, uint16_t stream_id, StreamState& s,
                                    TimePoint now, Outbox& out) {
    while (!s.backlog.empty() && static_cast<uint32_t>(s.next_seq - s.send_base) < config_.max_in_flight &&
           s.send_ring.isFree(s.next_seq)) {
        QueuedMessage& m = s.backlog.front();
        const uint32_t seq = s.next_seq;
        s.send_ring.put(seq, m.msg_type, m.flags, std::move(m.payload), now);
        s.backlog.pop_front();
        s.next_seq++;
        ps.stats.packets_sent++;
        queueSlotTransmission(peer, ps, stream_id, *s.send_ring.find(seq), false, false, true, out);
    }
}

// ============================================================================ receiving: entry point
// Decide which key must have signed this datagram and verify the tag. Called with mutex_ held.
DecodeStatus ReliabilityEngine::authenticate(const PeerIdentity& from, const Packet& packet, const uint8_t* data,
                                             size_t length) {
    if (!authEnabled()) {
        // We have no key, so a tag cannot be checked: never treat such a packet as authentic.
        return packet.has_auth_tag ? DecodeStatus::AUTH_FAILED : DecodeStatus::OK;
    }
    if (!packet.has_auth_tag) return DecodeStatus::AUTH_REQUIRED;

    const bool session_traffic = packet.isReliable() || packet.header.msg_type == DATA_ACK;
    if (session_traffic) {
        auto it = peers_.find(from);
        // Unregistered sender: no session key exists. The normal path drops the packet without creating state.
        if (it == peers_.end()) return DecodeStatus::OK;
        return verifyPacketTag(it->second.recv_key, data, length) ? DecodeStatus::OK : DecodeStatus::AUTH_FAILED;
    }
    return verifyPacketTag(control_key_, data, length) ? DecodeStatus::OK : DecodeStatus::AUTH_FAILED;
}

DecodeStatus ReliabilityEngine::processIncomingDatagram(const PeerIdentity& from, const uint8_t* data, size_t length,
                                                        TimePoint now) {
    Outbox out;
    out.now = now;
    Packet packet;
    DecodeStatus status = decodePacket(data, length, packet);
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (stopped_) return status;
        if (status == DecodeStatus::OK) status = authenticate(from, packet, data, length);

        if (status == DecodeStatus::AUTH_REQUIRED || status == DecodeStatus::AUTH_FAILED) {
            engine_stats_.auth_failures++;
            out.errors.push_back(Outbox::Error{from, 0, ErrorCode::AUTH_FAILED, decodeStatusName(status)});
        } else if (status != DecodeStatus::OK) {
            engine_stats_.malformed_packets++;
            out.errors.push_back(Outbox::Error{from, 0, ErrorCode::MALFORMED_PACKET, decodeStatusName(status)});
        } else if (packet.header.msg_type == DATA_ACK) {
            processAcknowledgement(from, packet, now, out);
        } else if (packet.isReliable()) {
            processDataPacket(from, packet, now, out);
        } else {
            // Unreliable traffic (JOIN from a stranger, HEARTBEAT, ...) goes straight to the application.
            out.deliveries.push_back(Outbox::Delivery{from, std::move(packet), false});
        }
    }
    flush(out);
    return status;
}

// ============================================================================ receiving: data (Selective Repeat receiver)
void ReliabilityEngine::noteUnfittingPacket(const PeerIdentity& peer, uint16_t stream_id, StreamState& s, Outbox& out) {
    // Many packets in a row that fit neither the window nor the recent past: the peer probably restarted and
    // the membership module has not told us yet (or the stream state is out of sync). Tell the application once.
    if (++s.consecutive_unfitting >= MISMATCH_REPORT_THRESHOLD && !s.mismatch_reported) {
        s.mismatch_reported = true;
        out.errors.push_back(Outbox::Error{peer, stream_id, ErrorCode::SESSION_MISMATCH,
                                           "packets do not fit the current session: peer restarted? re-register it"});
    }
}

void ReliabilityEngine::processDataPacket(const PeerIdentity& peer, const Packet& packet, TimePoint now, Outbox& out) {
    auto pit = peers_.find(peer);
    if (pit == peers_.end()) {
        // Never create state for strangers: it would leak memory and a stale/forged packet could
        // corrupt a stream. The membership module must registerPeer() first.
        engine_stats_.unknown_peer_drops++;
        out.errors.push_back(Outbox::Error{peer, packet.header.stream_id, ErrorCode::UNKNOWN_PEER,
                                           "reliable data from unregistered peer " + peer.toString()});
        return;
    }
    PeerState& ps = pit->second;
    const uint16_t stream_id = packet.header.stream_id;

    if (ps.closed_streams.count(stream_id) != 0) { ps.stats.closed_stream_drops++; return; }
    StreamState* s = getOrCreateStream(ps, stream_id);
    if (s == nullptr) {
        out.errors.push_back(Outbox::Error{peer, stream_id, ErrorCode::TOO_MANY_STREAMS, "stream limit reached"});
        return;
    }

    const uint32_t seq = packet.header.seq;
    const int32_t distance = seqDiff(seq, s->recv_ack);   // 1 == the packet we are waiting for

    if (distance <= 0) {
        // A genuine duplicate (e.g. a retransmission because our ACK was lost) can only be at most
        // WINDOW_SIZE-1 behind recv_ack: the sender never has more than 32 packets outstanding.
        // Anything older is a stale packet (earlier session, replay): drop it and do NOT answer it.
        if (distance < -static_cast<int32_t>(WINDOW_SIZE - 1)) {
            ps.stats.stale_drops++;
            noteUnfittingPacket(peer, stream_id, *s, out);
            return;
        }
        s->consecutive_unfitting = 0; s->mismatch_reported = false;
        // Do NOT deliver again, but DO re-ACK, otherwise the sender would retransmit forever.
        ps.stats.duplicates_received++;
        sendAck(peer, ps, stream_id, *s, out);
        return;
    }
    if (distance > static_cast<int32_t>(WINDOW_SIZE)) {
        // Beyond the 32-packet receive window: a correct sender can never produce this.
        ps.stats.out_of_window_drops++;
        noteUnfittingPacket(peer, stream_id, *s, out);
        return;
    }
    s->consecutive_unfitting = 0; s->mismatch_reported = false;

    bool duplicate = false;
    if (s->recv_ring.has(seq)) {
        ps.stats.duplicates_received++;                    // buffered earlier, still waiting for a gap
        duplicate = true;
    } else {
        s->recv_ring.store(seq, packet);
        s->recv_sack.setBit(static_cast<unsigned>(distance - 1));
        if (distance > 1) ps.stats.out_of_order_buffered++;
    }

    // Deliver every consecutive packet starting at recv_ack + 1; each step moves the window by one
    // and shifts the bitmap down by one (bit 0 describes recv_ack + 1).
    uint32_t delivered_now = 0;
    while (s->recv_sack.testBit(0)) {
        const uint32_t next = s->recv_ack + 1u;
        Packet ready;
        if (!s->recv_ring.take(next, ready)) break;        // cannot happen: bit and ring are kept in sync
        out.deliveries.push_back(Outbox::Delivery{peer, std::move(ready), true});
        s->recv_ack = next;
        s->recv_sack.advance(1);
        ps.stats.packets_delivered++;
        delivered_now++;
    }
    s->unacked_in_order += delivered_now;

    // ACK policy. The sender needs PROMPT feedback whenever the picture is not a plain in-order stream:
    // duplicates, out-of-order arrival, a gap that has just been filled, holes still open (SACK content),
    // or an explicit FIN. Plain in-order packets are acknowledged every ack_every_n_packets or after
    // max_ack_delay_ms, whichever comes first. A lost delayed ACK is harmless: the next ACK is cumulative.
    bool immediate = config_.ack_every_n_packets <= 1 || duplicate || distance > 1 || delivered_now > 1 ||
                     s->recv_sack.raw() != 0 || (packet.header.flags & F_FIN) != 0 ||
                     s->unacked_in_order >= config_.ack_every_n_packets;
    if (immediate) {
        sendAck(peer, ps, stream_id, *s, out);
    } else if (!s->ack_pending) {
        s->ack_pending = true;
        s->ack_deadline = now + msToDuration(config_.max_ack_delay_ms);
    }
}

void ReliabilityEngine::sendAck(const PeerIdentity& peer, PeerState& ps, uint16_t stream_id, StreamState& s,
                                Outbox& out) {
    // ACK-only packet: msg_type DATA_ACK, NOT reliable (no seq, never ACKed itself => no ACK loops).
    // header.ack = highest consecutive seq, payload = SACK bitmap of the packets after it.
    queueDatagram(peer, &ps, DATA_ACK, 0, stream_id, 0, s.recv_ack, s.recv_sack.encode(), SendKind::ACK, out);
    s.unacked_in_order = 0;
    s.ack_pending = false;
    ps.stats.acks_sent++;
}

// ============================================================================ receiving: ACK (Selective Repeat sender)
void ReliabilityEngine::sampleRtt(PeerState& ps, const SendSlot& slot, TimePoint now) {
    if (slot.retransmit_count != 0) return;     // Karn's rule: ambiguous ACK, no sample
    if (ps.rtt.addSample(elapsedMs(slot.last_sent_time, now))) ps.stats.rtt_samples++;
    else ps.stats.rtt_samples_rejected++;       // negative/NaN/huge value (invalid timestamp)
}

void ReliabilityEngine::releaseAcked(PeerState& ps, StreamState& s, uint32_t seq, TimePoint now) {
    const SendSlot* slot = s.send_ring.find(seq);
    if (slot == nullptr) return;
    if (!slot->acked) sampleRtt(ps, *slot, now);    // a SACKed packet was already sampled when its bit arrived
    s.send_ring.release(seq);
}

void ReliabilityEngine::processAcknowledgement(const PeerIdentity& peer, const Packet& packet, TimePoint now,
                                               Outbox& out) {
    auto pit = peers_.find(peer);
    if (pit == peers_.end()) { engine_stats_.unknown_peer_drops++; return; }
    PeerState& ps = pit->second;
    ps.stats.acks_received++;

    const uint16_t stream_id = packet.header.stream_id;
    StreamState* s = findStream(ps, stream_id);
    if (s == nullptr) { ps.stats.acks_for_unknown_stream++; return; }   // cancelled / reset / never used

    auto rejectAck = [&](const char* why) {
        ps.stats.invalid_acks++;
        out.errors.push_back(Outbox::Error{peer, stream_id, ErrorCode::INVALID_ACK, why});
    };

    SackBitmap sack;
    if (!SackBitmap::decode(packet.payload, sack)) { rejectAck("malformed SACK payload"); return; }
    if (!sack.isValid()) { rejectAck("reserved SACK bit 0 set"); return; }

    const uint32_t ack = packet.header.ack;
    const uint32_t last_sent = s->next_seq - 1u;           // highest sequence number ever transmitted
    if (seqLess(last_sent, ack)) { rejectAck("ACK for a packet that was never sent"); return; }
    for (unsigned bit = 0; bit < SackBitmap::BIT_COUNT; bit++) {
        if (sack.testBit(bit) && seqLess(last_sent, SackBitmap::bitToSeq(ack, bit))) {
            rejectAck("SACK bit for a packet that was never sent");
            return;
        }
    }
    // An ACK that is more than one window behind what we already know is from an earlier session or was
    // delayed for ages. It cannot teach us anything true and new: ignore it (also covers replayed ACKs).
    if (seqDiff(s->send_base - 1u, ack) > static_cast<int32_t>(WINDOW_SIZE)) { ps.stats.stale_acks++; return; }

    bool progress = false;

    // 1) cumulative part: everything <= ack is received. (send_base - 1) is what we already knew.
    while (seqLess(s->send_base - 1u, ack)) {
        releaseAcked(ps, *s, s->send_base, now);
        s->send_base++;
        progress = true;
    }

    // 2) selective part: bit i says that (ack + 1 + i) is buffered at the receiver.
    for (unsigned bit = 0; bit < SackBitmap::BIT_COUNT; bit++) {
        if (!sack.testBit(bit)) continue;
        const uint32_t seq = SackBitmap::bitToSeq(ack, bit);
        if (seqLess(seq, s->send_base)) continue;            // older than our window: already released
        SendSlot* slot = s->send_ring.find(seq);
        if (slot == nullptr || slot->acked) continue;         // unknown or already marked: nothing new
        sampleRtt(ps, *slot, now);
        slot->acked = true;                                   // will never be retransmitted
        slot->send_pending = false;
        progress = true;
    }

    // 3) a stale ACK may have SACKed the base packet: slide the window over acked slots.
    while (s->send_base != s->next_seq) {
        const SendSlot* base = s->send_ring.find(s->send_base);
        if (base == nullptr || !base->acked) break;
        s->send_ring.release(s->send_base);
        s->send_base++;
    }

    if (!progress) { ps.stats.duplicate_acks++; return; }
    pumpBacklog(peer, ps, stream_id, *s, now, out);           // window moved: send more queued messages
}

// ============================================================================ timers
void ReliabilityEngine::handleTimeouts(TimePoint now) {
    Outbox out;
    out.now = now;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (stopped_) return;
        for (auto& entry : peers_) {
            PeerState& ps = entry.second;
            bool budget_exhausted = false;
            for (auto& stream_entry : ps.streams) {
                StreamState& s = stream_entry.second;
                // (a) delayed ACK owed to this peer (also keeps working for a peer we gave up sending to)
                if (s.ack_pending && !(now < s.ack_deadline)) {
                    sendAck(entry.first, ps, stream_entry.first, s, out);
                    ps.stats.delayed_acks_sent++;
                }
                if (ps.unreachable) continue;              // we gave up: no more retransmissions
                // (b) datagrams whose sendto() failed locally, (c) packets lost in the network
                retryFailedSends(entry.first, ps, stream_entry.first, s, now, out);
                if (retransmitExpired(entry.first, ps, stream_entry.first, s, now, out)) {
                    budget_exhausted = true;
                    break;
                }
            }
            if (budget_exhausted) declareUnreachable(entry.first, ps, out);
        }
    }
    flush(out);
}

// Re-send packets whose previous sendto() failed locally. This is NOT a retransmission for the remote-loss
// budget: nothing proves that the network lost anything (the datagram may never have left this machine).
void ReliabilityEngine::retryFailedSends(const PeerIdentity& peer, PeerState& ps, uint16_t stream_id, StreamState& s,
                                         TimePoint now, Outbox& out) {
    for (uint32_t seq = s.send_base; seq != s.next_seq; seq++) {
        SendSlot* slot = s.send_ring.find(seq);
        if (slot == nullptr || slot->acked || !slot->send_pending || now < slot->next_send_try) continue;
        slot->send_pending = false;
        slot->last_sent_time = now;                          // RTT / timeout are measured from the real send
        const bool first = !slot->ever_on_wire;
        const bool as_retx = slot->ever_on_wire;             // an earlier copy may be in the network
        slot->ever_on_wire = true;                           // optimistic; a new failure will clear it again
        queueSlotTransmission(peer, ps, stream_id, *slot, as_retx, false, first, out);
    }
}

// Retransmit only packets that are still unacknowledged AND whose own timeout expired.
// Returns true when some packet already used up max_retransmissions.
bool ReliabilityEngine::retransmitExpired(const PeerIdentity& peer, PeerState& ps, uint16_t stream_id,
                                          StreamState& s, TimePoint now, Outbox& out) {
    for (uint32_t seq = s.send_base; seq != s.next_seq; seq++) {
        SendSlot* slot = s.send_ring.find(seq);
        if (slot == nullptr || slot->acked || slot->send_pending) continue;   // acked: never resent; pending: local retry first
        const double timeout_ms = ps.rtt.rtoWithBackoffMs(slot->retransmit_count);   // exponential backoff
        if (elapsedMs(slot->last_sent_time, now) < timeout_ms) continue;     // not expired (also covers now < last_sent)
        if (slot->retransmit_count >= config_.max_retransmissions) return true;
        slot->retransmit_count++;
        slot->last_sent_time = now;
        ps.stats.retransmissions++;
        queueSlotTransmission(peer, ps, stream_id, *slot, true, true, false, out);
    }
    return false;
}

void ReliabilityEngine::declareUnreachable(const PeerIdentity& peer, PeerState& ps, Outbox& out) {
    ps.unreachable = true;
    // One DELIVERY_FAILED per stream that still has undelivered messages, so the file module can
    // retry the affected chunk requests on another replica. Choosing that replica is NOT our job.
    for (const auto& entry : ps.streams) {
        const size_t pending = pendingOf(entry.second);
        if (pending == 0) continue;
        out.errors.push_back(Outbox::Error{peer, entry.first, ErrorCode::DELIVERY_FAILED,
                                           std::to_string(pending) + " message(s) undelivered"});
    }
    out.errors.push_back(Outbox::Error{peer, 0, ErrorCode::PEER_UNREACHABLE,
                                       "no ACK after " + std::to_string(config_.max_retransmissions) + " retransmissions"});
}

// The failure is on THIS machine (socket closed, interface down for too long, bad address ...), so the remote peer
// is not blamed: the application gets LOCAL_SEND_FAILURE instead of PEER_UNREACHABLE.
void ReliabilityEngine::declareLocalFailure(const PeerIdentity& peer, PeerState& ps, const std::string& why, Outbox& out) {
    ps.unreachable = true;
    ps.local_failure = true;
    for (const auto& entry : ps.streams) {
        const size_t pending = pendingOf(entry.second);
        if (pending == 0) continue;
        out.errors.push_back(Outbox::Error{peer, entry.first, ErrorCode::DELIVERY_FAILED,
                                           std::to_string(pending) + " message(s) undelivered (local send failure)"});
    }
    out.errors.push_back(Outbox::Error{peer, 0, ErrorCode::LOCAL_SEND_FAILURE, why});
}

// Called (mutex_ held) after the SendCallback has answered for every datagram of one operation.
void ReliabilityEngine::applySendOutcomes(const Outbox& out, const std::vector<SendStatus>& statuses,
                                          Outbox& followup) {
    for (size_t i = 0; i < out.sends.size(); i++) {
        const Outbox::Send& s = out.sends[i];
        if(s.kind==SendKind::OTHER)continue; // discovery probes must not poison an established reliable session
        auto pit = peers_.find(s.peer);
        if (pit == peers_.end()) continue;                    // peer removed meanwhile
        PeerState& ps = pit->second;

        if (statuses[i] == SendStatus::OK) {
            if (ps.consecutive_send_failures > 0) { ps.consecutive_send_failures = 0; peers_with_send_failures_--; }
            continue;
        }

        ps.stats.local_send_failures++;
        if (ps.consecutive_send_failures == 0) peers_with_send_failures_++;
        ps.consecutive_send_failures++;

        StreamState* st = (s.kind == SendKind::OTHER) ? nullptr : findStream(ps, s.stream_id);
        if (s.kind == SendKind::DATA && st != nullptr) {
            SendSlot* slot = st->send_ring.find(s.seq);
            if (slot != nullptr && !slot->acked) {
                if (s.counted_retransmission && slot->retransmit_count > 0) {   // give the remote-loss budget back
                    slot->retransmit_count--;
                    if (ps.stats.retransmissions > 0) ps.stats.retransmissions--;
                }
                if (s.first_transmission) slot->ever_on_wire = false;           // nothing has left this machine yet
                slot->send_pending = true;
                slot->next_send_try = out.now + msToDuration(config_.send_retry_delay_ms);
            }
        } else if (s.kind == SendKind::ACK && st != nullptr) {
            st->ack_pending = true;                                             // the ACK we owe is retried later
            st->ack_deadline = out.now + msToDuration(config_.send_retry_delay_ms);
        }

        if (!ps.unreachable) {
            if (statuses[i] == SendStatus::PERMANENT_FAILURE) {
                declareLocalFailure(s.peer, ps, "sendto() failed permanently", followup);
            } else if (ps.consecutive_send_failures > config_.max_consecutive_send_failures) {
                declareLocalFailure(s.peer, ps, std::to_string(ps.consecutive_send_failures) +
                                    " consecutive sendto() failures", followup);
            }
        }
    }
}

} // namespace p2p
