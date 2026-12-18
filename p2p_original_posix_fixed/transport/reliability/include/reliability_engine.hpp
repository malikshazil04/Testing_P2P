// reliability_engine.hpp -- Selective Repeat ARQ over UDP for a variable number of peers
//
// Architecture (nothing is global, nothing is fixed-size):
//
//   ReliabilityEngine
//     unordered_map<PeerIdentity, PeerState>        <- any number of peers
//       PeerState : RTT estimator, incarnation, session keys, statistics, failure flags
//         unordered_map<stream_id, StreamState>     <- any number of streams per peer
//           StreamState : send ring + send_base/next_seq + backlog queue
//                         recv ring + recv_ack + SACK bitmap + ACK-policy state  (A->B and B->A are independent)
//
// The engine does NOT own a socket and starts NO threads. The networking module:
//   1. reads datagrams from the (single, shared) UDP socket and calls processIncomingDatagram()
//   2. calls handleTimeouts() every 10-20 ms  (retransmissions AND delayed ACKs depend on it)
//   3. provides a SendCallback that does the actual sendto() and RETURNS what happened (SendStatus)
// The engine reports results through callbacks (deliver / error). Callbacks are always invoked
// AFTER the internal lock is released, so they may safely call back into the engine.
//
// Threading contract: every public method is thread-safe. processIncomingDatagram() must be called
// from ONE thread (normally the socket-reader thread) so that in-order delivery callbacks of a
// stream cannot interleave.
//
// Protocol v2 additions (see protocol_spec.md): sequence numbers start at a value derived from both
// peers' incarnations (stale packets of an earlier session are rejected), ACKs can be delayed/coalesced,
// local send failures are distinguished from network loss, and packets can carry an HMAC tag.
#pragma once

#include "auth.hpp"
#include "protocol.hpp"
#include "ring_buffer.hpp"
#include "rtt_estimator.hpp"
#include "sack_bitmap.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace p2p {

// A peer is identified by its UDP endpoint (what recvfrom() tells us). The membership module owns
// the mapping peer_id <-> endpoint; if a peer_id is reused by another endpoint it is simply a
// different PeerIdentity here with completely separate state.
struct PeerIdentity {
    uint32_t ip = 0;          // IPv4 address, HOST byte order
    uint16_t port = 0;        // UDP port, host byte order
    bool operator==(const PeerIdentity& o) const { return ip == o.ip && port == o.port; }
    bool operator!=(const PeerIdentity& o) const { return !(*this == o); }
    std::string toString() const;
};

struct PeerIdentityHash {
    size_t operator()(const PeerIdentity& p) const {
        return std::hash<uint64_t>()((static_cast<uint64_t>(p.ip) << 16) | p.port);
    }
};

// ---------------------------------------------------------------- what the socket owner reports back
// The SendCallback returns this after trying sendto(). Use sendStatusFromErrno(errno) when sendto() fails.
enum class SendStatus {
    OK,                  // datagram handed to the OS
    TEMPORARY_FAILURE,   // EAGAIN/ENOBUFS/network down...: try again shortly (does NOT use up the remote-loss budget)
    PERMANENT_FAILURE    // EBADF/EINVAL/bad address...: retrying cannot help
};
const char* sendStatusName(SendStatus status);
// Classify a POSIX errno value after a failed sendto().
SendStatus sendStatusFromErrno(int error_number);

// ---------------------------------------------------------------- errors reported by callback
enum class ErrorCode {
    MALFORMED_PACKET,    // datagram rejected by decodePacket (CRC, length, version, ...)
    UNKNOWN_PEER,        // reliable data from an endpoint that was never registered
    INVALID_ACK,         // ACK/SACK that cannot be true (acks unsent data, reserved bit, ...)
    TOO_MANY_STREAMS,    // per-peer stream limit reached
    PEER_UNREACHABLE,    // REMOTE failure: retransmission budget exhausted, the peer is dead/unreachable
    DELIVERY_FAILED,     // N messages of one stream will never be delivered (follows PEER_UNREACHABLE / LOCAL_SEND_FAILURE)
    LOCAL_SEND_FAILURE,  // LOCAL failure: sendto() keeps failing for this peer (our socket/interface, not the network)
    SESSION_MISMATCH,    // a registered peer keeps sending packets that do not fit our session (probably restarted: re-JOIN)
    AUTH_FAILED          // packet had no / an invalid authentication tag (only when a group key is configured)
};
const char* errorCodeName(ErrorCode code);

enum class SendResult {
    OK,
    UNKNOWN_PEER,        // registerPeer() was not called
    PEER_UNREACHABLE,    // engine gave up on this peer (remote or local failure); resetPeerSession() or re-register first
    STREAM_CLOSED,       // stream was cancelled; use a new stream id (or resetStream on both sides)
    INVALID_ARGUMENT,    // stream 0, wrong msg_type for the reliable channel, bad flags, bad payload size
    PAYLOAD_TOO_LARGE,
    BACKLOG_FULL,        // too many queued messages on this stream: slow down
    TOO_MANY_STREAMS,
    ENGINE_STOPPED,
    LOCAL_SEND_ERROR     // sendUnreliable only: the SendCallback reported a failure for this datagram
};
const char* sendResultName(SendResult result);

struct EngineConfig {
    uint32_t max_in_flight = WINDOW_SIZE;         // pacing limit X, clamped to 1..32
    size_t max_backlog_per_stream = 4096;         // queued-but-not-yet-transmitted messages
    size_t max_streams_per_peer = 256;            // protection against stray stream ids
    uint32_t max_retransmissions = 8;             // per packet; then the peer is declared unreachable
    size_t max_payload_size = MAX_PAYLOAD_SIZE;   // lower it (e.g. 1200) for tunnels/VPN links
    RttConfig rtt;

    // ---- session binding (protocol v2) --------------------------------------------------------
    // The random number of THIS process (generateIncarnation()). Announce it in JOIN/JOIN_ACK and pass
    // the peer's one to registerPeer(). Initial sequence numbers (and auth keys) are derived from the two.
    uint32_t local_incarnation = 0;
    // Tests only: start every stream of every peer at this sequence number instead of the derived one.
    // This DISABLES the stale-packet protection of the session binding. Never set it in the application.
    std::optional<uint32_t> fixed_initial_sequence_for_testing;

    // ---- acknowledgement policy -----------------------------------------------------------------
    // ACK at once when: ack_every_n_packets in-order packets are waiting, OR a packet is a duplicate /
    // out of order / fills a gap / carries F_FIN. Otherwise ACK after max_ack_delay_ms (via handleTimeouts).
    // ack_every_n_packets = 1 means "immediate ACK for every packet" (clamped to 1..16, half the window).
    uint32_t ack_every_n_packets = 2;
    double max_ack_delay_ms = 10.0;               // keep well below rtt.min_rto_ms

    // ---- local send failures --------------------------------------------------------------------
    double send_retry_delay_ms = 20.0;            // wait before re-sending a datagram whose sendto() failed
    uint32_t max_consecutive_send_failures = 100; // per peer; then LOCAL_SEND_FAILURE (about 2 s with the defaults)

    // ---- authentication (optional) --------------------------------------------------------------
    // Empty = no authentication (CRC only, accidental corruption only!). Non-empty = every datagram carries an
    // HMAC tag and datagrams without a valid tag are rejected. Obtain it with deriveGroupKey(passphrase) from a
    // passphrase typed/passed at run time; NEVER hard-code it.
    std::vector<uint8_t> group_key;
};

struct PeerStatistics {
    uint64_t packets_sent = 0;            // reliable data packets, first transmission
    uint64_t retransmissions = 0;         // timer-driven (remote loss) retransmissions
    uint64_t acks_sent = 0;               // all DATA_ACK datagrams generated
    uint64_t delayed_acks_sent = 0;       // ... of which fired by the delayed-ACK timer
    uint64_t acks_received = 0;
    uint64_t duplicate_acks = 0;          // valid ACK that told us nothing new
    uint64_t invalid_acks = 0;
    uint64_t stale_acks = 0;              // ACK far older than our window (old session / very late): ignored
    uint64_t acks_for_unknown_stream = 0;
    uint64_t packets_delivered = 0;       // reliable packets handed to the application
    uint64_t duplicates_received = 0;
    uint64_t out_of_order_buffered = 0;
    uint64_t out_of_window_drops = 0;     // seq beyond the 32-packet receive window
    uint64_t stale_drops = 0;             // seq far behind the window (old session / replay): dropped, not ACKed
    uint64_t closed_stream_drops = 0;
    uint64_t rtt_samples = 0;
    uint64_t rtt_samples_rejected = 0;
    uint64_t session_resets = 0;
    uint64_t local_send_failures = 0;     // sendto() failures reported by the SendCallback
    double srtt_ms = 0.0;
    double rttvar_ms = 0.0;
    double rto_ms = 0.0;
    size_t active_streams = 0;
    size_t pending_packets = 0;           // queued + in flight, all streams
    bool unreachable = false;
    bool local_failure = false;           // unreachable because OUR sends failed (not because the network lost packets)
};

struct EngineStatistics {
    uint64_t malformed_packets = 0;
    uint64_t unknown_peer_drops = 0;
    uint64_t auth_failures = 0;
};

class ReliabilityEngine {
public:
    // Put the datagram on the wire to `peer` (networking module: sendto()) and report what happened.
    // A callback that returns void is also accepted and is treated as "always OK" (old style).
    using SendCallback = std::function<SendStatus(const PeerIdentity& peer, const std::vector<uint8_t>& datagram)>;
    // A validated packet for the application. reliable == true: delivered in order, exactly once.
    // reliable == false: unreliable packet (HEARTBEAT, JOIN, ...) passed straight through.
    using DeliverCallback = std::function<void(const PeerIdentity& peer, const Packet& packet, bool reliable)>;
    // Problems worth knowing about (optional, may be empty).
    using ErrorCallback = std::function<void(const PeerIdentity& peer, uint16_t stream_id, ErrorCode code,
                                             const std::string& message)>;

    // `send` may be any callable (const PeerIdentity&, const std::vector<uint8_t>&) returning SendStatus or void.
    template <typename SendFn>
    ReliabilityEngine(const EngineConfig& config, SendFn send, DeliverCallback deliver_callback,
                      ErrorCallback error_callback = ErrorCallback())
        : ReliabilityEngine(config, adaptSendCallback(std::move(send)), std::move(deliver_callback),
                            std::move(error_callback), PrivateTag()) {}
    ~ReliabilityEngine();
    ReliabilityEngine(const ReliabilityEngine&) = delete;
    ReliabilityEngine& operator=(const ReliabilityEngine&) = delete;

    // ------------------------------------------------ called by the MEMBERSHIP module
    // `incarnation` = the peer's incarnation from its MemberInfo (JOIN / JOIN_ACK). Both sides MUST pass the
    // real value: sequence numbers and keys are derived from it.
    // New peer -> true. Already registered with the same incarnation -> false, nothing changes.
    // Already registered with a DIFFERENT incarnation (peer restarted) -> session is reset, true.
    bool registerPeer(const PeerIdentity& peer, uint32_t incarnation = 0, uint32_t local_session = 0);
    // Peer left / crashed: drop all its state (in-flight packets, timers, streams). No callbacks fire.
    void removePeer(const PeerIdentity& peer);
    // Forget all streams, sequence numbers, RTT and failure flags of this peer and accept a new incarnation.
    bool resetPeerSession(const PeerIdentity& peer, uint32_t incarnation, uint32_t local_session = 0);
    bool isPeerRegistered(const PeerIdentity& peer) const;
    size_t peerCount() const;
    uint32_t localIncarnation() const { return config_.local_incarnation; }

    // ------------------------------------------------ called by the CHAT / FILE modules
    // Queue one message for reliable, ordered, exactly-once delivery on (peer, stream_id).
    // One message == one datagram (no fragmentation here: split big data yourself, see max_payload_size).
    // `flags` may contain F_FIN / F_PRIV only; the engine adds F_RELIABLE / F_RETX / F_AUTH itself.
    SendResult sendReliable(const PeerIdentity& peer, uint16_t stream_id, uint8_t msg_type,
                            const std::vector<uint8_t>& payload, uint8_t flags = 0,
                            TimePoint now = Clock::now());
    // Fire-and-forget packet (HEARTBEAT, DISCOVER, JOIN, ...). Works for unregistered peers too.
    // Returns LOCAL_SEND_ERROR if the SendCallback reported a failure (the datagram is NOT retried).
    SendResult sendUnreliable(const PeerIdentity& peer, uint16_t stream_id, uint8_t msg_type,
                              const std::vector<uint8_t>& payload, uint8_t flags = 0);
    // Local cleanup of one stream (e.g. download cancelled). Late packets for it are dropped.
    // The remote side must close the same stream too (application-level agreement).
    bool cancelStream(const PeerIdentity& peer, uint16_t stream_id);
    // Wipe a stream so its id can be reused. BOTH sides must call it before new traffic.
    bool resetStream(const PeerIdentity& peer, uint16_t stream_id);

    // ------------------------------------------------ called by the NETWORKING module
    // Feed one received datagram (already read from the socket). Returns why it was rejected, or OK.
    DecodeStatus processIncomingDatagram(const PeerIdentity& from, const uint8_t* data, size_t length,
                                         TimePoint now = Clock::now());
    // Retransmit timed-out packets, re-send locally failed datagrams, fire delayed ACKs. Call every 10-20 ms.
    void handleTimeouts(TimePoint now = Clock::now());
    void stop();   // drop all state; every later call becomes a no-op / ENGINE_STOPPED

    // ------------------------------------------------ information
    size_t getPendingPackets(const PeerIdentity& peer, uint16_t stream_id) const;   // queued + in flight
    bool getPeerStatistics(const PeerIdentity& peer, PeerStatistics& out) const;
    EngineStatistics getEngineStatistics() const;

private:
    struct PrivateTag {};
    ReliabilityEngine(const EngineConfig& config, SendCallback send_callback, DeliverCallback deliver_callback,
                      ErrorCallback error_callback, PrivateTag);

    template <typename F>
    static SendCallback adaptSendCallback(F f) {
        if constexpr (std::is_void_v<std::invoke_result_t<F&, const PeerIdentity&, const std::vector<uint8_t>&>>) {
            return [f](const PeerIdentity& peer, const std::vector<uint8_t>& datagram) mutable {
                f(peer, datagram);
                return SendStatus::OK;
            };
        } else {
            return SendCallback(std::move(f));
        }
    }

    enum class SendKind { DATA, ACK, OTHER };

    struct QueuedMessage {
        uint8_t msg_type;
        uint8_t flags;
        std::vector<uint8_t> payload;
    };

    struct StreamState {
        StreamState(uint32_t send_initial_seq, uint32_t recv_initial_seq)
            : send_base(send_initial_seq), next_seq(send_initial_seq), recv_ack(recv_initial_seq - 1u) {}
        // ---- sending direction (us -> peer)
        SendRing send_ring;
        uint32_t send_base;                  // oldest sequence number not yet cumulatively acknowledged
        uint32_t next_seq;                   // sequence number the next new packet will get
        std::deque<QueuedMessage> backlog;   // waiting for window space
        // ---- receiving direction (peer -> us)
        RecvRing recv_ring;
        uint32_t recv_ack;                   // highest consecutively received sequence number
        SackBitmap recv_sack;                // bit i <-> recv_ack + 1 + i
        // ---- ACK policy state
        uint32_t unacked_in_order = 0;       // in-order packets delivered since the last ACK we sent
        bool ack_pending = false;            // an ACK is owed (delayed-ACK timer or retry after a failed send)
        TimePoint ack_deadline;
        // ---- session-mismatch detection
        uint32_t consecutive_unfitting = 0;  // packets in a row that were outside / far behind the window
        bool mismatch_reported = false;
    };

    struct PeerState {
        explicit PeerState(const RttConfig& rtt_config) : rtt(rtt_config) {}
        uint32_t incarnation = 0;
        uint32_t local_session = 0;
        bool unreachable = false;
        bool local_failure = false;
        uint32_t consecutive_send_failures = 0;
        RttEstimator rtt;                    // one estimator per peer (the network path)
        std::vector<uint8_t> send_key;       // HMAC key for session traffic us -> peer (empty if auth is off)
        std::vector<uint8_t> recv_key;       // HMAC key for session traffic peer -> us
        std::unordered_map<uint16_t, StreamState> streams;
        std::unordered_set<uint16_t> closed_streams;   // cancelled: late packets are dropped
        PeerStatistics stats;
    };

    // Everything that must happen AFTER the lock is released is collected here first.
    struct Outbox {
        struct Send {
            PeerIdentity peer;
            std::vector<uint8_t> datagram;
            SendKind kind = SendKind::OTHER;
            uint16_t stream_id = 0;
            uint32_t seq = 0;
            bool counted_retransmission = false;   // a timer retransmission that already used retransmit budget
            bool first_transmission = false;       // first copy of this packet (if it fails, nothing is on the wire yet)
        };
        struct Delivery { PeerIdentity peer; Packet packet; bool reliable; };
        struct Error { PeerIdentity peer; uint16_t stream_id; ErrorCode code; std::string message; };
        TimePoint now;
        std::vector<Send> sends;
        std::vector<Delivery> deliveries;
        std::vector<Error> errors;
    };

    // ---- internal helpers (all expect mutex_ to be held unless stated otherwise)
    bool authEnabled() const { return !config_.group_key.empty(); }
    void refreshKeys(PeerState& ps);
    StreamState* findStream(PeerState& peer, uint16_t stream_id);
    StreamState* getOrCreateStream(PeerState& peer, uint16_t stream_id);
    Outbox::Send* queueDatagram(const PeerIdentity& peer, const PeerState* ps, uint8_t msg_type, uint8_t flags,
                                uint16_t stream_id, uint32_t seq, uint32_t ack, const std::vector<uint8_t>& payload,
                                SendKind kind, Outbox& out);
    void queueSlotTransmission(const PeerIdentity& peer, PeerState& ps, uint16_t stream_id, const SendSlot& slot,
                               bool as_retransmission, bool counted, bool first_transmission, Outbox& out);
    void pumpBacklog(const PeerIdentity& peer, PeerState& ps, uint16_t stream_id, StreamState& s,
                     TimePoint now, Outbox& out);
    DecodeStatus authenticate(const PeerIdentity& from, const Packet& packet, const uint8_t* data, size_t length);
    void processAcknowledgement(const PeerIdentity& peer, const Packet& packet, TimePoint now, Outbox& out);
    void processDataPacket(const PeerIdentity& peer, const Packet& packet, TimePoint now, Outbox& out);
    void noteUnfittingPacket(const PeerIdentity& peer, uint16_t stream_id, StreamState& s, Outbox& out);
    void sendAck(const PeerIdentity& peer, PeerState& ps, uint16_t stream_id, StreamState& s, Outbox& out);
    void sampleRtt(PeerState& ps, const SendSlot& slot, TimePoint now);
    void releaseAcked(PeerState& ps, StreamState& s, uint32_t seq, TimePoint now);
    bool retransmitExpired(const PeerIdentity& peer, PeerState& ps, uint16_t stream_id, StreamState& s,
                           TimePoint now, Outbox& out);
    void retryFailedSends(const PeerIdentity& peer, PeerState& ps, uint16_t stream_id, StreamState& s,
                          TimePoint now, Outbox& out);
    void declareUnreachable(const PeerIdentity& peer, PeerState& ps, Outbox& out);
    void declareLocalFailure(const PeerIdentity& peer, PeerState& ps, const std::string& why, Outbox& out);
    void resetSessionLocked(PeerState& ps, uint32_t incarnation,uint32_t local_session);
    void applySendOutcomes(const Outbox& out, const std::vector<SendStatus>& statuses, Outbox& followup);
    static size_t pendingOf(const StreamState& s);
    SendStatus flush(Outbox& out);   // call WITHOUT holding mutex_; returns the worst SendStatus seen

    EngineConfig config_;
    SendCallback send_callback_;
    DeliverCallback deliver_callback_;
    ErrorCallback error_callback_;
    std::vector<uint8_t> control_key_;           // HMAC key for unreliable control traffic (empty if auth is off)

    mutable std::mutex mutex_;
    std::unordered_map<PeerIdentity, PeerState, PeerIdentityHash> peers_;
    bool stopped_ = false;
    EngineStatistics engine_stats_;
    std::atomic<int> peers_with_send_failures_{0};   // lets flush() skip the lock when everything is fine
};

} // namespace p2p
