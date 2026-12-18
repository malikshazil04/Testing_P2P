// chat.cpp - Group chat module (Member 3: Umer Shahzad). See include/chat.hpp for the design summary.
#include "chat.hpp"

#include <algorithm>
#include <cstdio>
#include <ctime>
#include <random>
#include <set>

namespace p2p::chat {

// ===================================================================================== text helpers
namespace {

// Decode one UTF-8 sequence at s[i]. Returns its length (1..4) or 0 when the bytes are not valid UTF-8
// (truncated, overlong, surrogate, above U+10FFFF).
size_t decodeUtf8(const std::string& s, size_t i, uint32_t& cp) {
    const size_t n = s.size();
    const uint8_t c = static_cast<uint8_t>(s[i]);
    auto cont = [&](size_t k) { return i + k < n && (static_cast<uint8_t>(s[i + k]) & 0xC0) == 0x80; };
    auto b = [&](size_t k) { return static_cast<uint8_t>(s[i + k]); };
    if (c < 0x80) { cp = c; return 1; }
    if (c >= 0xC2 && c <= 0xDF) {
        if (!cont(1)) return 0;
        cp = (static_cast<uint32_t>(c & 0x1F) << 6) | (b(1) & 0x3F);
        return 2;
    }
    if (c >= 0xE0 && c <= 0xEF) {
        if (!cont(1) || !cont(2)) return 0;
        if (c == 0xE0 && b(1) < 0xA0) return 0;      // overlong
        if (c == 0xED && b(1) >= 0xA0) return 0;     // UTF-16 surrogate
        cp = (static_cast<uint32_t>(c & 0x0F) << 12) | (static_cast<uint32_t>(b(1) & 0x3F) << 6) | (b(2) & 0x3F);
        return 3;
    }
    if (c >= 0xF0 && c <= 0xF4) {
        if (!cont(1) || !cont(2) || !cont(3)) return 0;
        if (c == 0xF0 && b(1) < 0x90) return 0;      // overlong
        if (c == 0xF4 && b(1) >= 0x90) return 0;     // above U+10FFFF
        cp = (static_cast<uint32_t>(c & 0x07) << 18) | (static_cast<uint32_t>(b(1) & 0x3F) << 12) |
             (static_cast<uint32_t>(b(2) & 0x3F) << 6) | (b(3) & 0x3F);
        return 4;
    }
    return 0;
}

// Characters that must never reach the terminal: C0/C1 controls (includes ESC, so no ANSI injection), DEL,
// zero-width / bidirectional override characters (spoofing), the byte order mark.
bool isBlocked(uint32_t cp) {
    return cp < 0x20 || cp == 0x7F || (cp >= 0x80 && cp <= 0x9F) || (cp >= 0x200B && cp <= 0x200F) ||
           (cp >= 0x202A && cp <= 0x202E) || (cp >= 0x2066 && cp <= 0x2069) || cp == 0xFEFF;
}

std::string hexId(uint16_t id) {
    char buf[16];
    std::snprintf(buf, sizeof buf, "0x%04x", id);
    return buf;
}

}  // namespace

std::string sanitizeText(const std::string& in, bool* changed) {
    std::string out;
    out.reserve(in.size());
    bool modified = false;
    size_t i = 0;
    while (i < in.size()) {
        uint32_t cp = 0;
        size_t len = decodeUtf8(in, i, cp);
        if (len == 0) {                                   // invalid byte -> U+FFFD
            out += "\xEF\xBF\xBD";
            modified = true;
            i++;
            continue;
        }
        if (cp == '\t' || cp == '\n' || cp == '\r') {     // keep the message on one line
            out += ' ';
            modified = true;
        } else if (isBlocked(cp)) {
            modified = true;                              // dropped
        } else {
            out.append(in, i, len);
        }
        i += len;
    }
    if (changed) *changed = modified;
    return out;
}

std::string trimSpaces(const std::string& s) {
    size_t a = 0, b = s.size();
    while (a < b && s[a] == ' ') a++;
    while (b > a && s[b - 1] == ' ') b--;
    return s.substr(a, b - a);
}

std::vector<std::string> splitUtf8(const std::string& text, size_t max_bytes) {
    std::vector<std::string> pieces;
    if (max_bytes < 4) max_bytes = 4;                    // one UTF-8 character needs up to 4 bytes
    size_t start = 0;
    while (start < text.size()) {
        size_t end = std::min(text.size(), start + max_bytes);
        if (end < text.size())
            while (end > start && (static_cast<uint8_t>(text[end]) & 0xC0) == 0x80) end--;   // do not cut a character
        if (end == start) end = std::min(text.size(), start + max_bytes);                     // cannot happen for valid text
        pieces.push_back(text.substr(start, end - start));
        start = end;
    }
    return pieces;
}

std::string formatSelfTest(uint32_t run, uint32_t i, uint32_t n) {
    char buf[64];
    std::snprintf(buf, sizeof buf, "[SELFTEST run=%08x i=%u n=%u]", run, i, n);
    return buf;
}

bool parseSelfTest(const std::string& text, uint32_t& run, uint32_t& i, uint32_t& n) {
    unsigned r = 0, a = 0, b = 0;
    int consumed = 0;
    if (std::sscanf(text.c_str(), "[SELFTEST run=%x i=%u n=%u]%n", &r, &a, &b, &consumed) != 3) return false;
    if (consumed != static_cast<int>(text.size()) || a == 0 || b == 0 || a > b) return false;
    run = r; i = a; n = b;
    return true;
}

// ===================================================================================== ChatManager
ChatManager::ChatManager(ReliabilityEngine& engine, PeerListFn peers, LocalIdFn local_id, PrintFn print,
                         Config config, NowFn now)
    : engine_(engine), peers_(std::move(peers)), local_id_(std::move(local_id)), print_(std::move(print)),
      cfg_(config), now_(std::move(now)) {}

uint64_t ChatManager::nowMs() const {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(now_().time_since_epoch()).count());
}

std::string ChatManager::clockText() {
    std::time_t t = std::time(nullptr);
    std::tm tm_buf{};
    localtime_r(&t, &tm_buf);
    char buf[16];
    std::strftime(buf, sizeof buf, "%H:%M:%S", &tm_buf);
    return buf;
}

std::string ChatManager::labelFor(const PeerIdentity& endpoint, uint16_t* id_out) const {
    if (id_out) *id_out = PEER_ID_NONE;
    if (peers_) {
        for (const PeerView& p : peers_()) {
            if (p.endpoint == endpoint) {
                if (id_out) *id_out = p.peer_id;
                return hexId(p.peer_id);
            }
        }
    }
    return endpoint.toString();                          // not (yet) in the membership table
}

void ChatManager::addHistory(HistoryEntry entry) {       // mu_ held
    history_.push_back(std::move(entry));
    while (history_.size() > cfg_.history_size) history_.pop_front();
}

std::vector<HistoryEntry> ChatManager::history(size_t last_n) const {
    std::lock_guard<std::mutex> lock(mu_);
    size_t n = std::min(last_n, history_.size());
    return std::vector<HistoryEntry>(history_.end() - static_cast<std::ptrdiff_t>(n), history_.end());
}

Stats ChatManager::stats() const {
    std::lock_guard<std::mutex> lock(mu_);
    return stats_;
}

void ChatManager::setCipher(std::shared_ptr<const crypto::ChatCipher> cipher) {
    std::lock_guard<std::mutex> lock(mu_);
    cipher_ = std::move(cipher);
}

std::shared_ptr<const crypto::ChatCipher> ChatManager::cipher() const {
    std::lock_guard<std::mutex> lock(mu_);
    return cipher_;
}

bool ChatManager::encryptionEnabled() const { return cipher() != nullptr; }

std::string ChatManager::keyCheckCode() const {
    auto c = cipher();
    return c ? c->keyCheckCode() : std::string();
}

bool ChatManager::shouldNotify(const PeerIdentity& peer, uint64_t now) {      // mu_ held
    auto it = last_notice_.find(peer);
    if (it != last_notice_.end() && now >= it->second && now - it->second < 2000) return false;
    last_notice_[peer] = now;
    return true;
}

bool ChatManager::rememberNonce(const PeerIdentity& peer, const std::string& nonce) {   // mu_ held
    ReplayCache& rc = replay_[peer];
    if (!rc.seen.insert(nonce).second) return false;                          // seen before: replay
    rc.order.push_back(nonce);
    while (rc.order.size() > 512) { rc.seen.erase(rc.order.front()); rc.order.pop_front(); }
    return true;
}

std::string ChatManager::previewPartial(const std::string& bytes) {
    if (crypto::ChatCipher::looksEncrypted(bytes)) return "(encrypted, content not shown)";
    std::string shown = trimSpaces(sanitizeText(bytes));
    if (shown.size() > 80) shown = shown.substr(0, 80) + "...";
    return shown;
}

// ------------------------------------------------------------------------------------- sending
SendReport ChatManager::sendToAll(const std::string& text) { return send(text, nullptr, true); }

SendReport ChatManager::sendPrivate(uint16_t peer_id, const std::string& text) {
    return send(text, &peer_id, true);
}

SendReport ChatManager::send(const std::string& raw, const uint16_t* only_peer, bool record_history) {
    SendReport rep;
    const std::string text = trimSpaces(sanitizeText(raw));
    if (text.empty()) { rep.error = "the message is empty"; return rep; }
    if (text.size() > cfg_.max_message_bytes) {
        rep.error = "the message is too long (" + std::to_string(text.size()) + " bytes, maximum " +
                    std::to_string(cfg_.max_message_bytes) + ")";
        return rep;
    }

    // Recipients: every active peer except ourselves (membership lists us too), one entry per endpoint.
    const uint16_t me = local_id_ ? local_id_() : PEER_ID_NONE;
    std::vector<PeerView> targets;
    std::set<std::pair<uint32_t, uint16_t>> seen;
    for (const PeerView& p : peers_()) {
        if (p.peer_id == me || p.peer_id == PEER_ID_NONE) continue;
        if (only_peer && p.peer_id != *only_peer) continue;
        if (!seen.insert({p.endpoint.ip, p.endpoint.port}).second) continue;
        targets.push_back(p);
    }
    if (only_peer && targets.empty()) { rep.error = "no active peer with id " + hexId(*only_peer); return rep; }

    // Encrypt the WHOLE message once (one nonce, one tag), then cut the ASCII result into datagram-sized pieces.
    const std::shared_ptr<const crypto::ChatCipher> cph = cipher();
    const std::string wire = cph ? cph->seal(text, only_peer != nullptr) : text;
    const std::vector<std::string> pieces = splitUtf8(wire, cfg_.piece_bytes);
    const uint8_t base_flags = only_peer ? F_PRIV : 0;

    {
        // One message at a time: its pieces must be consecutive on the chat stream of every peer.
        std::lock_guard<std::mutex> send_lock(send_mutex_);
        for (const PeerView& peer : targets) {
            rep.recipients++;
            const std::string label = hexId(peer.peer_id);
            if (engine_.getPendingPackets(peer.endpoint, STREAM_CHAT) + pieces.size() > cfg_.max_pending_per_peer) {
                rep.failed++;
                rep.problems.push_back(label + ": peer is not acknowledging (too many unsent messages), skipped");
                std::lock_guard<std::mutex> lock(mu_);
                stats_.slow_peer_refusals++;
                continue;
            }
            bool ok = true;
            for (size_t i = 0; i < pieces.size(); i++) {
                const uint8_t flags = static_cast<uint8_t>(base_flags | (i + 1 == pieces.size() ? F_FIN : 0));
                SendResult r = engine_.sendReliable(peer.endpoint, STREAM_CHAT, CHAT_MSG, encodeText(pieces[i]),
                                                    flags, now_());
                if (r != SendResult::OK) {
                    ok = false;
                    rep.problems.push_back(label + ": " + sendResultName(r));
                    break;
                }
            }
            if (ok) rep.accepted++; else rep.failed++;
        }
    }

    std::lock_guard<std::mutex> lock(mu_);
    if (rep.accepted > 0) {
        stats_.messages_sent++;
        stats_.pieces_sent += static_cast<uint64_t>(pieces.size()) * rep.accepted;
        if (cph) stats_.encrypted_sent++;
        if (only_peer) stats_.private_sent++;
        if (record_history) {
            HistoryEntry h;
            h.wall_ms = static_cast<uint64_t>(std::time(nullptr)) * 1000u;
            h.peer_id = only_peer ? *only_peer : PEER_ID_NONE;
            h.who = "me";
            h.text = text;
            h.is_private = only_peer != nullptr;
            h.outgoing = true;
            addHistory(std::move(h));
        }
    }
    stats_.send_failures += rep.failed;
    return rep;
}

SendReport ChatManager::runSelfTest(uint32_t count) {
    SendReport total;
    if (count == 0 || count > cfg_.max_selftest) {
        total.error = "self-test size must be 1.." + std::to_string(cfg_.max_selftest);
        return total;
    }
    std::random_device rd;
    const uint32_t run = rd() | 1u;
    {
        std::lock_guard<std::mutex> lock(mu_);
        stats_.selftest_runs_started++;
    }
    for (uint32_t i = 1; i <= count; i++) {
        SendReport r = send(formatSelfTest(run, i, count), nullptr, false);
        if (!r.error.empty()) { total.error = r.error; return total; }
        if (i == 1) { total.recipients = r.recipients; total.accepted = r.accepted; }
        else total.accepted = std::min(total.accepted, r.accepted);
        total.failed = std::max(total.failed, r.failed);
        for (auto& p : r.problems) if (total.problems.size() < 5) total.problems.push_back(p);
    }
    return total;
}

std::string ChatManager::formatReport(const SendReport& rep) const {
    if (!rep.error.empty()) return "[CHAT] not sent: " + rep.error;
    if (rep.recipients == 0) return "[CHAT] nobody else is online yet (message not sent)";
    std::string s = "[CHAT] queued for " + std::to_string(rep.accepted) + " of " + std::to_string(rep.recipients) +
                    " peer(s)";
    if (rep.failed) {
        s += "; failed:";
        for (const std::string& p : rep.problems) s += " [" + p + "]";
    }
    return s;
}

// ------------------------------------------------------------------------------------- receiving
void ChatManager::completeMessage(const PeerIdentity& from, const std::string& label, uint16_t from_id,
                                  const std::string& wire, bool is_private, uint64_t now,
                                  std::vector<std::string>& out) {
    // Step 1 (encryption): only an authentic message is decrypted; everything else is rejected and not displayed.
    std::string decrypted;
    const std::string* body = &wire;
    if (cipher_) {
        std::string nonce;
        const crypto::OpenStatus st = cipher_->open(wire, is_private, decrypted, &nonce);
        if (st != crypto::OpenStatus::OK) {
            const bool plain = (st == crypto::OpenStatus::NOT_ENCRYPTED);
            if (plain) stats_.plaintext_rejected++; else stats_.decrypt_failures++;
            if (shouldNotify(from, now))
                out.push_back(plain ? "[CHAT] rejected an UNENCRYPTED message from " + label + " (encryption is on)"
                                    : "[CHAT] could not decrypt a message from " + label +
                                          " (wrong passphrase, or the message was modified)");
            return;
        }
        if (!rememberNonce(from, nonce)) {                       // same nonce twice = an old message sent again
            stats_.replays_dropped++;
            if (shouldNotify(from, now)) out.push_back("[CHAT] dropped a replayed message from " + label);
            return;
        }
        body = &decrypted;
    } else if (crypto::ChatCipher::looksEncrypted(wire)) {
        stats_.encrypted_without_key++;
        if (shouldNotify(from, now))
            out.push_back("[CHAT] encrypted message from " + label + ", but this node has no passphrase (start it with --key)");
        return;
    }

    // Step 2 (text safety): even an authentic sender is not trusted with terminal control characters.
    bool changed = false;
    const std::string text = trimSpaces(sanitizeText(*body, &changed));
    if (changed) stats_.sanitized_messages++;
    if (text.empty()) return;

    uint32_t run = 0, i = 0, n = 0;
    if (!is_private && parseSelfTest(text, run, i, n)) {       // verification traffic: checked, not displayed
        SelfTestState& st = selftest_[from];
        if (st.run != run) { st = SelfTestState(); st.run = run; }
        st.received++;
        if (i == st.last + 1) {
            st.last = i;
        } else if (i <= st.last) {
            st.duplicates++;
            stats_.selftest_violations++;
        } else {
            st.violations++;
            stats_.selftest_violations++;
            st.last = i;
        }
        if (i == n) {
            stats_.selftest_runs_completed++;
            const bool ok = st.violations == 0 && st.duplicates == 0 && st.received == n;
            out.push_back("[SELFTEST] from " + label + ": " + std::to_string(st.received) + "/" + std::to_string(n) +
                          " received, " + (ok ? "IN ORDER, no duplicates" : "PROBLEM") +
                          " (out-of-order=" + std::to_string(st.violations) +
                          ", duplicates=" + std::to_string(st.duplicates) + ")");
        }
        return;
    }

    stats_.messages_received++;
    if (is_private) stats_.private_received++;
    HistoryEntry h;
    h.wall_ms = static_cast<uint64_t>(std::time(nullptr)) * 1000u;
    h.peer_id = from_id;
    h.who = label;
    h.text = text;
    h.is_private = is_private;
    addHistory(h);
    out.push_back("[" + clockText() + "] " + (is_private ? "(private from " + label + ") " : "<" + label + "> ") + text);
}

void ChatManager::onPacket(const PeerIdentity& from, const Packet& packet) {
    if (packet.header.msg_type != CHAT_MSG) return;
    uint16_t from_id = PEER_ID_NONE;
    const std::string label = labelFor(from, &from_id);         // membership lookup WITHOUT holding our lock
    const uint64_t now = nowMs();
    std::vector<std::string> out;
    {
        std::lock_guard<std::mutex> lock(mu_);
        stats_.pieces_received++;
        Partial& p = partial_[from];
        if (p.bytes.empty()) { p.first_ms = now; p.pieces = 0; }
        p.last_ms = now;
        p.pieces++;
        p.bytes.append(packet.payload.begin(), packet.payload.end());
        if (p.bytes.size() > cfg_.max_reassembly_bytes) {        // never-ending message: protect memory
            stats_.oversize_dropped++;
            partial_.erase(from);
            out.push_back("[CHAT] dropped an oversized message from " + label);
        } else if ((packet.header.flags & F_FIN) != 0) {         // last piece: the message is complete
            std::string raw = std::move(p.bytes);
            partial_.erase(from);
            completeMessage(from, label, from_id, raw, (packet.header.flags & F_PRIV) != 0, now, out);
        }
    }
    for (const std::string& line : out) print_(line);            // never print while holding a lock
}

void ChatManager::onEngineError(const PeerIdentity& peer, uint16_t stream, ErrorCode code, const std::string&) {
    if (code != ErrorCode::DELIVERY_FAILED || stream != STREAM_CHAT) return;
    const std::string label = labelFor(peer, nullptr);
    {
        std::lock_guard<std::mutex> lock(mu_);
        stats_.delivery_failures++;
    }
    print_("[CHAT] some messages to " + label + " could not be delivered (peer unreachable)");
}

void ChatManager::onPeerGone(const PeerIdentity& peer, uint16_t peer_id) {
    std::vector<std::string> out;
    {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = partial_.find(peer);
        if (it != partial_.end()) {
            const std::string shown = previewPartial(it->second.bytes);
            stats_.incomplete_flushed++;
            partial_.erase(it);
            out.push_back("[CHAT] incomplete message from " + hexId(peer_id) + " (sender left): " + shown);
        }
        selftest_.erase(peer);
        replay_.erase(peer);
        last_notice_.erase(peer);
    }
    for (const std::string& line : out) print_(line);
}

void ChatManager::onPeerReset(const PeerIdentity& peer) {
    std::lock_guard<std::mutex> lock(mu_);
    partial_.erase(peer);
    selftest_.erase(peer);
}

void ChatManager::tick() {
    const uint64_t now = nowMs();
    std::vector<std::pair<PeerIdentity, std::string>> stale;
    {
        std::lock_guard<std::mutex> lock(mu_);
        for (auto it = partial_.begin(); it != partial_.end();) {
            if (now > it->second.last_ms && now - it->second.last_ms >= cfg_.partial_timeout_ms) {
                stale.emplace_back(it->first, it->second.bytes);
                stats_.incomplete_flushed++;
                it = partial_.erase(it);
            } else {
                ++it;
            }
        }
    }
    for (auto& s : stale) {
        print_("[CHAT] incomplete message from " + labelFor(s.first, nullptr) + " (timeout): " + previewPartial(s.second));
    }
}

}  // namespace p2p::chat
