#pragma once
/**
 * chat.hpp - Group chat module (Member 3: Umer Shahzad)
 *
 * What this module does (SRS FR-11, FR-12, FR-13, FR-24, FR-25):
 *   - Group message  = one reliable unicast per active peer on STREAM_CHAT (no relaying, protocol_spec.md section 4).
 *   - Per-sender FIFO + no duplicates: guaranteed END TO END by the reliability engine (Selective Repeat, in-order,
 *     exactly-once per (peer, stream)). This module keeps ONE chat stream per peer pair and sends every piece of
 *     every message on it, in order, under a send mutex, so the guarantee covers whole messages.
 *   - Long messages: split into <= 1200-byte UTF-8 pieces; the LAST piece carries F_FIN, the receiver reassembles.
 *   - Private messages: flag F_PRIV, one receiver.
 *   - Encryption (optional but ON by default in the application): setCipher() makes every message
 *     encrypt-then-MAC with a key from a shared passphrase (include/chat_crypto.hpp). Wrong key, modified, replayed
 *     or unencrypted messages are rejected and never displayed.
 *   - Safety: incoming text is sanitised (invalid UTF-8, control characters, terminal escapes, bidi overrides).
 *   - Self-test (/selftest N): numbered messages that every receiver checks for order, loss and duplicates.
 *   - Failure reporting: DELIVERY_FAILED, unknown/unreachable peers, slow peers (back-pressure), partial messages.
 *
 * Threading: onPacket() runs on the receive thread; send*() on the UI thread; tick() on a housekeeping thread.
 * Locks: send_mutex_ (outgoing, serialises messages), mu_ (state). The print callback is NEVER called with a lock held.
 * The module never touches a socket: it only calls ReliabilityEngine::sendReliable (see INTEGRATION_GUIDE.md).
 */
#include "chat_crypto.hpp"
#include "peer_view.hpp"
#include "protocol.hpp"
#include "reliability_engine.hpp"

#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace p2p::chat {

// ---------------------------------------------------------------- pure text helpers (unit-tested)
// Replace invalid UTF-8 by U+FFFD, remove control characters / bidi overrides, turn TAB/CR/LF into spaces.
std::string sanitizeText(const std::string& in, bool* changed = nullptr);
// Remove leading/trailing ASCII spaces.
std::string trimSpaces(const std::string& s);
// Cut valid UTF-8 text into pieces of at most max_bytes, never inside a character.
std::vector<std::string> splitUtf8(const std::string& text, size_t max_bytes);
// True when the text is the self-test marker "[SELFTEST run=XXXXXXXX i=I n=N]".
bool parseSelfTest(const std::string& text, uint32_t& run, uint32_t& i, uint32_t& n);
std::string formatSelfTest(uint32_t run, uint32_t i, uint32_t n);

struct Config {
    size_t   max_message_bytes   = 4096;   // one chat message (after sanitising); larger is refused
    size_t   piece_bytes         = 1200;   // one piece = one datagram; safe for any EngineConfig::max_payload_size >= 1200
    size_t   max_reassembly_bytes = 8192;  // receiver gives up on a message that never ends (no FIN)
    size_t   history_size        = 200;
    uint64_t partial_timeout_ms  = 5000;   // incomplete message (sender died / lost session) is shown as incomplete
    size_t   max_pending_per_peer = 3000;  // stop queueing to a peer that is not acknowledging (engine backlog is 4096)
    uint32_t max_selftest        = 1000;
};

struct SendReport {
    size_t recipients = 0;                 // peers we tried
    size_t accepted   = 0;                 // peers whose engine queued every piece
    size_t failed     = 0;
    std::string error;                     // non-empty: nothing was sent (empty text, too long, no such peer ...)
    std::vector<std::string> problems;     // one line per failed peer
};

struct HistoryEntry {
    uint64_t    wall_ms = 0;               // wall clock when stored (display only)
    uint16_t    peer_id = PEER_ID_NONE;    // sender (incoming) or recipient (outgoing private)
    std::string who;                       // "0xABCD" or "me"
    std::string text;
    bool        is_private = false;
    bool        outgoing   = false;
};

struct Stats {
    uint64_t messages_sent = 0, pieces_sent = 0, private_sent = 0;
    uint64_t messages_received = 0, pieces_received = 0, private_received = 0;
    uint64_t send_failures = 0, delivery_failures = 0, slow_peer_refusals = 0;
    uint64_t incomplete_flushed = 0, oversize_dropped = 0, sanitized_messages = 0;
    uint64_t selftest_runs_started = 0, selftest_runs_completed = 0, selftest_violations = 0;
    uint64_t encrypted_sent = 0, decrypt_failures = 0, plaintext_rejected = 0, encrypted_without_key = 0, replays_dropped = 0;
};

class ChatManager {
public:
    using PrintFn = std::function<void(const std::string& line)>;     // thread-safe sink (Console::print)
    using NowFn   = std::function<TimePoint()>;                       // injectable clock (virtual time in tests)

    ChatManager(ReliabilityEngine& engine, PeerListFn peers, LocalIdFn local_id, PrintFn print,
                Config config = Config(), NowFn now = [] { return Clock::now(); });

    // ---------------------------------------------------------------- encryption (call BEFORE the node starts)
    void setCipher(std::shared_ptr<const crypto::ChatCipher> cipher);
    bool encryptionEnabled() const;
    std::string keyCheckCode() const;                                   // "" when encryption is off

    // ---------------------------------------------------------------- UI side
    SendReport sendToAll(const std::string& text);                      // /chat <text>
    SendReport sendPrivate(uint16_t peer_id, const std::string& text);  // /msg <id> <text>
    SendReport runSelfTest(uint32_t count);                             // /selftest <n>
    std::vector<HistoryEntry> history(size_t last_n) const;             // /history
    Stats stats() const;                                                // /stats
    std::string formatReport(const SendReport& report) const;           // one human line for the UI

    // ---------------------------------------------------------------- network side (called by app.cpp)
    void onPacket(const PeerIdentity& from, const Packet& packet);      // reliable CHAT_MSG delivered by the engine
    void onEngineError(const PeerIdentity& peer, uint16_t stream, ErrorCode code, const std::string& message);
    void onPeerGone(const PeerIdentity& peer, uint16_t peer_id);        // LEAVE / failure: flush partial text
    void onPeerReset(const PeerIdentity& peer);                         // peer restarted: forget old session state
    void tick();                                                        // housekeeping, call every ~500 ms

private:
    struct Partial { std::string bytes; uint64_t first_ms = 0, last_ms = 0; size_t pieces = 0; };
    struct SelfTestState { uint32_t run = 0, last = 0; uint64_t received = 0, violations = 0, duplicates = 0; };
    struct ReplayCache { std::deque<std::string> order; std::unordered_set<std::string> seen; };   // last 512 nonces per sender

    SendReport send(const std::string& text, const uint16_t* only_peer, bool record_history);
    void completeMessage(const PeerIdentity& from, const std::string& label, uint16_t from_id, const std::string& raw,
                         bool is_private, uint64_t now, std::vector<std::string>& out);   // mu_ held
    bool shouldNotify(const PeerIdentity& peer, uint64_t now);               // mu_ held: at most one warning per peer per 2 s
    bool rememberNonce(const PeerIdentity& peer, const std::string& nonce);   // mu_ held: false = replay
    static std::string previewPartial(const std::string& bytes);
    std::shared_ptr<const crypto::ChatCipher> cipher() const;
    std::string labelFor(const PeerIdentity& endpoint, uint16_t* id_out) const;
    void addHistory(HistoryEntry entry);                                    // mu_ held
    uint64_t nowMs() const;
    static std::string clockText();

    ReliabilityEngine& engine_;
    PeerListFn peers_;
    LocalIdFn  local_id_;
    PrintFn    print_;
    Config     cfg_;
    NowFn      now_;

    std::mutex send_mutex_;                 // serialises outgoing messages so pieces of two messages never interleave
    mutable std::mutex mu_;                 // protects everything below
    std::unordered_map<PeerIdentity, Partial, PeerIdentityHash> partial_;
    std::unordered_map<PeerIdentity, SelfTestState, PeerIdentityHash> selftest_;
    std::unordered_map<PeerIdentity, ReplayCache, PeerIdentityHash> replay_;
    std::unordered_map<PeerIdentity, uint64_t, PeerIdentityHash> last_notice_;
    std::shared_ptr<const crypto::ChatCipher> cipher_;
    std::deque<HistoryEntry> history_;
    Stats stats_;
};

}  // namespace p2p::chat
