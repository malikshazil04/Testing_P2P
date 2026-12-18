// ring_buffer.hpp -- the two 32-slot circular buffers used by Selective Repeat
//
// Slot index = sequence_number & 31. Because the window is 32 packets wide, the sequence numbers
// that can be alive at the same time are 32 consecutive values, so they always map to 32 DIFFERENT
// slots. Even so, every slot stores its full 32-bit sequence number and every lookup compares it:
// an old/stray/duplicate packet with the same index but another sequence number must never be
// mistaken for the packet we are tracking.
#pragma once

#include "protocol.hpp"
#include "rtt_estimator.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace p2p {

constexpr uint32_t RING_CAPACITY = WINDOW_SIZE;     // exactly 32 slots
constexpr uint32_t RING_INDEX_MASK = RING_CAPACITY - 1;

// ---------------------------------------------------------------- sender side
struct SendSlot {
    bool in_use = false;
    bool acked = false;                  // selectively acknowledged (waiting for the base to catch up)
    uint32_t seq = 0;
    uint8_t msg_type = 0;
    uint8_t flags = 0;                   // application flags (the engine adds RELIABLE / RETX when sending)
    std::vector<uint8_t> payload;
    TimePoint first_sent_time;
    TimePoint last_sent_time;            // timeout is measured from here
    uint32_t retransmit_count = 0;       // timer-driven retransmissions only (remote loss budget)
    bool ever_on_wire = true;            // a copy was handed to the socket successfully (false after a failed first send)
    bool send_pending = false;           // last send failed locally: waiting to be re-sent, timers are paused
    TimePoint next_send_try;             // when to retry a locally failed send
};

class SendRing {
public:
    // true if the slot this sequence number maps to is empty.
    bool isFree(uint32_t seq) const;
    // Store a new packet. Returns false (and changes nothing) if the slot is occupied: slots are
    // never overwritten, only released after acknowledgement or cleanup.
    bool put(uint32_t seq, uint8_t msg_type, uint8_t flags, std::vector<uint8_t> payload, TimePoint now);
    // nullptr unless the slot is in use AND holds exactly this sequence number.
    SendSlot* find(uint32_t seq);
    const SendSlot* find(uint32_t seq) const;
    // Free the slot holding `seq`. false if that sequence number is not stored.
    bool release(uint32_t seq);
    void clear();
    size_t usedCount() const { return used_count_; }

private:
    std::array<SendSlot, RING_CAPACITY> slots_;
    size_t used_count_ = 0;
};

// ---------------------------------------------------------------- receiver side
struct RecvSlot {
    bool in_use = false;
    uint32_t seq = 0;
    Packet packet;
};

class RecvRing {
public:
    // true if exactly this sequence number is buffered.
    bool has(uint32_t seq) const;
    // Buffer an out-of-order packet. false if the slot is already occupied (duplicate).
    bool store(uint32_t seq, Packet packet);
    // Move the buffered packet out and free its slot. false if `seq` is not buffered.
    bool take(uint32_t seq, Packet& out);
    void clear();
    size_t count() const { return count_; }

private:
    std::array<RecvSlot, RING_CAPACITY> slots_;
    size_t count_ = 0;
};

} // namespace p2p
