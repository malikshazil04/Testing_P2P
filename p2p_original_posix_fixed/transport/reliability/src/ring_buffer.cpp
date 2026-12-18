#include "ring_buffer.hpp"

namespace p2p {

// ================================================================ SendRing
bool SendRing::isFree(uint32_t seq) const {
    return !slots_[seq & RING_INDEX_MASK].in_use;
}

bool SendRing::put(uint32_t seq, uint8_t msg_type, uint8_t flags, std::vector<uint8_t> payload, TimePoint now) {
    SendSlot& slot = slots_[seq & RING_INDEX_MASK];
    if (slot.in_use) return false;                 // never overwrite an unreleased packet
    slot.in_use = true;
    slot.acked = false;
    slot.seq = seq;
    slot.msg_type = msg_type;
    slot.flags = flags;
    slot.payload = std::move(payload);
    slot.first_sent_time = now;
    slot.last_sent_time = now;
    slot.retransmit_count = 0;
    slot.ever_on_wire = true;                      // optimistic; flush() reports a failed send
    slot.send_pending = false;
    used_count_++;
    return true;
}

SendSlot* SendRing::find(uint32_t seq) {
    SendSlot& slot = slots_[seq & RING_INDEX_MASK];
    return (slot.in_use && slot.seq == seq) ? &slot : nullptr;   // full sequence number must match
}

const SendSlot* SendRing::find(uint32_t seq) const {
    const SendSlot& slot = slots_[seq & RING_INDEX_MASK];
    return (slot.in_use && slot.seq == seq) ? &slot : nullptr;
}

bool SendRing::release(uint32_t seq) {
    SendSlot* slot = find(seq);
    if (slot == nullptr) return false;
    slot->in_use = false;
    slot->acked = false;
    slot->payload.clear();
    slot->payload.shrink_to_fit();                 // give the memory back
    slot->retransmit_count = 0;
    slot->send_pending = false;
    used_count_--;
    return true;
}

void SendRing::clear() {
    for (SendSlot& slot : slots_) slot = SendSlot();
    used_count_ = 0;
}

// ================================================================ RecvRing
bool RecvRing::has(uint32_t seq) const {
    const RecvSlot& slot = slots_[seq & RING_INDEX_MASK];
    return slot.in_use && slot.seq == seq;
}

bool RecvRing::store(uint32_t seq, Packet packet) {
    RecvSlot& slot = slots_[seq & RING_INDEX_MASK];
    if (slot.in_use) return false;                 // duplicate (or a bug: two live seqs on one slot)
    slot.in_use = true;
    slot.seq = seq;
    slot.packet = std::move(packet);
    count_++;
    return true;
}

bool RecvRing::take(uint32_t seq, Packet& out) {
    RecvSlot& slot = slots_[seq & RING_INDEX_MASK];
    if (!slot.in_use || slot.seq != seq) return false;
    out = std::move(slot.packet);
    slot.packet = Packet();
    slot.in_use = false;
    count_--;
    return true;
}

void RecvRing::clear() {
    for (RecvSlot& slot : slots_) slot = RecvSlot();
    count_ = 0;
}

} // namespace p2p
