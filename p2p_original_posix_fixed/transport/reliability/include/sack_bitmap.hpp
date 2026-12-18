// sack_bitmap.hpp -- the 32-bit selective-acknowledgement bitmap carried in DATA_ACK
//
// FINAL CONVENTION (used identically by sender, receiver, tests and protocol_spec.md):
//
//   * header.ack_num = HIGHEST CONSECUTIVELY RECEIVED sequence number.
//     Everything <= ack_num has been received and delivered. Sequence numbers start at 1,
//     so a receiver that has received nothing yet reports ack_num = 0.
//   * The first sequence number the receiver is still waiting for is therefore ack_num + 1.
//   * bit i of the bitmap  <=>  sequence number (ack_num + 1 + i),   i = 0 .. 31
//        bit 0  = ack_num + 1   (always 0: if it had arrived, ack_num would have advanced)
//        bit 31 = ack_num + 32  (last position of the 32-packet receive window)
//   * bit = 1  -> that packet is already received and buffered (out of order)
//     bit = 0  -> that packet is missing / not received yet
//   * The receive window is exactly [ack_num + 1, ack_num + 32] = 32 positions = 32 bits.
//   * Bit 0 MUST be 0 on the wire. A bitmap with bit 0 set is invalid and the sender rejects it.
//
// When the receiver's ack_num advances by k, every bit moves k places down:  bitmap >>= k
// (new bit j describes old bit j + k). That is what advance(k) does.
//
// Sequence numbers are 32-bit and wrap around; all comparisons use modular arithmetic.
#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace p2p {

class SackBitmap {
public:
    static constexpr unsigned BIT_COUNT = 32;

    SackBitmap() = default;
    explicit SackBitmap(uint32_t raw_bits) : bits_(raw_bits) {}

    uint32_t raw() const { return bits_; }
    void clearAll() { bits_ = 0; }
    unsigned countSet() const;

    // Raw bit access. Index >= 32 is rejected (false / no change) instead of undefined behaviour.
    bool testBit(unsigned index) const;
    bool setBit(unsigned index);
    bool clearBit(unsigned index);

    // The receiver's ack_num moved forward by `steps`: shift bits down. steps >= 32 empties the bitmap.
    void advance(unsigned steps);

    // false when a reserved/impossible bit is set (bit 0 must be 0).
    bool isValid() const { return (bits_ & 1u) == 0; }

    // ---- mapping between sequence numbers and bits, relative to ack_num ----
    // true and *bit_out = seq - ack - 1  when seq lies in [ack + 1, ack + 32]; false otherwise.
    static bool seqToBit(uint32_t ack_num, uint32_t seq, unsigned& bit_out);
    // sequence number described by `bit` (ack_num + 1 + bit, modulo 2^32).
    static uint32_t bitToSeq(uint32_t ack_num, unsigned bit) { return ack_num + 1u + bit; }

    bool testSeq(uint32_t ack_num, uint32_t seq) const;
    bool setSeq(uint32_t ack_num, uint32_t seq);

    // ---- wire format: exactly 4 bytes, big-endian ----
    std::vector<uint8_t> encode() const;
    static bool decode(const uint8_t* data, size_t length, SackBitmap& out);
    static bool decode(const std::vector<uint8_t>& payload, SackBitmap& out);

    bool operator==(const SackBitmap& other) const { return bits_ == other.bits_; }

private:
    uint32_t bits_ = 0;
};

// Modular ("serial number") comparison for 32-bit sequence numbers. Valid while the two numbers
// are less than 2^31 apart, which is always true here (window = 32).
inline int32_t seqDiff(uint32_t a, uint32_t b) { return static_cast<int32_t>(a - b); }
inline bool seqLess(uint32_t a, uint32_t b) { return seqDiff(a, b) < 0; }
inline bool seqLessEq(uint32_t a, uint32_t b) { return seqDiff(a, b) <= 0; }

} // namespace p2p
