#include "sack_bitmap.hpp"

namespace p2p {

unsigned SackBitmap::countSet() const {
    unsigned count = 0;
    for (uint32_t v = bits_; v != 0; v &= (v - 1)) count++;   // clears the lowest set bit each loop
    return count;
}

bool SackBitmap::testBit(unsigned index) const {
    if (index >= BIT_COUNT) return false;
    return ((bits_ >> index) & 1u) != 0;
}

bool SackBitmap::setBit(unsigned index) {
    if (index >= BIT_COUNT) return false;
    bits_ |= (1u << index);
    return true;
}

bool SackBitmap::clearBit(unsigned index) {
    if (index >= BIT_COUNT) return false;
    bits_ &= ~(1u << index);
    return true;
}

void SackBitmap::advance(unsigned steps) {
    // Shifting a 32-bit value by 32 or more is undefined behaviour in C++, so handle it explicitly.
    if (steps >= BIT_COUNT) bits_ = 0;
    else bits_ >>= steps;
}

bool SackBitmap::seqToBit(uint32_t ack_num, uint32_t seq, unsigned& bit_out) {
    int32_t distance = seqDiff(seq, ack_num);            // modular distance, correct across wrap-around
    if (distance < 1 || distance > static_cast<int32_t>(BIT_COUNT)) return false;
    bit_out = static_cast<unsigned>(distance - 1);
    return true;
}

bool SackBitmap::testSeq(uint32_t ack_num, uint32_t seq) const {
    unsigned bit = 0;
    return seqToBit(ack_num, seq, bit) && testBit(bit);
}

bool SackBitmap::setSeq(uint32_t ack_num, uint32_t seq) {
    unsigned bit = 0;
    return seqToBit(ack_num, seq, bit) && setBit(bit);
}

std::vector<uint8_t> SackBitmap::encode() const {
    return std::vector<uint8_t>{static_cast<uint8_t>(bits_ >> 24), static_cast<uint8_t>((bits_ >> 16) & 0xFF),
                                static_cast<uint8_t>((bits_ >> 8) & 0xFF), static_cast<uint8_t>(bits_ & 0xFF)};
}

bool SackBitmap::decode(const uint8_t* data, size_t length, SackBitmap& out) {
    if (data == nullptr || length != 4) return false;
    out.bits_ = (static_cast<uint32_t>(data[0]) << 24) | (static_cast<uint32_t>(data[1]) << 16) |
                (static_cast<uint32_t>(data[2]) << 8) | static_cast<uint32_t>(data[3]);
    return true;
}

bool SackBitmap::decode(const std::vector<uint8_t>& payload, SackBitmap& out) {
    return decode(payload.data(), payload.size(), out);
}

} // namespace p2p
