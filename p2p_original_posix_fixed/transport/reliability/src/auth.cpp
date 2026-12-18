#include "auth.hpp"

#include <cstring>

namespace p2p {

namespace {

const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

inline uint32_t rotr(uint32_t x, unsigned n) { return (x >> n) | (x << (32 - n)); }

constexpr size_t BLOCK_SIZE = 64;

} // namespace

// ---------------------------------------------------------------- SHA-256
Sha256::Sha256() {
    static const uint32_t init[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                     0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    std::memcpy(state_, init, sizeof(state_));
    std::memset(buffer_, 0, sizeof(buffer_));
}

void Sha256::processBlock(const uint8_t* block) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = (static_cast<uint32_t>(block[4 * i]) << 24) | (static_cast<uint32_t>(block[4 * i + 1]) << 16) |
               (static_cast<uint32_t>(block[4 * i + 2]) << 8) | static_cast<uint32_t>(block[4 * i + 3]);
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = state_[0], b = state_[1], c = state_[2], d = state_[3];
    uint32_t e = state_[4], f = state_[5], g = state_[6], h = state_[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + S1 + ch + K[i] + w[i];
        uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    state_[0] += a; state_[1] += b; state_[2] += c; state_[3] += d;
    state_[4] += e; state_[5] += f; state_[6] += g; state_[7] += h;
}

void Sha256::update(const uint8_t* data, size_t length) {
    if (data == nullptr || length == 0) return;
    total_length_ += length;
    while (length > 0) {
        size_t take = BLOCK_SIZE - buffer_length_;
        if (take > length) take = length;
        std::memcpy(buffer_ + buffer_length_, data, take);
        buffer_length_ += take; data += take; length -= take;
        if (buffer_length_ == BLOCK_SIZE) { processBlock(buffer_); buffer_length_ = 0; }
    }
}

Sha256Digest Sha256::finish() {
    const uint64_t bit_length = total_length_ * 8;
    const uint8_t one = 0x80;
    update(&one, 1);
    const uint8_t zero = 0;
    while (buffer_length_ != 56) update(&zero, 1);
    uint8_t length_bytes[8];
    for (int i = 0; i < 8; i++) length_bytes[i] = static_cast<uint8_t>(bit_length >> (56 - 8 * i));
    update(length_bytes, 8);
    Sha256Digest out;
    for (int i = 0; i < 8; i++) {
        out[4 * i] = static_cast<uint8_t>(state_[i] >> 24);
        out[4 * i + 1] = static_cast<uint8_t>(state_[i] >> 16);
        out[4 * i + 2] = static_cast<uint8_t>(state_[i] >> 8);
        out[4 * i + 3] = static_cast<uint8_t>(state_[i]);
    }
    return out;
}

Sha256Digest sha256(const uint8_t* data, size_t length) {
    Sha256 h;
    h.update(data, length);
    return h.finish();
}

Sha256Digest sha256(const std::vector<uint8_t>& data) { return sha256(data.data(), data.size()); }

// ---------------------------------------------------------------- HMAC-SHA256 (RFC 2104)
Sha256Digest hmacSha256(const uint8_t* key, size_t key_length, const uint8_t* data, size_t data_length) {
    uint8_t block_key[BLOCK_SIZE];
    std::memset(block_key, 0, sizeof(block_key));
    if (key_length > BLOCK_SIZE) {                 // long keys are hashed first
        Sha256Digest hashed = sha256(key, key_length);
        std::memcpy(block_key, hashed.data(), hashed.size());
    } else if (key != nullptr && key_length > 0) {
        std::memcpy(block_key, key, key_length);
    }
    uint8_t ipad[BLOCK_SIZE], opad[BLOCK_SIZE];
    for (size_t i = 0; i < BLOCK_SIZE; i++) { ipad[i] = block_key[i] ^ 0x36; opad[i] = block_key[i] ^ 0x5c; }

    Sha256 inner;
    inner.update(ipad, BLOCK_SIZE);
    inner.update(data, data_length);
    Sha256Digest inner_digest = inner.finish();

    Sha256 outer;
    outer.update(opad, BLOCK_SIZE);
    outer.update(inner_digest.data(), inner_digest.size());
    return outer.finish();
}

Sha256Digest hmacSha256(const std::vector<uint8_t>& key, const uint8_t* data, size_t data_length) {
    return hmacSha256(key.data(), key.size(), data, data_length);
}

// ---------------------------------------------------------------- PBKDF2-HMAC-SHA256 (RFC 8018)
std::vector<uint8_t> pbkdf2HmacSha256(const std::string& passphrase, const uint8_t* salt, size_t salt_length,
                                      uint32_t iterations, size_t out_length) {
    std::vector<uint8_t> out;
    if (iterations == 0) iterations = 1;
    const uint8_t* pw = reinterpret_cast<const uint8_t*>(passphrase.data());
    for (uint32_t block = 1; out.size() < out_length; block++) {
        std::vector<uint8_t> msg(salt, salt + salt_length);
        msg.push_back(static_cast<uint8_t>(block >> 24)); msg.push_back(static_cast<uint8_t>(block >> 16));
        msg.push_back(static_cast<uint8_t>(block >> 8)); msg.push_back(static_cast<uint8_t>(block));
        Sha256Digest u = hmacSha256(pw, passphrase.size(), msg.data(), msg.size());
        Sha256Digest t = u;
        for (uint32_t i = 1; i < iterations; i++) {
            u = hmacSha256(pw, passphrase.size(), u.data(), u.size());
            for (size_t j = 0; j < t.size(); j++) t[j] ^= u[j];
        }
        for (size_t j = 0; j < t.size() && out.size() < out_length; j++) out.push_back(t[j]);
    }
    return out;
}

std::vector<uint8_t> deriveGroupKey(const std::string& passphrase) {
    static const char salt[] = "p2p-udp-group-key-v1";
    return pbkdf2HmacSha256(passphrase, reinterpret_cast<const uint8_t*>(salt), sizeof(salt) - 1, 20000, 32);
}

bool constantTimeEqual(const uint8_t* a, const uint8_t* b, size_t length) {
    uint8_t difference = 0;
    for (size_t i = 0; i < length; i++) difference |= static_cast<uint8_t>(a[i] ^ b[i]);   // no early exit
    return difference == 0;
}

} // namespace p2p
