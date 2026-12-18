//hello
//This is the file for the SHA256 hashing algorithm implementation in C++. It provides functions to compute the SHA256 hash of input data. The implementation follows the standard SHA256 algorithm as defined by the National Institute of Standards and Technology (NIST).
// The code includes necessary headers, defines the SHA256 class, and implements the core functions for initializing, updating, and finalizing the hash computation. It also includes utility functions for converting data to and from hexadecimal representation.
#ifndef SHA256_HPP
#define SHA256_HPP

#include <cstdint>
#include <vector>
#include <string>
#include <iomanip>
#include <sstream>

class SHA256 {
public:
    SHA256();
    void update(const std::vector<uint8_t>& data);
    std::vector<uint8_t> final();
    static std::string to_hex(const std::vector<uint8_t>& hash);
    static std::vector<uint8_t> from_hex(const std::string& hex);

private:
    void transform(const uint8_t block[64]);
    std::vector<uint8_t> buffer;
    uint64_t total_length;
    std::vector<uint32_t> state;
    bool finalized;
};

inline SHA256::SHA256()
    : buffer(), total_length(0), state({
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    }), finalized(false) {
    buffer.reserve(64);
}

inline void SHA256::update(const std::vector<uint8_t>& data) {
    if (finalized) {
        buffer.clear();
        total_length = 0;
        state = {
            0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
            0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
        };
        finalized = false;
    }

    total_length += static_cast<uint64_t>(data.size());
    for (uint8_t byte : data) {
        buffer.push_back(byte);
        if (buffer.size() == 64) {
            transform(buffer.data());
            buffer.clear();
        }
    }
}

inline std::vector<uint8_t> SHA256::final() {
    if (!finalized) {
        buffer.push_back(0x80u);
        while (buffer.size() % 64 != 56)
            buffer.push_back(0u);

        uint64_t bit_length = total_length * 8u;
        for (int i = 7; i >= 0; --i)
            buffer.push_back(static_cast<uint8_t>((bit_length >> (i * 8)) & 0xffu));

        transform(buffer.data());
        finalized = true;
    }

    std::vector<uint8_t> hash;
    hash.reserve(32);
    for (uint32_t value : state) {
        for (int i = 24; i >= 0; i -= 8)
            hash.push_back(static_cast<uint8_t>((value >> i) & 0xffu));
    }
    return hash;
}

inline std::string SHA256::to_hex(const std::vector<uint8_t>& hash) {
    std::ostringstream out;
    out << std::hex << std::setfill('0');
    for (uint8_t byte : hash)
        out << std::setw(2) << static_cast<unsigned int>(byte);
    return out.str();
}

inline std::vector<uint8_t> SHA256::from_hex(const std::string& hex) {
    if (hex.size() % 2 != 0)
        return {};

    std::vector<uint8_t> bytes;
    bytes.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        unsigned int value;
        std::istringstream in(hex.substr(i, 2));
        in >> std::hex >> value;
        if (in.fail())
            return {};
        bytes.push_back(static_cast<uint8_t>(value));
    }
    return bytes;
}

inline void SHA256::transform(const uint8_t block[64]) {
    static const uint32_t k[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
        0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
        0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
        0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
        0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
        0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
        0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
        0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
        0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };

    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        int j = i * 4;
        w[i] = (static_cast<uint32_t>(block[j]) << 24)
             | (static_cast<uint32_t>(block[j + 1]) << 16)
             | (static_cast<uint32_t>(block[j + 2]) << 8)
             | static_cast<uint32_t>(block[j + 3]);
    }

    auto rotr = [](uint32_t x, unsigned int n) {
        return (x >> n) | (x << (32 - n));
    };
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

    for (int i = 0; i < 64; ++i) {
        uint32_t s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + s1 + ch + k[i] + w[i];
        uint32_t s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = s0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

#endif // SHA256_HPP
