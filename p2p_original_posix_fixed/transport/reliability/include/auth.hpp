// auth.hpp -- SHA-256, HMAC-SHA256, PBKDF2 and helpers used for optional packet authentication
//
// SHA-256 is also what the file-sharing module should use for FILE_MANIFEST.sha256 (whole-file integrity).
//
// WHAT THIS GIVES YOU (and what it does not):
//   * HMAC tags let a receiver check that a datagram was produced by someone who knows the GROUP KEY.
//     Outsiders (no key) cannot forge DATA / DATA_ACK / control packets or recompute a valid tag after
//     modifying a packet.
//   * It is a SHARED-KEY scheme: every member who knows the key can impersonate every other member.
//   * Nothing here encrypts anything. The ENC flag is NOT implemented.
//   * The group key is never hard-coded: the application obtains a passphrase at run time
//     (command line / environment / prompt) and calls deriveGroupKey().
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace p2p {

constexpr size_t SHA256_DIGEST_SIZE = 32;
constexpr size_t HMAC_TAG_SIZE = 8;      // wire tag = HMAC-SHA256 truncated to 8 bytes (2^-64 forgery chance per try)

using Sha256Digest = std::array<uint8_t, SHA256_DIGEST_SIZE>;

// Incremental SHA-256 (for hashing a big file chunk by chunk).
class Sha256 {
public:
    Sha256();
    void update(const uint8_t* data, size_t length);
    Sha256Digest finish();                // the object must not be used after finish()
private:
    void processBlock(const uint8_t* block);
    uint32_t state_[8];
    uint8_t buffer_[64];
    size_t buffer_length_ = 0;
    uint64_t total_length_ = 0;
};

Sha256Digest sha256(const uint8_t* data, size_t length);
Sha256Digest sha256(const std::vector<uint8_t>& data);

Sha256Digest hmacSha256(const uint8_t* key, size_t key_length, const uint8_t* data, size_t data_length);
Sha256Digest hmacSha256(const std::vector<uint8_t>& key, const uint8_t* data, size_t data_length);

// PBKDF2-HMAC-SHA256 (RFC 8018), derives `out_length` bytes from a passphrase.
std::vector<uint8_t> pbkdf2HmacSha256(const std::string& passphrase, const uint8_t* salt, size_t salt_length,
                                      uint32_t iterations, size_t out_length);

// 32-byte group key from a run-time passphrase. Every member must type the same passphrase.
// (A fixed protocol salt + 20000 iterations slows offline guessing; a weak passphrase is still weak.)
std::vector<uint8_t> deriveGroupKey(const std::string& passphrase);

// Comparison whose running time does not depend on where the first difference is.
bool constantTimeEqual(const uint8_t* a, const uint8_t* b, size_t length);

} // namespace p2p
