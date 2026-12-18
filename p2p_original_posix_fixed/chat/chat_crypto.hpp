#pragma once
/**
 * chat_crypto.hpp -
 *
 * GOAL     Nobody who sniffs the network (or a node without the passphrase) can read, change or replay chat text.
 * IDEA     A shared passphrase -> keys. Every message is encrypted with a keystream built from HMAC-SHA256
 *          (a "stream cipher"), then authenticated with another HMAC-SHA256 (encrypt-then-MAC).
 *          Only SHA-256 / HMAC / PBKDF2 from reliability/include/auth.hpp are used (code the team already has).
 *
 *   group_key  = PBKDF2-HMAC-SHA256(passphrase, "p2p-udp-group-key-v1", 20000 rounds)      (deriveGroupKey, M1)
 *   k_enc      = HMAC(group_key, "p2p-chat-enc-v1")           separate keys for encryption and authentication
 *   k_mac      = HMAC(group_key, "p2p-chat-mac-v1")
 *   nonce      = 12 random bytes, new for EVERY message
 *   keystream  = HMAC(k_enc, nonce || counter0) || HMAC(k_enc, nonce || counter1) || ...    (32 bytes per block)
 *   ciphertext = plaintext XOR keystream
 *   tag        = first 16 bytes of HMAC(k_mac, "E1" || private-flag || nonce || ciphertext)
 *   on the wire (still plain ASCII text, so the protocol's "CHAT_MSG = text" rule holds):
 *                "E1:" + base64( nonce || ciphertext || tag )
 *
 * The receiver checks the tag FIRST (constant time). Wrong key, modified bytes, or a changed private/group flag
 * => rejected, nothing is decrypted or shown.  A repeated nonce => replayed message (checked in chat.cpp).
 * Limits (say them in the viva): one shared key for the whole group, so any member can read or forge any message
 * (private messages are not secret from other members); no forward secrecy; strength = strength of the passphrase.
 */
#include "auth.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <random>
#include <string>
#include <vector>

namespace p2p::chat::crypto {

constexpr size_t NONCE_SIZE = 12;
constexpr size_t TAG_SIZE = 16;
constexpr const char* WIRE_PREFIX = "E1:";

// ------------------------------------------------------------------ base64 (RFC 4648, strict)
inline std::string base64Encode(const uint8_t* d, size_t n) {
    static const char* A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve((n + 2) / 3 * 4);
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = static_cast<uint32_t>(d[i]) << 16;
        if (i + 1 < n) v |= static_cast<uint32_t>(d[i + 1]) << 8;
        if (i + 2 < n) v |= d[i + 2];
        out += A[(v >> 18) & 63];
        out += A[(v >> 12) & 63];
        out += (i + 1 < n) ? A[(v >> 6) & 63] : '=';
        out += (i + 2 < n) ? A[v & 63] : '=';
    }
    return out;
}

// Accepts only canonical base64 (multiple of 4 characters, padding only at the end, no spaces).
inline bool base64Decode(const std::string& s, std::vector<uint8_t>& out) {
    auto val = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };
    out.clear();
    if (s.size() % 4 != 0) return false;
    for (size_t i = 0; i < s.size(); i += 4) {
        const bool last = (i + 4 == s.size());
        int a = val(s[i]), b = val(s[i + 1]);
        int c = (s[i + 2] == '=') ? -2 : val(s[i + 2]);
        int d = (s[i + 3] == '=') ? -2 : val(s[i + 3]);
        if (a < 0 || b < 0 || c == -1 || d == -1) return false;
        if ((c == -2 || d == -2) && !last) return false;              // padding only in the final group
        if (c == -2 && d != -2) return false;                          // "x=y" is invalid
        uint32_t v = (static_cast<uint32_t>(a) << 18) | (static_cast<uint32_t>(b) << 12) |
                     (static_cast<uint32_t>(c < 0 ? 0 : c) << 6) | static_cast<uint32_t>(d < 0 ? 0 : d);
        out.push_back(static_cast<uint8_t>(v >> 16));
        if (c != -2) out.push_back(static_cast<uint8_t>(v >> 8));
        if (d != -2) out.push_back(static_cast<uint8_t>(v));
    }
    return base64Encode(out.data(), out.size()) == s;                  // reject non-canonical encodings
}

// ------------------------------------------------------------------ random bytes (operating system source)
inline void randomBytes(uint8_t* out, size_t n) {
    if (FILE* f = std::fopen("/dev/urandom", "rb")) {
        size_t got = std::fread(out, 1, n, f);
        std::fclose(f);
        if (got == n) return;
    }
    std::random_device rd;                                              // fallback
    for (size_t i = 0; i < n; i++) out[i] = static_cast<uint8_t>(rd());
}

enum class OpenStatus { OK, NOT_ENCRYPTED, BAD_FORMAT, BAD_TAG };

inline const char* openStatusName(OpenStatus s) {
    switch (s) {
        case OpenStatus::OK: return "ok";
        case OpenStatus::NOT_ENCRYPTED: return "not encrypted";
        case OpenStatus::BAD_FORMAT: return "bad format";
        case OpenStatus::BAD_TAG: return "wrong key or modified";
    }
    return "?";
}

class ChatCipher {
public:
    explicit ChatCipher(const std::string& passphrase) {
        const std::vector<uint8_t> group_key = deriveGroupKey(passphrase);       // PBKDF2, 20000 rounds
        k_enc_ = derive(group_key, "p2p-chat-enc-v1");
        k_mac_ = derive(group_key, "p2p-chat-mac-v1");
        const Sha256Digest check = hmacSha256(group_key, reinterpret_cast<const uint8_t*>("p2p-chat-check-v1"), 17);
        char buf[8];
        std::snprintf(buf, sizeof buf, "%02x%02x%02x", check[0], check[1], check[2]);
        check_code_ = buf;
    }

    static bool looksEncrypted(const std::string& text) { return text.compare(0, 3, WIRE_PREFIX) == 0; }

    // 6 hex characters: equal on two nodes <=> same passphrase (does not reveal the key). Compare it aloud.
    const std::string& keyCheckCode() const { return check_code_; }

    std::string seal(const std::string& plaintext, bool is_private) const {
        uint8_t nonce[NONCE_SIZE];
        randomBytes(nonce, NONCE_SIZE);
        return sealWithNonce(plaintext, is_private, nonce);
    }

    // The nonce must be NEW for every message; the parameter exists so tests can check a known answer.
    std::string sealWithNonce(const std::string& plaintext, bool is_private, const uint8_t nonce[NONCE_SIZE]) const {
        std::vector<uint8_t> blob(NONCE_SIZE + plaintext.size() + TAG_SIZE);
        std::memcpy(blob.data(), nonce, NONCE_SIZE);
        xorKeystream(nonce, reinterpret_cast<const uint8_t*>(plaintext.data()), blob.data() + NONCE_SIZE, plaintext.size());
        const Sha256Digest tag = computeTag(is_private, blob.data(), blob.data() + NONCE_SIZE, plaintext.size());
        std::memcpy(blob.data() + NONCE_SIZE + plaintext.size(), tag.data(), TAG_SIZE);
        return std::string(WIRE_PREFIX) + base64Encode(blob.data(), blob.size());
    }

    // Verifies the tag first; only an authentic message is decrypted. nonce_out (optional) receives the 12 nonce bytes.
    OpenStatus open(const std::string& wire, bool is_private, std::string& plaintext, std::string* nonce_out = nullptr) const {
        if (!looksEncrypted(wire)) return OpenStatus::NOT_ENCRYPTED;
        std::vector<uint8_t> blob;
        if (!base64Decode(wire.substr(3), blob) || blob.size() < NONCE_SIZE + TAG_SIZE) return OpenStatus::BAD_FORMAT;
        const size_t n = blob.size() - NONCE_SIZE - TAG_SIZE;
        const uint8_t* nonce = blob.data();
        const uint8_t* ct = blob.data() + NONCE_SIZE;
        const Sha256Digest expect = computeTag(is_private, nonce, ct, n);
        if (!constantTimeEqual(expect.data(), ct + n, TAG_SIZE)) return OpenStatus::BAD_TAG;   // wrong key / tampered
        std::string out(n, '\0');
        xorKeystream(nonce, ct, reinterpret_cast<uint8_t*>(&out[0]), n);
        plaintext = std::move(out);
        if (nonce_out) nonce_out->assign(reinterpret_cast<const char*>(nonce), NONCE_SIZE);
        return OpenStatus::OK;
    }

private:
    static std::vector<uint8_t> derive(const std::vector<uint8_t>& key, const char* label) {
        const Sha256Digest d = hmacSha256(key, reinterpret_cast<const uint8_t*>(label), std::strlen(label));
        return std::vector<uint8_t>(d.begin(), d.end());
    }

    // keystream block i = HMAC(k_enc, nonce || i as 4 big-endian bytes); XOR it with the data
    void xorKeystream(const uint8_t* nonce, const uint8_t* in, uint8_t* out, size_t n) const {
        uint8_t msg[NONCE_SIZE + 4];
        std::memcpy(msg, nonce, NONCE_SIZE);
        for (size_t off = 0, counter = 0; off < n; off += 32, counter++) {
            msg[NONCE_SIZE]     = static_cast<uint8_t>(counter >> 24);
            msg[NONCE_SIZE + 1] = static_cast<uint8_t>(counter >> 16);
            msg[NONCE_SIZE + 2] = static_cast<uint8_t>(counter >> 8);
            msg[NONCE_SIZE + 3] = static_cast<uint8_t>(counter);
            const Sha256Digest block = hmacSha256(k_enc_, msg, sizeof msg);
            const size_t len = (n - off < 32) ? n - off : 32;
            for (size_t i = 0; i < len; i++) out[off + i] = static_cast<uint8_t>(in[off + i] ^ block[i]);
        }
    }

    // tag = HMAC(k_mac, "E1" || private flag || nonce || ciphertext), cut to 16 bytes (the first 16 are compared)
    Sha256Digest computeTag(bool is_private, const uint8_t* nonce, const uint8_t* ct, size_t n) const {
        std::vector<uint8_t> msg;
        msg.reserve(3 + NONCE_SIZE + n);
        msg.push_back('E');
        msg.push_back('1');
        msg.push_back(is_private ? 1 : 0);
        msg.insert(msg.end(), nonce, nonce + NONCE_SIZE);
        msg.insert(msg.end(), ct, ct + n);
        return hmacSha256(k_mac_, msg.data(), msg.size());
    }

    std::vector<uint8_t> k_enc_, k_mac_;
    std::string check_code_;
};

}  // namespace p2p::chat::crypto
