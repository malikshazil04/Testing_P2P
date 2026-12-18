#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace p2p::storage {

constexpr std::size_t SHA256_DIGEST_LEN = 32;
constexpr std::size_t DEFAULT_CHUNK_SIZE = 65536; // 64 KB
constexpr uint64_t MAX_SHARED_FILE_SIZE = 128ULL * 1024 * 1024;
constexpr uint32_t MAX_FILE_CHUNKS = 2048;
constexpr size_t MAX_CATALOG_FILES = 128;
constexpr uint64_t MAX_STORE_BYTES = 2ULL * 1024 * 1024 * 1024;
constexpr std::size_t MIN_SHARED_FILE_SIZE = 2 * 1024 * 1024; // 2 MB

using Sha256Hash = std::array<uint8_t, SHA256_DIGEST_LEN>;
using PeerID = uint32_t;

struct ChunkInfo {
    uint32_t index = 0;
    uint32_t size = 0;
    Sha256Hash sha256{};
};

struct FileMetadata {
    Sha256Hash file_id{};
    std::string filename;
    uint64_t file_size = 0;
    uint32_t chunk_size = DEFAULT_CHUNK_SIZE;
    uint32_t total_chunks = 0;
    std::vector<ChunkInfo> chunks;
    std::vector<Sha256Hash> chunk_hashes;

    bool is_valid() const {
        if (chunk_size != DEFAULT_CHUNK_SIZE || filename.empty() || filename.size()>240 || !file_size || file_size>MAX_SHARED_FILE_SIZE || !total_chunks || total_chunks>MAX_FILE_CHUNKS) return false;
        const uint64_t expected = file_size / chunk_size + (file_size % chunk_size != 0);
        return expected == total_chunks && (chunks.empty() || chunks.size() == total_chunks) &&
               (chunk_hashes.empty() || chunk_hashes.size() == total_chunks);
    }
};

} // namespace p2p::storage
