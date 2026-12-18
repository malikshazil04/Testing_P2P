#pragma once

#include <cstddef>
#include <cstdint>
#include <list>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace p2p::storage {

struct ChunkKey {
    std::string file_id;
    uint32_t chunk_index;

    bool operator==(const ChunkKey& other) const {
        return chunk_index == other.chunk_index && file_id == other.file_id;
    }
};

struct ChunkKeyHash {
    size_t operator()(const ChunkKey& k) const {
        size_t h1 = std::hash<std::string>{}(k.file_id);
        size_t h2 = std::hash<uint32_t>{}(k.chunk_index);
        return h1 ^ (h2 + 0x9e3779b97f4a7c15ULL + (h1 << 6) + (h1 >> 2));
    }
};

class ChunkStore {
public:
    explicit ChunkStore(uint32_t peer_id, size_t max_cache_bytes = 512ULL * 1024 * 1024);

    // Stores chunk bytes atomically; rejects writes when quota is exceeded.
    // evicted_keys is retained for source compatibility; no automatic eviction.
    bool put_chunk(
        const std::string& file_id,
        uint32_t chunk_index,
        const std::vector<uint8_t>& data,
        std::vector<ChunkKey>* evicted_keys = nullptr);

    // Reads chunk bytes from disk and marks the chunk as Most Recently Used.
    bool get_chunk(
        const std::string& file_id,
        uint32_t chunk_index,
        std::vector<uint8_t>& out_data);

    bool has_chunk(const std::string& file_id, uint32_t chunk_index) const;
    size_t used_bytes() const;
    size_t chunk_count() const;

private:
    struct CacheEntry {
        ChunkKey key;
        size_t size_bytes;
        std::string file_path;
    };

    std::string make_chunk_path(const std::string& file_id, uint32_t chunk_index) const;
    void ensure_storage_dir() const;

    uint32_t peer_id_;
    size_t max_cache_bytes_;
    size_t current_bytes_;
    std::string base_dir_;

    mutable std::mutex mutex_;
    std::list<CacheEntry> lru_list_;
    std::unordered_map<ChunkKey, std::list<CacheEntry>::iterator, ChunkKeyHash> index_;
};

} // namespace p2p::storage