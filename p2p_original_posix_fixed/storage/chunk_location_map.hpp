#pragma once

#include "file_metadata.hpp"
#include <mutex>
#include <set>
#include <unordered_map>
#include <vector>

namespace p2p::storage {

class ChunkLocationMap {
public:
    static constexpr std::size_t MIN_REPLICATION_FACTOR = 2;

    void register_file(const FileMetadata& meta);
    void remove_file(const Sha256Hash& file_id);

    void add_replica(const Sha256Hash& file_id, uint32_t chunk_index, PeerID peer_id);
    void remove_replica(const Sha256Hash& file_id, uint32_t chunk_index, PeerID peer_id);
    void remove_peer_from_all(PeerID peer_id);

    std::set<PeerID> get_owners(const Sha256Hash& file_id, uint32_t chunk_index) const;
    std::size_t replica_count(const Sha256Hash& file_id, uint32_t chunk_index) const;
    bool is_adequately_replicated(const Sha256Hash& file_id, uint32_t chunk_index) const;
    std::vector<uint32_t> get_under_replicated_chunks(const Sha256Hash& file_id) const;

private:
    struct ChunkKey {
        Sha256Hash file_id;
        uint32_t chunk_index;
        bool operator==(const ChunkKey& other) const;
    };

    struct ChunkKeyHasher {
        std::size_t operator()(const ChunkKey& key) const noexcept;
        std::size_t operator()(const Sha256Hash& key) const noexcept;
    };

    mutable std::mutex mutex_;
    std::unordered_map<ChunkKey, std::set<PeerID>, ChunkKeyHasher> map_;
    std::unordered_map<Sha256Hash, uint32_t, ChunkKeyHasher> file_chunk_counts_;
};

} // namespace p2p::storage
