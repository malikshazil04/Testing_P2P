#include "chunk_location_map.hpp"

#include <algorithm>

namespace p2p::storage {
bool ChunkLocationMap::ChunkKey::operator==(const ChunkKey& other) const {
    return chunk_index == other.chunk_index && file_id == other.file_id;
}

std::size_t ChunkLocationMap::ChunkKeyHasher::operator()(const ChunkKey& key) const noexcept {
    std::size_t hash = (*this)(key.file_id);
    hash ^= static_cast<std::size_t>(key.chunk_index) + 0x9e3779b9u + (hash << 6) + (hash >> 2);
    return hash;
}

std::size_t ChunkLocationMap::ChunkKeyHasher::operator()(const Sha256Hash& key) const noexcept {
    std::size_t hash = 1469598103934665603ULL;
    for (uint8_t byte : key) hash = (hash ^ byte) * 1099511628211ULL;
    return hash;
}

void ChunkLocationMap::register_file(const FileMetadata& meta) {
    std::lock_guard<std::mutex> lock(mutex_);
    if(!meta.is_valid())return;
    auto existing=file_chunk_counts_.find(meta.file_id);
    if(existing!=file_chunk_counts_.end()&&existing->second!=meta.total_chunks)return;
    file_chunk_counts_[meta.file_id] = meta.total_chunks;
    for (uint32_t i = 0; i < meta.total_chunks; ++i) map_.try_emplace(ChunkKey{meta.file_id, i});
}

void ChunkLocationMap::remove_file(const Sha256Hash& file_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    for (auto it = map_.begin(); it != map_.end();) {
        if (it->first.file_id == file_id) it = map_.erase(it); else ++it;
    }
    file_chunk_counts_.erase(file_id);
}

void ChunkLocationMap::add_replica(const Sha256Hash& file_id, uint32_t chunk_index, PeerID peer_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto count = file_chunk_counts_.find(file_id);
    if(count==file_chunk_counts_.end()||chunk_index>=count->second||!peer_id)return;
    map_[ChunkKey{file_id, chunk_index}].insert(peer_id);
}

void ChunkLocationMap::remove_replica(const Sha256Hash& file_id, uint32_t chunk_index, PeerID peer_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = map_.find(ChunkKey{file_id, chunk_index});
    if (it != map_.end()) it->second.erase(peer_id);
}

void ChunkLocationMap::remove_peer_from_all(PeerID peer_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    for (auto& entry : map_) entry.second.erase(peer_id);
}

std::set<PeerID> ChunkLocationMap::get_owners(const Sha256Hash& file_id, uint32_t chunk_index) const {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = map_.find(ChunkKey{file_id, chunk_index});
    return it == map_.end() ? std::set<PeerID>{} : it->second;
}

std::size_t ChunkLocationMap::replica_count(const Sha256Hash& file_id, uint32_t chunk_index) const {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = map_.find(ChunkKey{file_id, chunk_index});
    return it == map_.end() ? 0 : it->second.size();
}

bool ChunkLocationMap::is_adequately_replicated(const Sha256Hash& file_id, uint32_t chunk_index) const {
    return replica_count(file_id, chunk_index) >= MIN_REPLICATION_FACTOR;
}

std::vector<uint32_t> ChunkLocationMap::get_under_replicated_chunks(const Sha256Hash& file_id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<uint32_t> result;
    auto count = file_chunk_counts_.find(file_id);
    if (count == file_chunk_counts_.end()) return result;
    for (uint32_t i = 0; i < count->second; ++i) {
        auto it = map_.find(ChunkKey{file_id, i});
        if (it == map_.end() || it->second.size() < MIN_REPLICATION_FACTOR) result.push_back(i);
    }
    return result;
}

} // namespace p2p::storage
