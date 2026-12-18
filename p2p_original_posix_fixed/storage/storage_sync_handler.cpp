#include "storage_sync_handler.hpp"
#include "disk_io.hpp"
#include <arpa/inet.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <limits>
#include <stdexcept>

namespace p2p::storage {

StorageSyncHandler::StorageSyncHandler(PeerID local_peer_id, FileCatalog& catalog, RdtSendFn rdt_send,
                                       ChunkStore* chunk_store)
    : local_peer_id_(local_peer_id),
      catalog_(catalog),
      rdt_send_(std::move(rdt_send)),
      chunk_store_(chunk_store) {}

std::string StorageSyncHandler::hash_to_hex(const Sha256Hash& hash) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(hash.size() * 2);
    for (uint8_t b : hash) {
        out.push_back(kHex[(b >> 4) & 0x0F]);
        out.push_back(kHex[b & 0x0F]);
    }
    return out;
}

void StorageSyncHandler::set_bit(std::vector<uint8_t>& bitmask, uint32_t chunk_index) const {
    if(chunk_index>=MAX_FILE_CHUNKS)throw std::out_of_range("chunk index");
    const size_t byte_idx = chunk_index / 8;
    const uint8_t bit_mask = static_cast<uint8_t>(1u << (chunk_index % 8));
    if (bitmask.size() <= byte_idx) {
        bitmask.resize(byte_idx + 1, 0);
    }
    bitmask[byte_idx] |= bit_mask;
}

void StorageSyncHandler::push_chunk_to_peer(PeerID target_peer, const Sha256Hash& file_id, uint32_t chunk_index) {
    if (!chunk_store_ || !rdt_send_) return;

    const std::string hex_id = hash_to_hex(file_id);
    std::vector<uint8_t> chunk_bytes;
    if (!chunk_store_->get_chunk(hex_id, chunk_index, chunk_bytes)) {
        return;
    }

    auto push_payload = serialize_replica_push(file_id, chunk_index, chunk_bytes);
    rdt_send_(target_peer, kReplicaPushMsgType, push_payload);
}

void StorageSyncHandler::on_peer_joined(PeerID new_peer_id) {
    on_peer_joined(new_peer_id, {});
}

void StorageSyncHandler::on_peer_joined(PeerID new_peer_id, const std::vector<PeerCandidate>& active_peers) {
    if (!rdt_send_ || new_peer_id == local_peer_id_) return;
    known_peers_.insert(new_peer_id);

    for (const FileMetadata& meta : catalog_.get_all_files()) {
        const auto local_bitfield = catalog_.build_local_bitfield(meta.file_id);
        const auto cache_key = std::make_pair(new_peer_id, meta.file_id);
        auto sent_it = last_sent_bitfields_.find(cache_key);
        if (sent_it == last_sent_bitfields_.end() || sent_it->second != local_bitfield) {
            rdt_send_(new_peer_id, kFileAnnounceMsgType, serialize_file_announce(meta));
            if (!local_bitfield.empty()) {
                rdt_send_(new_peer_id, kBitfieldMsgType, serialize_bitfield(meta.file_id, local_bitfield));
            }
            last_sent_bitfields_[cache_key] = local_bitfield;
        }

        if (!chunk_store_ || active_peers.empty()) continue;

        const std::string hex_id = hash_to_hex(meta.file_id);
        for (uint32_t idx = 0; idx < meta.total_chunks; ++idx) {
            auto holders = catalog_.get_chunk_holders(meta.file_id, idx);
            if (holders.count(new_peer_id) > 0) continue;
            if (holders.size() >= ChunkLocationMap::MIN_REPLICATION_FACTOR) continue;
            if (!chunk_store_->has_chunk(hex_id, idx)) continue;

            auto targets = ReplicaPlacer::select_targets(
                hex_id, idx, local_peer_id_, active_peers, ChunkLocationMap::MIN_REPLICATION_FACTOR);
            for (const auto& target : targets) {
                if (target.peer_id == new_peer_id) {
                    push_chunk_to_peer(new_peer_id, meta.file_id, idx);
                    break;
                }
            }
        }
    }
}

void StorageSyncHandler::on_graceful_leave(const std::vector<PeerCandidate>& remaining_peers) {
    if (!chunk_store_ || !rdt_send_ || remaining_peers.empty()) return;
    for (const auto& p : remaining_peers) {
        if (p.peer_id != local_peer_id_) known_peers_.insert(p.peer_id);
    }

    for (const FileMetadata& meta : catalog_.get_all_files()) {
        const std::string hex_id = hash_to_hex(meta.file_id);
        for (uint32_t idx = 0; idx < meta.total_chunks; ++idx) {
            if (!chunk_store_->has_chunk(hex_id, idx)) continue;

            auto holders = catalog_.get_chunk_holders(meta.file_id, idx);
            holders.erase(local_peer_id_);

            // A graceful shutdown is the last chance to avoid stranding chunks. Copy to every
            // surviving peer before LEAVE; normal HRW placement can rebalance afterward.
            for (const auto& target : remaining_peers) {
                if (target.peer_id == local_peer_id_) continue;
                rdt_send_(target.peer_id, kFileAnnounceMsgType, serialize_file_announce(meta));
                push_chunk_to_peer(target.peer_id, meta.file_id, idx);
                holders.insert(target.peer_id);
            }
        }
    }
}

void StorageSyncHandler::on_storage_control_packet(
    PeerID sender_id,
    uint8_t msg_type,
    const std::vector<uint8_t>& payload
) {
    if(sender_id==local_peer_id_||!known_peers_.count(sender_id))return;
    try {
        if (msg_type == kFileAnnounceMsgType) {
            catalog_.upsert_remote_file(deserialize_file_announce(payload), sender_id);
        } else if (msg_type == kBitfieldMsgType) {
            Sha256Hash file_id;
            std::vector<uint8_t> bitmask;
            deserialize_bitfield(payload, file_id, bitmask);
            catalog_.update_peer_bitfield(file_id, sender_id, bitmask);
        } else if (msg_type == kReplicaPushMsgType) {
            Sha256Hash file_id;
            uint32_t chunk_index = 0;
            std::vector<uint8_t> chunk_data;
            deserialize_replica_push(payload, file_id, chunk_index, chunk_data);

            bool valid=false;
            for(const auto& meta:catalog_.get_all_files())if(meta.file_id==file_id&&chunk_index<meta.total_chunks&&chunk_index<meta.chunk_hashes.size()){
                const auto n=std::min<uint64_t>(meta.chunk_size,meta.file_size-uint64_t(chunk_index)*meta.chunk_size);
                valid=chunk_data.size()==n&&meta.chunk_hashes[chunk_index]!=Sha256Hash{}&&FileChunker::verify_chunk(chunk_data,meta.chunk_hashes[chunk_index]);
            }
            if(!valid||!chunk_store_||!chunk_store_->put_chunk(hash_to_hex(file_id),chunk_index,chunk_data))return;
            catalog_.set_peer_chunk(file_id,chunk_index,local_peer_id_,true);

            if (rdt_send_) {
                auto have_payload = serialize_chunk_have(file_id, chunk_index);
                std::set<PeerID> notify_peers = known_peers_;
                auto holders = catalog_.get_file_holders(file_id);
                notify_peers.insert(holders.begin(), holders.end());
                notify_peers.insert(sender_id);
                for (PeerID p : notify_peers) {
                    if (p != local_peer_id_) {
                        rdt_send_(p, kChunkHaveMsgType, have_payload);
                    }
                }
            }
        } else if (msg_type == kChunkHaveMsgType) {
            Sha256Hash file_id;
            uint32_t chunk_index = 0;
            deserialize_chunk_have(payload, file_id, chunk_index);

            catalog_.set_peer_chunk(file_id,chunk_index,sender_id,true);
        }
    } catch (const std::exception&) {
        // Ignore malformed storage-control packets.
    }
}

std::vector<uint8_t> StorageSyncHandler::serialize_file_announce(const FileMetadata& meta) {
    if (meta.filename.size() > std::numeric_limits<uint16_t>::max()) {
        throw std::length_error("filename too long for file announcement");
    }

    std::vector<uint8_t> payload;
    payload.reserve(50 + meta.filename.size());
    payload.insert(payload.end(), meta.file_id.begin(), meta.file_id.end());

    uint64_t file_size = meta.file_size;
    for (int shift = 56; shift >= 0; shift -= 8) {
        payload.push_back(static_cast<uint8_t>((file_size >> shift) & 0xff));
    }

    uint32_t chunk_size = htonl(meta.chunk_size);
    const auto* chunk_bytes = reinterpret_cast<const uint8_t*>(&chunk_size);
    payload.insert(payload.end(), chunk_bytes, chunk_bytes + sizeof(chunk_size));

    uint32_t total_chunks = htonl(meta.total_chunks);
    const auto* chunks_bytes = reinterpret_cast<const uint8_t*>(&total_chunks);
    payload.insert(payload.end(), chunks_bytes, chunks_bytes + sizeof(total_chunks));

    uint16_t name_length = htons(static_cast<uint16_t>(meta.filename.size()));
    const auto* name_bytes = reinterpret_cast<const uint8_t*>(&name_length);
    payload.insert(payload.end(), name_bytes, name_bytes + sizeof(name_length));
    payload.insert(payload.end(), meta.filename.begin(), meta.filename.end());

    return payload;
}

FileMetadata StorageSyncHandler::deserialize_file_announce(const std::vector<uint8_t>& payload) {
    constexpr size_t fixed_size = 32 + 8 + 4 + 4 + 2;
    if (payload.size() < fixed_size) {
        throw std::invalid_argument("truncated file announcement");
    }

    FileMetadata meta;
    std::copy_n(payload.begin(), 32, meta.file_id.begin());

    size_t offset = 32;
    meta.file_size = 0;
    for (size_t i = 0; i < 8; ++i) {
        meta.file_size = (meta.file_size << 8) | payload[offset + i];
    }
    offset += 8;

    uint32_t chunk_size;
    std::memcpy(&chunk_size, payload.data() + offset, sizeof(chunk_size));
    meta.chunk_size = ntohl(chunk_size);
    offset += 4;

    uint32_t total_chunks;
    std::memcpy(&total_chunks, payload.data() + offset, sizeof(total_chunks));
    meta.total_chunks = ntohl(total_chunks);
    offset += 4;

    uint16_t name_length;
    std::memcpy(&name_length, payload.data() + offset, sizeof(name_length));
    name_length = ntohs(name_length);
    offset += 2;

    if (payload.size() != fixed_size + name_length) {
        throw std::invalid_argument("invalid file announcement length");
    }

    meta.filename.assign(payload.begin() + offset, payload.end());
    if(!meta.is_valid()||!disk::safe_basename(meta.filename))throw std::invalid_argument("invalid file metadata");
    return meta;
}

std::vector<uint8_t> StorageSyncHandler::serialize_bitfield(
    const Sha256Hash& file_id,
    const std::vector<uint8_t>& bitmask
) {
    if (bitmask.size() > std::numeric_limits<uint16_t>::max()) {
        throw std::length_error("bitfield too long");
    }

    std::vector<uint8_t> payload;
    payload.reserve(34 + bitmask.size());
    payload.insert(payload.end(), file_id.begin(), file_id.end());

    uint16_t bitmask_length = htons(static_cast<uint16_t>(bitmask.size()));
    const auto* length_bytes = reinterpret_cast<const uint8_t*>(&bitmask_length);
    payload.insert(payload.end(), length_bytes, length_bytes + sizeof(bitmask_length));
    payload.insert(payload.end(), bitmask.begin(), bitmask.end());
    return payload;
}

void StorageSyncHandler::deserialize_bitfield(
    const std::vector<uint8_t>& payload,
    Sha256Hash& out_file_id,
    std::vector<uint8_t>& out_bitmask
) {
    if (payload.size() < 34) {
        throw std::invalid_argument("truncated bitfield");
    }

    out_file_id = {};
    std::copy_n(payload.begin(), 32, out_file_id.begin());

    uint16_t bitmask_length;
    std::memcpy(&bitmask_length, payload.data() + 32, sizeof(bitmask_length));
    bitmask_length = ntohs(bitmask_length);

    if (payload.size() != 34u + static_cast<size_t>(bitmask_length)) {
        throw std::invalid_argument("invalid bitfield length");
    }

    out_bitmask.assign(payload.begin() + 34, payload.end());
}

std::vector<uint8_t> StorageSyncHandler::serialize_replica_push(
    const Sha256Hash& file_id,
    uint32_t chunk_index,
    const std::vector<uint8_t>& chunk_data
) {
    std::vector<uint8_t> payload;
    payload.reserve(40 + chunk_data.size());
    payload.insert(payload.end(), file_id.begin(), file_id.end());

    uint32_t net_idx = htonl(chunk_index);
    const auto* idx_bytes = reinterpret_cast<const uint8_t*>(&net_idx);
    payload.insert(payload.end(), idx_bytes, idx_bytes + sizeof(net_idx));

    uint32_t net_len = htonl(static_cast<uint32_t>(chunk_data.size()));
    const auto* len_bytes = reinterpret_cast<const uint8_t*>(&net_len);
    payload.insert(payload.end(), len_bytes, len_bytes + sizeof(net_len));

    payload.insert(payload.end(), chunk_data.begin(), chunk_data.end());
    return payload;
}

void StorageSyncHandler::deserialize_replica_push(
    const std::vector<uint8_t>& payload,
    Sha256Hash& out_file_id,
    uint32_t& out_chunk_index,
    std::vector<uint8_t>& out_chunk_data
) {
    if (payload.size() < 40) {
        throw std::invalid_argument("truncated replica push");
    }

    std::copy_n(payload.begin(), 32, out_file_id.begin());

    uint32_t net_idx = 0;
    std::memcpy(&net_idx, payload.data() + 32, sizeof(net_idx));
    out_chunk_index = ntohl(net_idx);

    uint32_t net_len = 0;
    std::memcpy(&net_len, payload.data() + 36, sizeof(net_len));
    uint32_t data_len = ntohl(net_len);

    if (out_chunk_index>=MAX_FILE_CHUNKS||data_len>DEFAULT_CHUNK_SIZE||payload.size() != 40 + static_cast<size_t>(data_len)) {
        throw std::invalid_argument("invalid replica push length");
    }

    out_chunk_data.assign(payload.begin() + 40, payload.end());
}

std::vector<uint8_t> StorageSyncHandler::serialize_chunk_have(
    const Sha256Hash& file_id,
    uint32_t chunk_index
) {
    std::vector<uint8_t> payload;
    payload.reserve(36);
    payload.insert(payload.end(), file_id.begin(), file_id.end());

    uint32_t net_idx = htonl(chunk_index);
    const auto* idx_bytes = reinterpret_cast<const uint8_t*>(&net_idx);
    payload.insert(payload.end(), idx_bytes, idx_bytes + sizeof(net_idx));
    return payload;
}

void StorageSyncHandler::deserialize_chunk_have(
    const std::vector<uint8_t>& payload,
    Sha256Hash& out_file_id,
    uint32_t& out_chunk_index
) {
    if (payload.size() != 36) {
        throw std::invalid_argument("invalid chunk have length");
    }

    std::copy_n(payload.begin(), 32, out_file_id.begin());

    uint32_t net_idx = 0;
    std::memcpy(&net_idx, payload.data() + 32, sizeof(net_idx));
    out_chunk_index = ntohl(net_idx);
}

} // namespace p2p::storage
