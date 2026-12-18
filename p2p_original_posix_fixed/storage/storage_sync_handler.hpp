#pragma once

#include "chunk_store.hpp"
#include "file_catalog.hpp"
#include "replica_placer.hpp"
#include <cstdint>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace p2p::storage {

// Callback signature into the RDT / Transport layer (StreamID = 0, ACK_REQ = true)
using RdtSendFn = std::function<void(PeerID target_peer, uint8_t msg_type, const std::vector<uint8_t>& payload)>;

class StorageSyncHandler {
public:
    static constexpr uint8_t kFileAnnounceMsgType = 0x30;
    static constexpr uint8_t kBitfieldMsgType     = 0x31;
    static constexpr uint8_t kReplicaPushMsgType  = 0x32;
    static constexpr uint8_t kChunkHaveMsgType    = 0x34;

    StorageSyncHandler(PeerID local_peer_id, FileCatalog& catalog, RdtSendFn rdt_send,
                       ChunkStore* chunk_store = nullptr);
    ~StorageSyncHandler() = default;

    StorageSyncHandler(const StorageSyncHandler&) = delete;
    StorageSyncHandler& operator=(const StorageSyncHandler&) = delete;

    // Hook registered with Peer Discovery JOIN / PEER_LIST event
    void on_peer_joined(PeerID new_peer_id);
    void on_peer_joined(PeerID new_peer_id, const std::vector<PeerCandidate>& active_peers);

    // Hook registered with MembershipManager::on_peer_leaving prior to LEAVE broadcast
    void on_graceful_leave(const std::vector<PeerCandidate>& remaining_peers);

    // Dispatcher hook when MsgType 0x30..0x34 arrives from RDT
    void on_storage_control_packet(PeerID sender_id, uint8_t msg_type, const std::vector<uint8_t>& payload);

    // Big-endian binary serialization helpers (htonl / htons)
    static std::vector<uint8_t> serialize_file_announce(const FileMetadata& meta);
    static FileMetadata deserialize_file_announce(const std::vector<uint8_t>& payload);

    static std::vector<uint8_t> serialize_bitfield(const Sha256Hash& file_id, const std::vector<uint8_t>& bitmask);
    static void deserialize_bitfield(
        const std::vector<uint8_t>& payload,
        Sha256Hash& out_file_id,
        std::vector<uint8_t>& out_bitmask
    );

    static std::vector<uint8_t> serialize_replica_push(
        const Sha256Hash& file_id,
        uint32_t chunk_index,
        const std::vector<uint8_t>& chunk_data
    );
    static void deserialize_replica_push(
        const std::vector<uint8_t>& payload,
        Sha256Hash& out_file_id,
        uint32_t& out_chunk_index,
        std::vector<uint8_t>& out_chunk_data
    );

    static std::vector<uint8_t> serialize_chunk_have(const Sha256Hash& file_id, uint32_t chunk_index);
    static void deserialize_chunk_have(
        const std::vector<uint8_t>& payload,
        Sha256Hash& out_file_id,
        uint32_t& out_chunk_index
    );

    static std::string hash_to_hex(const Sha256Hash& hash);

private:
    void set_bit(std::vector<uint8_t>& bitmask, uint32_t chunk_index) const;
    void push_chunk_to_peer(PeerID target_peer, const Sha256Hash& file_id, uint32_t chunk_index);

    PeerID local_peer_id_;
    FileCatalog& catalog_;
    RdtSendFn rdt_send_;
    ChunkStore* chunk_store_;
    std::set<PeerID> known_peers_;
    std::map<std::pair<PeerID, Sha256Hash>, std::vector<uint8_t>> last_sent_bitfields_;
};

} // namespace p2p::storage
