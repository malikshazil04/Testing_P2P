#pragma once

#include "file_catalog.hpp"
#include "replica_placer.hpp"
#include "../chat/chat_crypto.hpp"
#include "../chat/peer_view.hpp"
#include "reliability_engine.hpp"

#include <chrono>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <tuple>
#include <unordered_map>

namespace p2p::files {

class FileModule {
public:
    using SendFn = std::function<SendResult(const PeerIdentity&, uint16_t, uint8_t,
                                             const std::vector<uint8_t>&, uint8_t)>;
    using CancelFn = std::function<void(const PeerIdentity&, uint16_t)>;
    using PrintFn = std::function<void(const std::string&)>;

    FileModule(storage::FileCatalog& catalog, uint16_t local_id,
               chat::PeerListFn peers, SendFn send, CancelFn cancel, PrintFn print,
               std::filesystem::path chunk_root);

    std::string share(const std::string& path);
    std::string listFiles() const;
    std::string startDownload(const std::string& args);
    void setFileKey(const std::string& key);
    std::string stats() const;
    void onPacket(const PeerIdentity& from, const Packet& packet);
    void onPeerGone(uint16_t peer_id);
    void onPeerJoined(const PeerIdentity& peer);
    void onPeerReset(const PeerIdentity& peer);
    void onEngineError(const PeerIdentity& peer, uint16_t stream, ErrorCode code);
    void tick();
    void beginDrain();
    bool drainComplete() const;

private:
    struct Download {
        uint32_t file_id = 0;
        uint16_t stream = 0;
        uint16_t peer_id = 0;
        PeerIdentity peer;
        std::string output_path;
        std::chrono::steady_clock::time_point last_progress{};
        std::set<uint32_t> in_flight;
        bool replication = false;
        bool active = true;
    };
    struct IncomingChunk {
        PeerIdentity peer;
        uint16_t stream = 0;
        uint32_t file_id = 0, index = 0, next_offset = 0;
        storage::Sha256Hash expected_hash{};
        std::vector<uint8_t> wire_bytes;
    };
    std::vector<chat::PeerView> activePeers() const;
    void sendManifest(const PeerIdentity& peer, const storage::FileMetadata& meta);
    void answerChunkRequest(const PeerIdentity& peer, uint16_t stream, uint32_t file_id, uint32_t index);
    void schedule(Download& download);
    void scheduleAll(uint32_t file_id);
    void cancelSource(Download& download, const PeerIdentity& peer, const std::string& reason);
    uint32_t compactId(const storage::Sha256Hash& hash) const;
    storage::FileMetadata* findMeta(uint32_t file_id);
    const storage::FileMetadata* findMeta(uint32_t file_id) const;
    std::filesystem::path chunkPath(const storage::Sha256Hash& hash, uint32_t index) const;
    void failChunk(Download& download, uint32_t index, const std::string& reason);
    bool readLocal(const storage::FileMetadata& meta,uint32_t index,std::vector<uint8_t>& bytes) const;
    void refreshJobs();
    void completeJobs();
    void saveJob(uint32_t id,const std::string& path);
    void clearLocal(storage::FileMetadata& meta);

    storage::FileCatalog& catalog_;
    uint16_t local_id_;
    chat::PeerListFn peers_;
    SendFn send_;
    CancelFn cancel_;
    PrintFn print_;
    std::filesystem::path chunk_root_;
    mutable std::recursive_mutex mutex_;
    std::shared_ptr<const chat::crypto::ChatCipher> cipher_;
    std::unordered_map<uint32_t, storage::FileMetadata> metadata_;
    std::vector<Download> downloads_;
    std::vector<IncomingChunk> incoming_;
    std::set<std::pair<uint32_t, std::string>> assembly_attempted_;
    std::map<uint32_t,std::string> jobs_;
    std::map<std::pair<uint32_t,uint16_t>,std::chrono::steady_clock::time_point> cooldown_;
    std::chrono::steady_clock::time_point last_tick_{},last_gossip_{};
    size_t gossip_cursor_=0,scrub_cursor_=0;
    bool draining_=false;
    static constexpr size_t MAX_TRANSFERS=16;
    uint64_t chunks_sent_ = 0, chunks_received_ = 0, failovers_ = 0, hash_failures_ = 0;
    std::map<std::tuple<uint32_t, uint32_t, uint16_t>,std::chrono::steady_clock::time_point> placement_pending_;
};

} // namespace p2p::files
