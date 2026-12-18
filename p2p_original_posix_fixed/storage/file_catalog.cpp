#include "file_catalog.hpp"
#include "disk_io.hpp"
#include "protocol.hpp"
#include <iostream>

namespace p2p::storage {

FileCatalog::FileCatalog(PeerID local_peer_id, std::filesystem::path chunk_store_dir)
    : local_peer_id_(local_peer_id), chunk_store_dir_(std::move(chunk_store_dir)) {disk::private_dir(chunk_store_dir_);recover();}

void FileCatalog::persist(const FileMetadata& m){
    if(!m.is_valid()||!disk::safe_basename(m.filename))throw std::runtime_error("invalid catalog metadata");
    ByteWriter w;
    w.text("P2PM1");w.bytes(m.file_id.data(),m.file_id.size());w.u64(m.file_size);
    w.u32(m.chunk_size);w.u32(m.total_chunks);w.u16(uint16_t(m.filename.size()));w.text(m.filename);
    for(uint32_t i=0;i<m.total_chunks;++i){
        Sha256Hash hash{};
        if(i<m.chunk_hashes.size())hash=m.chunk_hashes[i];
        w.bytes(hash.data(),hash.size());
    }
    auto p=chunk_store_dir_/(FileChunker::hash_to_hex(m.file_id)+".meta");
    disk::atomic_write(p,w.buffer);
}
void FileCatalog::recover(){
    for(const auto& e:std::filesystem::directory_iterator(chunk_store_dir_)){
        auto filename=e.path().filename().string();
        if(filename.rfind(".p2p-tmp-",0)==0||filename.rfind(".p2p-import-",0)==0){
            std::error_code ec;std::filesystem::remove_all(e.path(),ec);continue;
        }
        if(e.path().extension()!=".meta"||files_.size()>=MAX_CATALOG_FILES)continue;
        try{
            auto b=disk::read(e.path(),MAX_FILE_CHUNKS*32+512);
            ByteReader r(b);
            if(r.text(5)!="P2PM1")continue;
            FileMetadata m;
            auto h=r.bytes(32);if(h.size()!=32)continue;
            std::copy(h.begin(),h.end(),m.file_id.begin());
            m.file_size=r.u64();m.chunk_size=r.u32();m.total_chunks=r.u32();m.filename=r.text(r.u16());
            if(!r.ok()||!m.is_valid()||!disk::safe_basename(m.filename)||r.remaining()!=size_t(m.total_chunks)*32||
                filename!=FileChunker::hash_to_hex(m.file_id)+".meta")continue;
            m.chunk_hashes.resize(m.total_chunks);m.chunks.resize(m.total_chunks);
            for(uint32_t i=0;i<m.total_chunks;++i){
                auto hash=r.bytes(32);std::copy(hash.begin(),hash.end(),m.chunk_hashes[i].begin());
            }
            location_map_.register_file(m);
            for(uint32_t i=0;i<m.total_chunks;++i){
                if(m.chunk_hashes[i]==Sha256Hash{})continue;
                try{
                    const auto expected=size_t(std::min<uint64_t>(m.chunk_size,m.file_size-uint64_t(i)*m.chunk_size));
                    auto bytes=disk::read(chunk_store_dir_/(FileChunker::hash_to_hex(m.file_id)+"_chunk_"+std::to_string(i)+".bin"),expected);
                    if(bytes.size()==expected&&FileChunker::verify_chunk(bytes,m.chunk_hashes[i])){
                        m.chunks[i]={i,uint32_t(expected),m.chunk_hashes[i]};
                        location_map_.add_replica(m.file_id,i,local_peer_id_);
                    }
                }catch(const std::exception&){}
            }
            files_[FileChunker::hash_to_hex(m.file_id)]=std::move(m);
        }catch(const std::exception& ex){std::cerr<<"catalog recovery: "<<ex.what()<<'\n';}
    }
}

std::size_t FileCatalog::load_startup_files(const std::vector<std::filesystem::path>& file_paths) {
    std::vector<std::filesystem::path> valid_paths;
    for (const auto& path : file_paths) {
        std::error_code ec;
        if (!std::filesystem::is_regular_file(path, ec) || ec) {
            continue;
        }
        const auto size = std::filesystem::file_size(path, ec);
        if (!ec && size >= MIN_SHARED_FILE_SIZE) {
            valid_paths.push_back(path);
        }
    }

    if (valid_paths.size() < 2) {
        return 0;
    }

    std::vector<FileMetadata> loaded_files;
    for (const auto& path : valid_paths) {
        try {
            loaded_files.push_back(chunker_.split_file(path, chunk_store_dir_));
        } catch (const std::exception&) {
            // A file that cannot be split is not available for sharing.
        }
    }

    if (loaded_files.size() < 2) {
        return 0;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& meta : loaded_files) {
        if(files_.size()>=MAX_CATALOG_FILES)break;
        persist(meta);
        files_[FileChunker::hash_to_hex(meta.file_id)] = meta;
        location_map_.register_file(meta);
        for (uint32_t i = 0; i < meta.total_chunks; ++i) {
            location_map_.add_replica(meta.file_id, i, local_peer_id_);
        }
    }
    return loaded_files.size();
}

FileMetadata FileCatalog::share_file(const std::filesystem::path& file_path) {
    std::lock_guard<std::mutex> lock(mutex_);
    if(files_.size()>=MAX_CATALOG_FILES)throw std::runtime_error("catalog full");
    FileMetadata meta = chunker_.split_file(file_path, chunk_store_dir_);
    const auto key = FileChunker::hash_to_hex(meta.file_id);
    persist(meta);
    files_[key] = meta;
    location_map_.register_file(meta);
    for (uint32_t i = 0; i < meta.total_chunks; ++i) location_map_.add_replica(meta.file_id, i, local_peer_id_);
    return meta;
}

void FileCatalog::upsert_remote_file(const FileMetadata& meta, PeerID owner_peer_id) {
    (void)owner_peer_id;
    // A manifest by itself does not prove its sender owns any chunks.
    auto copy=meta;copy.chunks.clear();copy.chunk_hashes.clear();
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if(files_.count(FileChunker::hash_to_hex(meta.file_id)))return;
    }
    upsert_metadata(copy);
}

void FileCatalog::upsert_metadata(const FileMetadata& meta) {
    std::lock_guard<std::mutex> lock(mutex_);
    if(!meta.is_valid()||!disk::safe_basename(meta.filename))return;
    auto key=FileChunker::hash_to_hex(meta.file_id);
    auto it=files_.find(key);
    if(it!=files_.end()&&(it->second.file_size!=meta.file_size||it->second.chunk_size!=meta.chunk_size||it->second.total_chunks!=meta.total_chunks))return;
    if(it==files_.end()&&files_.size()>=MAX_CATALOG_FILES)return;
    persist(meta);
    files_[key] = meta;
    location_map_.register_file(meta);
}

void FileCatalog::remove_local_chunk(const Sha256Hash& file_id, uint32_t chunk_index) {
    location_map_.remove_replica(file_id, chunk_index, local_peer_id_);
}

void FileCatalog::set_peer_chunk(const Sha256Hash& file_id, uint32_t chunk_index, PeerID peer_id, bool present) {
    if (present) location_map_.add_replica(file_id, chunk_index, peer_id);
    else location_map_.remove_replica(file_id, chunk_index, peer_id);
}

void FileCatalog::update_peer_bitfield(
    const Sha256Hash& file_id,
    PeerID peer_id,
    const std::vector<uint8_t>& bitmask
) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = files_.find(FileChunker::hash_to_hex(file_id));
    if (it == files_.end()) {
        return;
    }

    if(bitmask.size()!=(it->second.total_chunks+7)/8)return;
    for (uint32_t i = 0; i < it->second.total_chunks; ++i) {
        const std::size_t byte_index = i / 8;
        if (byte_index < bitmask.size() && (bitmask[byte_index] & (1u << (i % 8))) != 0) {
            location_map_.add_replica(file_id, i, peer_id);
        } else location_map_.remove_replica(file_id,i,peer_id);
    }
}

void FileCatalog::on_peer_disconnected(PeerID peer_id) {
    location_map_.remove_peer_from_all(peer_id);
}

std::vector<FileMetadata> FileCatalog::get_all_files() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<FileMetadata> result;
    result.reserve(files_.size());
    for (const auto& [file_id, meta] : files_) {
        (void)file_id;
        result.push_back(meta);
    }
    return result;
}

std::set<PeerID> FileCatalog::get_chunk_holders(const Sha256Hash& file_id, uint32_t chunk_index) const {
    return location_map_.get_owners(file_id, chunk_index);
}

std::set<PeerID> FileCatalog::get_file_holders(const Sha256Hash& file_id) const {
    uint32_t total_chunks = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = files_.find(FileChunker::hash_to_hex(file_id));
        if (it == files_.end()) {
            return {};
        }
        total_chunks = it->second.total_chunks;
    }

    std::set<PeerID> holders;
    for (uint32_t i = 0; i < total_chunks; ++i) {
        const auto owners = location_map_.get_owners(file_id, i);
        holders.insert(owners.begin(), owners.end());
    }
    return holders;
}

std::vector<uint8_t> FileCatalog::build_local_bitfield(const Sha256Hash& file_id) const {
    uint32_t total_chunks = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = files_.find(FileChunker::hash_to_hex(file_id));
        if (it == files_.end()) {
            return {};
        }
        total_chunks = it->second.total_chunks;
    }

    std::vector<uint8_t> bitfield((total_chunks + 7) / 8, 0);
    for (uint32_t i = 0; i < total_chunks; ++i) {
        const auto owners = location_map_.get_owners(file_id, i);
        if (owners.find(local_peer_id_) != owners.end()) {
            bitfield[i / 8] |= static_cast<uint8_t>(1u << (i % 8));
        }
    }
    return bitfield;
}

} // namespace p2p::storage
