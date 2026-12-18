#include "storage/chunk_store.hpp"
#include "disk_io.hpp"
#include "file_metadata.hpp"

#include <cstdio>
#include <filesystem>
#include <fstream>

namespace fs = std::filesystem;

namespace p2p::storage {

ChunkStore::ChunkStore(uint32_t peer_id, size_t max_cache_bytes)
    : peer_id_(peer_id),
      max_cache_bytes_(max_cache_bytes),
      current_bytes_(0),
      base_dir_("node_data/peer_" + std::to_string(peer_id) + "/chunks") {
    ensure_storage_dir();
    for(const auto& e:fs::directory_iterator(base_dir_)){
        auto n=e.path().filename().string();
        if(n.size()<70||n[64]!='_'||e.path().extension()!=".chk"||n.substr(0,64).find_first_not_of("0123456789abcdef")!=std::string::npos)continue;
        try{
            auto num=n.substr(65,n.size()-69);size_t parsed=0;auto index=std::stoul(num,&parsed);
            if(parsed!=num.size()||index>=MAX_FILE_CHUNKS)continue;
            auto data=disk::read(e.path(),DEFAULT_CHUNK_SIZE);
            if(data.empty()||data.size()>max_cache_bytes_-std::min(max_cache_bytes_,current_bytes_))continue;
            ChunkKey key{n.substr(0,64),uint32_t(index)};
            if(index_.count(key))continue;
            lru_list_.push_front({key,data.size(),e.path().string()});
            index_[key]=lru_list_.begin();current_bytes_+=data.size();
        }catch(const std::exception&){}
    }
}

void ChunkStore::ensure_storage_dir() const {
    disk::private_dir(base_dir_);
}

std::string ChunkStore::make_chunk_path(const std::string& file_id, uint32_t chunk_index) const {
    return base_dir_ + "/" + file_id + "_" + std::to_string(chunk_index) + ".chk";
}

bool ChunkStore::put_chunk(
    const std::string& file_id,
    uint32_t chunk_index,
    const std::vector<uint8_t>& data,
    std::vector<ChunkKey>* evicted_keys) {
    if(file_id.size()!=64||file_id.find_first_not_of("0123456789abcdef")!=std::string::npos||chunk_index>=MAX_FILE_CHUNKS||data.empty()||data.size()>DEFAULT_CHUNK_SIZE)return false;
    if (data.size() > max_cache_bytes_) {
        return false;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    ChunkKey key{file_id, chunk_index};

    auto existing = index_.find(key);
    if(existing!=index_.end()){
        try{return disk::read(existing->second->file_path,DEFAULT_CHUNK_SIZE)==data;}
        catch(const std::exception&){return false;}
    }
    (void)evicted_keys;
    if(current_bytes_>max_cache_bytes_||data.size()>max_cache_bytes_-current_bytes_)return false;
    std::string path=make_chunk_path(file_id,chunk_index);
    try{disk::atomic_write(path,data,false);}catch(const std::exception&){return false;}

    lru_list_.push_front(CacheEntry{key, data.size(), path});
    index_[key] = lru_list_.begin();
    current_bytes_ += data.size();
    return true;
}

bool ChunkStore::get_chunk(
    const std::string& file_id,
    uint32_t chunk_index,
    std::vector<uint8_t>& out_data) {
    std::lock_guard<std::mutex> lock(mutex_);
    ChunkKey key{file_id, chunk_index};

    auto it = index_.find(key);
    if (it == index_.end()) {
        return false;
    }

    try{out_data=disk::read(it->second->file_path,it->second->size_bytes);}
    catch(const std::exception&){return false;}
    if(out_data.size()!=it->second->size_bytes)return false;

    lru_list_.splice(lru_list_.begin(), lru_list_, it->second);
    return true;
}

bool ChunkStore::has_chunk(const std::string& file_id, uint32_t chunk_index) const {
    std::lock_guard<std::mutex> lock(mutex_);
    return index_.find(ChunkKey{file_id, chunk_index}) != index_.end();
}

size_t ChunkStore::used_bytes() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return current_bytes_;
}

size_t ChunkStore::chunk_count() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return index_.size();
}

} 