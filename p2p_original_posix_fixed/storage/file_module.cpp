#include "file_module.hpp"
#include "disk_io.hpp"

#include "console.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <fstream>
#include <iomanip>
#include <sstream>

namespace p2p::files {
using namespace p2p::storage;

namespace {
// 44 bytes of chunk identity/hash + wire framing and optional HMAC stay <=1024 bytes.
constexpr size_t kSlice = 948;
constexpr size_t kMaxSources = 4;

void put32(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>(v >> 24)); out.push_back(static_cast<uint8_t>(v >> 16));
    out.push_back(static_cast<uint8_t>(v >> 8)); out.push_back(static_cast<uint8_t>(v));
}
uint32_t get32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | p[3];
}
std::string hex_id(uint32_t id) { std::ostringstream s; s << std::hex << std::setw(8) << std::setfill('0') << id; return s.str(); }
}

FileModule::FileModule(FileCatalog& catalog, uint16_t local_id, chat::PeerListFn peers,
                       SendFn send, CancelFn cancel, PrintFn print, std::filesystem::path chunk_root)
    : catalog_(catalog), local_id_(local_id), peers_(std::move(peers)), send_(std::move(send)),
      cancel_(std::move(cancel)), print_(std::move(print)), chunk_root_(std::move(chunk_root)) {
    disk::private_dir(chunk_root_);
    disk::private_dir(chunk_root_/"jobs");
    for (const auto& meta : catalog_.get_all_files()) {
        const auto id=compactId(meta.file_id);
        if(!metadata_.count(id))metadata_[id]=meta;
    }
    for(const auto& e:std::filesystem::directory_iterator(chunk_root_/"jobs")){
        try{
            auto name=e.path().stem().string();size_t used=0;
            auto n=std::stoul(name,&used,16);
            if(name.size()!=8||used!=8||n>UINT32_MAX||!metadata_.count(uint32_t(n)))continue;
            auto b=disk::read(e.path(),4096);std::string path(b.begin(),b.end());
            if(!path.empty()&&path.find('\0')==std::string::npos)jobs_[uint32_t(n)]=path;
        }catch(const std::exception&){}
    }
}

uint32_t FileModule::compactId(const Sha256Hash& hash) const {
    return (static_cast<uint32_t>(hash[0]) << 24) | (static_cast<uint32_t>(hash[1]) << 16) |
           (static_cast<uint32_t>(hash[2]) << 8) | hash[3];
}
FileMetadata* FileModule::findMeta(uint32_t id) {
    auto it = metadata_.find(id); return it == metadata_.end() ? nullptr : &it->second;
}
const FileMetadata* FileModule::findMeta(uint32_t id) const {
    auto it = metadata_.find(id); return it == metadata_.end() ? nullptr : &it->second;
}
std::filesystem::path FileModule::chunkPath(const Sha256Hash& hash, uint32_t index) const {
    return chunk_root_ / (FileChunker::hash_to_hex(hash) + "_chunk_" + std::to_string(index) + ".bin");
}

std::vector<chat::PeerView> FileModule::activePeers() const { return peers_ ? peers_() : std::vector<chat::PeerView>{}; }

void FileModule::setFileKey(const std::string& key) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    cipher_ = key.empty() || key == "off" ? nullptr : std::make_shared<chat::crypto::ChatCipher>("FILE:" + key);
}

std::string FileModule::share(const std::string& path) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    try {
        if(draining_)return "node is leaving";
        if(!std::filesystem::is_regular_file(path)||std::filesystem::is_symlink(std::filesystem::symlink_status(path)))return "share failed: source must be a regular non-symlink file";
        if(std::filesystem::file_size(path)>MAX_SHARED_FILE_SIZE)return "share failed: file exceeds 128 MiB";
        auto full=FileChunker::compute_file_sha256(path);
        if(auto* current=findMeta(compactId(full));current&&current->file_id!=full)return "file id collision; refusing to share";
        FileMetadata meta = catalog_.share_file(path);
        const uint32_t id = compactId(meta.file_id);
        {
            std::lock_guard<std::recursive_mutex> lock(mutex_);
            auto it = metadata_.find(id);
            if (it != metadata_.end() && it->second.file_id != meta.file_id) return "file id collision; refusing to advertise";
            metadata_[id] = meta;
        }
        for (const auto& peer : activePeers()) if (peer.peer_id != local_id_) sendManifest(peer.endpoint, meta);
        tick();
        return "shared " + meta.filename + " id=" + hex_id(id) + " chunks=" + std::to_string(meta.total_chunks);
    } catch (const std::exception& e) { return std::string("share failed: ") + e.what(); }
}

void FileModule::sendManifest(const PeerIdentity& peer, const FileMetadata& meta) {
    FileManifest wire;
    if(!meta.is_valid()||!disk::safe_basename(meta.filename))return;
    wire.file_id = compactId(meta.file_id); wire.file_size = meta.file_size; wire.chunk_size = 0;
    wire.name = meta.filename; std::copy(meta.file_id.begin(), meta.file_id.end(), wire.sha256);
    send_(peer, STREAM_FILE_META, FILE_MANIFEST, encode(wire), 0);
    const auto bits = catalog_.build_local_bitfield(meta.file_id);
    if(!bits.empty())send_(peer,STREAM_FILE_META,CHUNK_HAVE,encode(ChunkHave{compactId(meta.file_id),0,bits}),0);
}

std::string FileModule::listFiles() const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    std::ostringstream out;
    for (const auto& meta : catalog_.get_all_files()) {
        out << hex_id(compactId(meta.file_id)) << "  " << meta.filename << "  " << meta.file_size
            << " bytes  chunks=" << meta.total_chunks << " holders=" << catalog_.get_file_holders(meta.file_id).size() << " sha256="<<FileChunker::hash_to_hex(meta.file_id)<<'\n';
    }
    return out.str().empty() ? "no known shared files" : out.str();
}

bool FileModule::readLocal(const FileMetadata& meta,uint32_t i,std::vector<uint8_t>& bytes) const {
    if(i>=meta.total_chunks||i>=meta.chunk_hashes.size()||meta.chunk_hashes[i]==Sha256Hash{})return false;
    auto n=size_t(std::min<uint64_t>(meta.chunk_size,meta.file_size-uint64_t(i)*meta.chunk_size));
    try{bytes=disk::read(chunkPath(meta.file_id,i),n);return bytes.size()==n&&FileChunker::verify_chunk(bytes,meta.chunk_hashes[i]);}
    catch(const std::exception&){return false;}
}
void FileModule::saveJob(uint32_t id,const std::string& path){
    disk::atomic_write(chunk_root_/"jobs"/(hex_id(id)+".job"),std::vector<uint8_t>(path.begin(),path.end()));
    jobs_[id]=path;
    for(auto it=assembly_attempted_.begin();it!=assembly_attempted_.end();)if(it->first==id)it=assembly_attempted_.erase(it);else ++it;
}
std::string FileModule::startDownload(const std::string& args) {
    std::istringstream in(args);std::string id_text,output;
    in>>id_text;std::getline(in,output);
    if(!output.empty()&&output.front()==' ')output.erase(0,1);
    if(id_text.size()!=8||id_text.find_first_not_of("0123456789abcdefABCDEF")!=std::string::npos)return "usage: /download <8-hex-file_id> [out_path]";
    uint32_t id=static_cast<uint32_t>(std::stoul(id_text,nullptr,16));
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    auto* meta=findMeta(id);
    if(!meta)return "unknown file id; request /files again";
    if(output.empty())output=meta->filename;
    if(output.size()>4096||output.find('\0')!=std::string::npos)return "invalid output path";
    if(jobs_.size()>=MAX_CATALOG_FILES&&!jobs_.count(id))return "too many download jobs";
    try{
        saveJob(id,output);refreshJobs();scheduleAll(id);completeJobs();
        return jobs_.count(id)?"download queued: "+meta->filename+" (resumes when live holders appear)":"download complete: "+output;
    }catch(const std::exception& e){return std::string("download failed: ")+e.what();}
}

void FileModule::answerChunkRequest(const PeerIdentity& peer, uint16_t stream, uint32_t id, uint32_t index) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    FileMetadata* meta = findMeta(id);
    if (!meta || index >= meta->total_chunks) {
        const auto peers = activePeers();
        const auto requester = std::find_if(peers.begin(), peers.end(), [&](const chat::PeerView& p) { return p.endpoint == peer; });
        if (requester != peers.end()) placement_pending_.erase({id, index, requester->peer_id});
        send_(peer, stream, CHUNK_NAK, encode(ChunkNak{id, index, NAK_NO_CHUNK}), 0); return;
    }
    std::vector<uint8_t> bytes;
    if(!readLocal(*meta,index,bytes)){
        catalog_.remove_local_chunk(meta->file_id,index);
        for(const auto& p:activePeers())send_(p.endpoint,STREAM_FILE_META,CHUNK_HAVE,encode(ChunkHave{id,index,{0}}),0);
        send_(peer,stream,CHUNK_NAK,encode(ChunkNak{id,index,NAK_NO_CHUNK}),0);
        return;
    }
    const auto actual_hash=FileChunker::compute_sha256(bytes.data(),bytes.size());
    const auto& expected = actual_hash;
    std::shared_ptr<const chat::crypto::ChatCipher> cipher;
    { std::lock_guard<std::recursive_mutex> lock(mutex_); cipher = cipher_; }
    if (cipher) {
        const std::string encrypted = cipher->seal(std::string(bytes.begin(), bytes.end()), false);
        bytes.assign(encrypted.begin(), encrypted.end());
    }
    for (size_t offset = 0; offset < bytes.size(); offset += kSlice) {
        const size_t count = std::min(kSlice, bytes.size() - offset);
        std::vector<uint8_t> payload; payload.reserve(44 + count);
        put32(payload, id); put32(payload, index); put32(payload, static_cast<uint32_t>(offset));
        payload.insert(payload.end(), expected.begin(), expected.end());
        payload.insert(payload.end(), bytes.begin() + static_cast<std::ptrdiff_t>(offset), bytes.begin() + static_cast<std::ptrdiff_t>(offset + count));
        if(send_(peer, stream, CHUNK_DATA, payload, offset + count == bytes.size() ? F_FIN : 0)!=SendResult::OK)return;
    }
    ++chunks_sent_;
}

void FileModule::onPacket(const PeerIdentity& from, const Packet& packet) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    const auto members=activePeers();
    if(std::none_of(members.begin(),members.end(),[&](const chat::PeerView& p){return p.endpoint==from;}))return;
    const uint8_t type = packet.header.msg_type;
    if((type==CHUNK_REQ||type==CHUNK_NAK||type==CHUNK_DATA)&&packet.header.stream_id!=STREAM_FILE_BASE)return;
    if((type==FILE_LIST_REQ||type==FILE_MANIFEST||type==CHUNK_HAVE||type==CHUNK_STORE)&&packet.header.stream_id!=STREAM_FILE_META)return;
    if (type == FILE_LIST_REQ) {
        for (const auto& meta : catalog_.get_all_files()) sendManifest(from, meta);
        return;
    }
    if (type == FILE_MANIFEST) {
        FileManifest wire; if (!decode(packet.payload, wire)) return;
        FileMetadata meta; meta.file_size = wire.file_size; meta.chunk_size = wire.chunk_size == 0 ? 65536u : wire.chunk_size;
        meta.total_chunks = wire.chunkCount(); meta.filename = wire.name; std::copy(wire.sha256, wire.sha256 + 32, meta.file_id.begin());
        auto peers = activePeers(); auto owner = std::find_if(peers.begin(), peers.end(), [&](const chat::PeerView& p){ return p.endpoint == from; });
        if (owner == peers.end()) return;
        if(!meta.is_valid()||meta.file_size<MIN_SHARED_FILE_SIZE||!disk::safe_basename(meta.filename)||
           wire.file_id!=compactId(meta.file_id))return;
        if(const FileMetadata* current=findMeta(wire.file_id)){
            // Reject compact-id collision or conflicting dimensions; never replace stored hashes.
            if(current->file_id!=meta.file_id||current->file_size!=meta.file_size||
               current->chunk_size!=meta.chunk_size||current->total_chunks!=meta.total_chunks)return;
            return;
        }
        if(metadata_.size()>=MAX_CATALOG_FILES)return;
        catalog_.upsert_metadata(meta);
        metadata_.emplace(wire.file_id,std::move(meta));
        return;
    }
    if (type == CHUNK_HAVE) {
        ChunkHave have; if (!decode(packet.payload, have)) return;
        FileMetadata* meta = findMeta(have.file_id); if (!meta) return;
        auto peers = activePeers(); auto owner = std::find_if(peers.begin(), peers.end(), [&](const chat::PeerView& p){ return p.endpoint == from; });
        if (owner == peers.end()) return;
        if(have.first_chunk>=meta->total_chunks)return;
        // Single-byte 0/1 is the original per-chunk HAVE/withdrawal, not eight bit updates.
        if(have.bitmap.size()==1&&have.bitmap[0]<=1){
            catalog_.set_peer_chunk(meta->file_id,have.first_chunk,owner->peer_id,have.bitmap[0]!=0);
            if(have.bitmap[0])placement_pending_.erase({have.file_id,have.first_chunk,owner->peer_id});
        }else if(have.first_chunk==0&&have.bitmap.size()==(meta->total_chunks+7)/8){
            catalog_.update_peer_bitfield(meta->file_id,owner->peer_id,have.bitmap);
            for(uint32_t i=0;i<meta->total_chunks;++i)if(have.get(i))placement_pending_.erase({have.file_id,i,owner->peer_id});
        }else return;
        tick();
        return;
    }
    if (type == CHUNK_STORE || type == CHUNK_REQ) {
        ChunkRef ref; if (!decode(packet.payload, ref)) return;
        if (type == CHUNK_REQ) answerChunkRequest(from, packet.header.stream_id, ref.file_id, ref.chunk_index);
        else {
            FileMetadata* meta = findMeta(ref.file_id);
            if (!meta || ref.chunk_index >= meta->total_chunks) return;
            std::vector<uint8_t> stored;
            if(readLocal(*meta,ref.chunk_index,stored)){
                catalog_.set_peer_chunk(meta->file_id,ref.chunk_index,local_id_,true);
                send_(from,STREAM_FILE_META,CHUNK_HAVE,encode(ChunkHave{ref.file_id,ref.chunk_index,{1}}),0);
                return;
            }
            if(downloads_.size()>=MAX_TRANSFERS||std::any_of(downloads_.begin(),downloads_.end(),[&](const Download& d){return d.active&&((d.file_id==ref.file_id&&d.in_flight.count(ref.chunk_index))||(d.peer==from&&!d.in_flight.empty()));}))return;
            auto peers=activePeers();
            auto source=std::find_if(peers.begin(),peers.end(),[&](const chat::PeerView& p){return p.endpoint==from;});
            if(source==peers.end())return;
            Download d;d.file_id=ref.file_id;d.stream=STREAM_FILE_BASE;d.peer=from;d.peer_id=source->peer_id;
            d.last_progress=std::chrono::steady_clock::now();d.in_flight.insert(ref.chunk_index);d.replication=true;
            if(send_(from,d.stream,CHUNK_REQ,encode(ref),0)==SendResult::OK)downloads_.push_back(std::move(d));
        }
        return;
    }
    if (type == CHUNK_NAK) {
        ChunkNak nak; if (!decode(packet.payload, nak)) return;
        for(auto& d:downloads_)if(d.active&&d.peer==from&&d.stream==packet.header.stream_id&&d.file_id==nak.file_id&&d.in_flight.count(nak.chunk_index)){
            if(auto* meta=findMeta(nak.file_id);meta&&nak.reason==NAK_NO_CHUNK)catalog_.set_peer_chunk(meta->file_id,nak.chunk_index,d.peer_id,false);
            cancelSource(d,from,"peer rejected requested chunk");
        }
        return;
    }
    if (type != CHUNK_DATA || packet.payload.size() < 45) return;
    const auto& p = packet.payload; const uint32_t id = get32(p.data()), index = get32(p.data()+4), offset = get32(p.data()+8);
    Sha256Hash hash{}; std::copy_n(p.begin()+12, 32, hash.begin());
    // Accept only a response to an outstanding request for this exact peer, stream, file and index.
    auto* meta=findMeta(id);
    if(!meta||index>=meta->total_chunks||p.size()>44+kSlice)return;
    auto request=std::find_if(downloads_.begin(),downloads_.end(),[&](const Download& d){
        return d.active&&d.peer==from&&d.stream==packet.header.stream_id&&d.file_id==id&&d.in_flight.count(index);
    });
    if(request==downloads_.end())return;
    const size_t plain_size=size_t(std::min<uint64_t>(meta->chunk_size,meta->file_size-uint64_t(index)*meta->chunk_size));
    const size_t wire_limit=cipher_?3+4*((plain_size+28+2)/3):plain_size;
    auto it=std::find_if(incoming_.begin(),incoming_.end(),[&](const IncomingChunk& c){
        return c.peer==from&&c.stream==packet.header.stream_id&&c.file_id==id&&c.index==index;
    });
    if(it==incoming_.end()){
        if(offset!=0||incoming_.size()>=MAX_TRANSFERS)return;
        incoming_.push_back(IncomingChunk{from,packet.header.stream_id,id,index,0,hash,{}});
        it=incoming_.end()-1;
    }
    if(offset!=it->next_offset||hash!=it->expected_hash||offset>wire_limit||p.size()-44>wire_limit-offset){
        ++hash_failures_;cancelSource(*request,from,"invalid chunk frame");return;
    }
    if(index<meta->chunk_hashes.size()&&meta->chunk_hashes[index]!=Sha256Hash{}&&meta->chunk_hashes[index]!=hash){
        ++hash_failures_;cancelSource(*request,from,"conflicting known chunk hash");return;
    }
    it->wire_bytes.insert(it->wire_bytes.end(),p.begin()+44,p.end());it->next_offset+=uint32_t(p.size()-44);
    request->last_progress=std::chrono::steady_clock::now();
    if(!(packet.header.flags&F_FIN))return;
    auto wire=std::move(it->wire_bytes);incoming_.erase(it);
    std::vector<uint8_t> plain;
    if(cipher_){
        std::string decrypted;
        if(cipher_->open(std::string(wire.begin(),wire.end()),false,decrypted)!=chat::crypto::OpenStatus::OK){
            ++hash_failures_;cancelSource(*request,from,"file encryption key mismatch or bad tag");return;
        }
        plain.assign(decrypted.begin(),decrypted.end());
    }else plain=std::move(wire);
    if(plain.size()!=plain_size||!FileChunker::verify_chunk(plain,hash)){
        ++hash_failures_;cancelSource(*request,from,"chunk size/hash mismatch");return;
    }
    try{
        std::vector<uint8_t> existing;
        if(!readLocal(*meta,index,existing)){
            const auto used=disk::chunk_usage(chunk_root_);
            if(used>MAX_STORE_BYTES||plain.size()>MAX_STORE_BYTES-used)throw std::runtime_error("storage quota");
            disk::atomic_write(chunkPath(meta->file_id,index),plain);
        }
        if(meta->chunks.size()<meta->total_chunks)meta->chunks.resize(meta->total_chunks);
        if(meta->chunk_hashes.size()<meta->total_chunks)meta->chunk_hashes.resize(meta->total_chunks);
        meta->chunks[index]={index,uint32_t(plain.size()),hash};
        meta->chunk_hashes[index]=hash;
        catalog_.upsert_metadata(*meta);
        catalog_.set_peer_chunk(meta->file_id,index,local_id_,true);
    }catch(const std::exception& e){cancelSource(*request,from,e.what());return;}
    ++chunks_received_;
    for(const auto& peer:activePeers())send_(peer.endpoint,STREAM_FILE_META,CHUNK_HAVE,encode(ChunkHave{id,index,{1}}),0);
    request->in_flight.erase(index);
    if(request->replication)request->active=false;
    scheduleAll(id);
    completeJobs();

}

std::string FileModule::stats() const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    return "files=" + std::to_string(catalog_.get_all_files().size()) + " jobs="+std::to_string(jobs_.size())+" chunks_sent=" + std::to_string(chunks_sent_) +
           " chunks_received=" + std::to_string(chunks_received_) + " failovers=" + std::to_string(failovers_) +
           " hash_failures=" + std::to_string(hash_failures_);
}

void FileModule::schedule(Download& download) { scheduleAll(download.file_id); }

void FileModule::scheduleAll(uint32_t id) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    FileMetadata* meta = findMeta(id); if (!meta) return;
    std::set<uint32_t> local_chunks;
    for (uint32_t i=0;i<meta->total_chunks;++i) {
        if(catalog_.get_chunk_holders(meta->file_id,i).count(local_id_))local_chunks.insert(i);
    }
    for (auto& d:downloads_) {
        if (d.file_id != id || !d.active || d.replication) continue;
        if(std::any_of(downloads_.begin(),downloads_.end(),[&](const Download& other){return &other!=&d&&other.active&&other.peer==d.peer&&!other.in_flight.empty();}))continue;
        while (d.in_flight.empty()) {
            uint32_t best = UINT32_MAX; size_t best_rarity = SIZE_MAX;
            for(uint32_t i=0;i<meta->total_chunks;++i) {
                if(local_chunks.count(i)) continue;
                bool already=false;
                for(const auto& other:downloads_) if(other.active && other.file_id==id && other.in_flight.count(i)) { already=true; break; }
                if(already) continue;
                auto owners=catalog_.get_chunk_holders(meta->file_id,i);
                if(!owners.count(d.peer_id)) continue;
                size_t rarity=0;
                for(uint16_t owner:owners) if(owner!=local_id_) {
                    auto peers=activePeers();
                    if(std::any_of(peers.begin(),peers.end(),[&](const chat::PeerView& p){return p.peer_id==owner;})) ++rarity;
                }
                if(rarity && rarity<best_rarity) {best=i;best_rarity=rarity;}
            }
            if(best==UINT32_MAX) break;
            ChunkRef req{id,best};
            if(send_(d.peer,d.stream,CHUNK_REQ,encode(req),0)!=SendResult::OK) { cancelSource(d,d.peer,"request queue rejected"); break; }
            d.in_flight.insert(best); d.last_progress=std::chrono::steady_clock::now();
        }
    }
}
void FileModule::cancelSource(Download& d, const PeerIdentity& peer, const std::string& reason) {
    if (!d.active) return;
    d.active = false;
    d.in_flight.clear();
    incoming_.erase(std::remove_if(incoming_.begin(),incoming_.end(),[&](const IncomingChunk& c){return c.peer==peer&&c.stream==d.stream&&c.file_id==d.file_id;}),incoming_.end());
    cooldown_[{d.file_id,d.peer_id}]=std::chrono::steady_clock::now()+std::chrono::seconds(3);
    ++failovers_;
    if (print_) print_("file transfer failover: " + reason);
}
void FileModule::onPeerGone(uint16_t peer_id) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    std::set<uint32_t> affected;
    for (auto& d : downloads_) {
        if (d.peer_id == peer_id) { affected.insert(d.file_id); cancelSource(d, d.peer, "peer left"); }
    }
    catalog_.on_peer_disconnected(peer_id);
    for (auto it = placement_pending_.begin(); it != placement_pending_.end();) {
        if (std::get<2>(it->first) == peer_id) it = placement_pending_.erase(it); else ++it;
    }
    for(uint32_t id:affected) scheduleAll(id);
    tick();
}
void FileModule::onPeerJoined(const PeerIdentity& peer) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    send_(peer, STREAM_FILE_META, FILE_LIST_REQ, {}, 0);
    for (const auto& meta : catalog_.get_all_files()) sendManifest(peer, meta);
}
void FileModule::onPeerReset(const PeerIdentity& peer) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    std::set<uint32_t> affected;
    for (auto& d:downloads_) if(d.peer==peer) {affected.insert(d.file_id);cancelSource(d, peer, "peer restarted");}
    for(uint32_t id:affected) scheduleAll(id);
    const auto peers = activePeers();
    const auto reset = std::find_if(peers.begin(), peers.end(), [&](const chat::PeerView& p) { return p.endpoint == peer; });
    if (reset != peers.end()) catalog_.on_peer_disconnected(reset->peer_id);
    tick();
}
void FileModule::onEngineError(const PeerIdentity& peer, uint16_t stream, ErrorCode code) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (code != ErrorCode::DELIVERY_FAILED&&code!=ErrorCode::PEER_UNREACHABLE&&code!=ErrorCode::LOCAL_SEND_FAILURE) return;
    std::set<uint32_t> affected;
    for (auto& d:downloads_) if(d.peer==peer && d.stream==stream) {affected.insert(d.file_id);cancelSource(d, peer, "reliable stream failed");}
    for(uint32_t id:affected) scheduleAll(id);
    const auto peers = activePeers();
    const auto failed = std::find_if(peers.begin(), peers.end(), [&](const chat::PeerView& p) { return p.endpoint == peer; });
    if (failed != peers.end()) {
        catalog_.on_peer_disconnected(failed->peer_id);
        for (auto it = placement_pending_.begin(); it != placement_pending_.end();) {
            if (std::get<2>(it->first) == failed->peer_id) it = placement_pending_.erase(it); else ++it;
        }
    }
    tick();
}
void FileModule::refreshJobs(){
    downloads_.erase(std::remove_if(downloads_.begin(),downloads_.end(),[&](const Download& d){
        if(!d.active)return true;
        if(d.replication||!d.in_flight.empty())return false;
        auto* meta=findMeta(d.file_id);if(!meta||!jobs_.count(d.file_id))return true;
        for(uint32_t i=0;i<meta->total_chunks;++i){auto owners=catalog_.get_chunk_holders(meta->file_id,i);if(owners.count(d.peer_id)&&!owners.count(local_id_))return false;}
        return true;
    }),downloads_.end());
    const auto now=std::chrono::steady_clock::now();
    for(auto it=cooldown_.begin();it!=cooldown_.end();)if(it->second<=now)it=cooldown_.erase(it);else ++it;
    auto peers=activePeers();
    if(draining_)return;
    for(const auto& job:jobs_){
        auto* meta=findMeta(job.first);if(!meta)continue;
        size_t sources=std::count_if(downloads_.begin(),downloads_.end(),[&](const Download& d){return d.active&&!d.replication&&d.file_id==job.first;});
        auto holders=catalog_.get_file_holders(meta->file_id);
        for(const auto& p:peers){
            if(sources>=kMaxSources||downloads_.size()>=MAX_TRANSFERS)break;
            if(!holders.count(p.peer_id)||cooldown_.count({job.first,p.peer_id})||
               std::any_of(downloads_.begin(),downloads_.end(),[&](const Download& d){return d.active&&!d.replication&&d.file_id==job.first&&d.peer==p.endpoint;}))continue;
            Download d;d.file_id=job.first;d.stream=STREAM_FILE_BASE;d.peer=p.endpoint;d.peer_id=p.peer_id;
            d.output_path=job.second;d.last_progress=now;downloads_.push_back(std::move(d));++sources;
        }
    }
}
void FileModule::clearLocal(FileMetadata& meta){
    for(uint32_t i=0;i<meta.total_chunks;++i){
        // Quarantine availability, not bytes: later verified replacements commit atomically.
        catalog_.remove_local_chunk(meta.file_id,i);
    }
    meta.chunks.clear();meta.chunk_hashes.clear();catalog_.upsert_metadata(meta);
    for(const auto& p:activePeers())sendManifest(p.endpoint,meta);
}
void FileModule::completeJobs(){
    for(auto it=jobs_.begin();it!=jobs_.end();){
        auto* meta=findMeta(it->first);if(!meta){++it;continue;}
        auto bits=catalog_.build_local_bitfield(meta->file_id);bool complete=true;
        for(uint32_t i=0;i<meta->total_chunks;++i)if(i/8>=bits.size()||!(bits[i/8]&(1u<<(i%8)))){complete=false;break;}
        if(!complete||assembly_attempted_.count(*it)){++it;continue;}
        std::string error;
        if(FileChunker(meta->chunk_size).reassemble_file(*meta,chunk_root_,it->second,&error)){
            if(print_)print_("[DOWNLOAD COMPLETE] Saved "+it->second+" (SHA-256 verified)");
            std::error_code ec;std::filesystem::remove(chunk_root_/"jobs"/(hex_id(it->first)+".job"),ec);
            for(auto& d:downloads_)if(d.file_id==it->first&&!d.replication)d.active=false;
            it=jobs_.erase(it);
        }else{
            if(print_)print_("[DOWNLOAD ERROR] "+error);
            if(error=="whole-file SHA-256 mismatch"){
                // A provider's self-reported hashes are not an authoritative manifest. Never expose bad output.
                clearLocal(*meta);
                for(auto& d:downloads_)if(d.file_id==it->first)cancelSource(d,d.peer,"whole-file hash mismatch");
            }else{
                // Repair a corrupt/missing local chunk; do not delete good replicas on output errors.
                bool corrupt=false;
                for(uint32_t i=0;i<meta->total_chunks;++i){std::vector<uint8_t> b;if(!readLocal(*meta,i,b)){catalog_.remove_local_chunk(meta->file_id,i);corrupt=true;}}
                if(!corrupt)assembly_attempted_.insert(*it);
            }
            ++it;
        }
    }
}
void FileModule::beginDrain(){
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    draining_=true;
}
bool FileModule::drainComplete() const{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    const auto peers=activePeers();
    for(const auto& meta:catalog_.get_all_files())for(uint32_t i=0;i<meta.total_chunks;++i){
        auto holders=catalog_.get_chunk_holders(meta.file_id,i);
        if(!holders.count(local_id_))continue;
        if(peers.empty())return false;
        size_t copies=0;
        for(const auto& p:peers)if(holders.count(p.peer_id))++copies;
        if(copies<std::min<size_t>(2,peers.size()))return false;
    }
    return true;
}
void FileModule::tick(){
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    const auto now=std::chrono::steady_clock::now();
    if(now-last_tick_<std::chrono::milliseconds(250))return;
    last_tick_=now;
    for(auto& d:downloads_)if(d.active&&!d.in_flight.empty()&&now-d.last_progress>std::chrono::seconds(12))cancelSource(d,d.peer,"source stalled");
    for(auto it=placement_pending_.begin();it!=placement_pending_.end();)if(now-it->second>std::chrono::seconds(4))it=placement_pending_.erase(it);else ++it;
    refreshJobs();
    for(const auto& job:jobs_)scheduleAll(job.first);
    completeJobs();
    auto peers=activePeers();
    auto files=catalog_.get_all_files();
    if(now-last_gossip_>=std::chrono::seconds(3)){
        last_gossip_=now;
        // Bounded catalog/availability repair; eventually reaches every peer and every file.
        if(!peers.empty()&&!files.empty()){
            const size_t total=peers.size()*files.size();
            for(size_t n=0;n<std::min<size_t>(32,total);++n){
                size_t pos=gossip_cursor_++%total;
                sendManifest(peers[pos/files.size()].endpoint,files[pos%files.size()]);
            }
        }
    }
    std::vector<PeerCandidate> candidates;
    for(const auto& p:peers)candidates.push_back({p.peer_id,p.endpoint.toString(),p.endpoint.port});
    if(!draining_)candidates.push_back({local_id_,"",0});
    // Recheck one local chunk every tick; corruption cannot remain a permanent availability claim.
    if(!files.empty()){
        const auto& meta=files[scrub_cursor_%files.size()];
        if(meta.total_chunks){
            uint32_t index=uint32_t((scrub_cursor_/files.size())%meta.total_chunks);
            if(catalog_.get_chunk_holders(meta.file_id,index).count(local_id_)){
                std::vector<uint8_t> bytes;
                if(!readLocal(meta,index,bytes)){
                    catalog_.remove_local_chunk(meta.file_id,index);
                    for(const auto& p:peers)send_(p.endpoint,STREAM_FILE_META,CHUNK_HAVE,encode(ChunkHave{compactId(meta.file_id),index,{0}}),0);
                }
            }
        }
        ++scrub_cursor_;
    }
    size_t sent=0;
    for(const auto& meta:files){
        if(!findMeta(compactId(meta.file_id))||findMeta(compactId(meta.file_id))->file_id!=meta.file_id)continue;
        for(uint32_t i=0;i<meta.total_chunks&&sent<8;++i){
            auto holders=catalog_.get_chunk_holders(meta.file_id,i);
            if(!holders.count(local_id_))continue;
            auto targets=ReplicaPlacer::select_targets(FileChunker::hash_to_hex(meta.file_id),i,local_id_,candidates,2);
            for(const auto& t:targets){
                if(t.peer_id==local_id_||holders.count(t.peer_id)||sent>=8)continue;
                auto peer=std::find_if(peers.begin(),peers.end(),[&](const chat::PeerView& p){return p.peer_id==t.peer_id;});
                if(peer==peers.end())continue;
                auto key=std::make_tuple(compactId(meta.file_id),i,uint16_t(t.peer_id));
                if(placement_pending_.count(key)||placement_pending_.size()>=128)continue;
                if(send_(peer->endpoint,STREAM_FILE_META,CHUNK_STORE,encode(ChunkRef{compactId(meta.file_id),i}),0)==SendResult::OK){
                    placement_pending_.emplace(key,now);++sent;
                }
            }
        }
    }
}
} // namespace p2p::files
