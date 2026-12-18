#include "membership/membership.hpp"
#include "storage/file_module.hpp"
#include "storage/disk_io.hpp"
#include "protocol.hpp"
#include "auth.hpp"
#include <cassert>
#include <iostream>
#include <mutex>
#include <random>
#include <thread>

using namespace p2p;
using namespace p2p::storage;
using namespace p2p::membership;

int main(){
    // MemberInfo legacy length remains decodable for transport tests; the live membership uses challenges.
    MemberInfo wire{2,9000,JOIN_STATUS_OK,123,456,789},decoded;
    assert(decode(encode(wire),decoded)&&decoded.nonce==456&&decoded.echo==789);
    auto root=std::filesystem::temp_directory_path()/("p2p-regression-"+std::to_string(std::random_device{}()));
    disk::private_dir(root);
    try{
        // Membership: an advertised PEER_LIST entry is not an accepted connection; ACK must echo the challenge.
        {
            MembershipManager m(9010,nullptr,10);
            m.set_broadcast(false);
            std::mutex mutex;
            std::vector<std::tuple<uint8_t,uint32_t,uint16_t,std::vector<uint8_t>>> sent;
            m.set_control_send_fn([&](uint8_t type,uint32_t ip,uint16_t port,const std::vector<uint8_t>& p){
                std::lock_guard<std::mutex> lock(mutex);sent.emplace_back(type,ip,port,p);
            });
            m.start("127.0.0.1",9011);
            auto deliver=[&](uint8_t type,const std::vector<uint8_t>& payload,uint16_t source){
                m.handle_control_packet(type,payload.data(),payload.size(),0x7f000001,source);
            };
            deliver(PEER_LIST,encode(std::vector<PeerEntry>{{33,0x7f000001,9012}}),9011);
            assert(m.get_active_peers().empty());
            MemberInfo request{};
            {std::lock_guard<std::mutex> lock(mutex);
             for(auto& msg:sent)if(std::get<0>(msg)==JOIN&&std::get<2>(msg)==9011)assert(decode(std::get<3>(msg),request));}
            assert(request.nonce);
            deliver(JOIN_ACK,encode(MemberInfo{20,5555,JOIN_STATUS_OK,123,456,request.nonce^1u}),9011);
            assert(m.get_active_peers().empty());
            deliver(JOIN_ACK,encode(MemberInfo{20,5555,JOIN_STATUS_OK,123,456,request.nonce}),9011);
            auto peers=m.get_active_peers();
            assert(peers.size()==1&&peers[0].port==9011&&peers[0].peer_id==20&&peers[0].marker);
            auto marker=peers[0].marker;
            deliver(LEAVE,encode(MemberInfo{20,5555,JOIN_STATUS_OK,123,marker,1}),9012); // wrong endpoint
            deliver(LEAVE,encode(MemberInfo{20,5555,JOIN_STATUS_OK,123,marker^1u,1}),9011); // wrong session marker
            assert(m.get_active_peers().size()==1);
            deliver(HEARTBEAT,encode(MemberInfo{20,5555,JOIN_STATUS_OK,123,marker,2}),9011);
            deliver(LEAVE,encode(MemberInfo{20,5555,JOIN_STATUS_OK,123,marker,1}),9011); // replayed counter
            assert(m.get_active_peers().size()==1);
            deliver(LEAVE,encode(MemberInfo{20,5555,JOIN_STATUS_OK,123,marker,3}),9011);
            assert(m.get_active_peers().empty());
            deliver(JOIN_ACK,encode(MemberInfo{20,5555,JOIN_STATUS_OK,123,456,request.nonce}),9011); // old handshake
            assert(m.get_active_peers().empty());
            m.stop();
        }
        std::cout<<"PASS: list is only a hint; challenge mismatch, advertised-port rewrite, replayed/wrong-endpoint LEAVE rejected\n";
        // File parsing and chunk availability, unsolicited/malicious frames.
        auto store=root/"store";
        FileCatalog c(1,store);
        PeerIdentity remote{0x7f000001,9011};
        p2p::files::FileModule module(c,1,[&]{return std::vector<p2p::chat::PeerView>{{2,remote}};},
          [](auto&&...){return SendResult::OK;},[](auto&&...){},[](auto&&...){},store);
        auto deliver=[&](uint8_t t,std::vector<uint8_t> p,uint16_t stream=STREAM_FILE_META,uint8_t flags=0){
            Packet v;v.header.msg_type=t;v.header.stream_id=stream;v.header.flags=flags;v.payload=std::move(p);module.onPacket(remote,v);
        };
        FileManifest f{};f.file_id=0x01000000;f.sha256[0]=1;f.file_size=2*1024*1024;f.name="../unsafe";
        deliver(FILE_MANIFEST,encode(f));assert(c.get_all_files().empty());
        f.name="sample.bin";f.file_size=UINT64_MAX;deliver(FILE_MANIFEST,encode(f));assert(c.get_all_files().empty());
        f.file_size=2*1024*1024;f.file_id=9;deliver(FILE_MANIFEST,encode(f));assert(c.get_all_files().empty());
        f.file_id=0x01000000;deliver(FILE_MANIFEST,encode(f));assert(c.get_all_files().size()==1);
        Sha256Hash id{};id[0]=1;
        FileManifest collision=f;collision.sha256[31]=1;deliver(FILE_MANIFEST,encode(collision));assert(c.get_all_files().size()==1);
        deliver(CHUNK_HAVE,encode(ChunkHave{f.file_id,3,{1}}));
        deliver(CHUNK_HAVE,encode(ChunkHave{f.file_id,2,{1}}));
        assert(c.get_chunk_holders(id,3).count(2)&&c.get_chunk_holders(id,2).count(2));
        deliver(CHUNK_HAVE,encode(ChunkHave{f.file_id,UINT32_MAX,{1}}));
        assert(c.get_chunk_holders(id,UINT32_MAX).empty());
        deliver(CHUNK_HAVE,encode(ChunkHave{f.file_id,0,{4,0,0,0}}));
        assert(c.get_chunk_holders(id,2).count(2)&&!c.get_chunk_holders(id,3).count(2));
        ByteWriter malformed;malformed.u32(f.file_id);malformed.u32(UINT32_MAX);malformed.u32(0);
        auto hash=sha256(reinterpret_cast<const uint8_t*>("x"),1);malformed.bytes(hash.data(),32);malformed.u8('x');
        deliver(CHUNK_DATA,malformed.buffer,STREAM_FILE_BASE,F_FIN);
        assert(c.get_all_files().front().chunks.empty());
        malformed.buffer[4]=malformed.buffer[5]=malformed.buffer[6]=malformed.buffer[7]=0;
        deliver(CHUNK_DATA,malformed.buffer,STREAM_FILE_BASE,F_FIN);
        assert(!std::filesystem::exists(store/(FileChunker::hash_to_hex(id)+"_chunk_0.bin")));
        assert(c.get_all_files().front().chunks.empty());
        std::cout<<"PASS: unsafe/oversized/colliding manifests, out-of-range and unsolicited chunks rejected; HAVE snapshot and individual updates correct\n";
        // Disk: metadata, full hash, no overwrite, corruption not advertised after restart.
        auto diskroot=root/"durable";disk::private_dir(diskroot);
        std::vector<uint8_t> bytes(MIN_SHARED_FILE_SIZE+13,37);
        auto source=root/"source.bin";disk::atomic_write(source,bytes);
        FileMetadata meta;
        {
            FileCatalog cat(7,diskroot);
            meta=cat.share_file(source);
            auto out=root/"output.bin";disk::atomic_write(out,{1,2,3});
            std::string error;
            assert(!FileChunker().reassemble_file(meta,diskroot,out,&error));
            assert(disk::read(out,10)==std::vector<uint8_t>({1,2,3}));
            auto good=root/"good.bin";
            assert(FileChunker().reassemble_file(meta,diskroot,good,&error));
            assert(disk::read(good,bytes.size())==bytes);
        }
        {
            FileCatalog cat(7,diskroot);
            assert(cat.get_all_files().size()==1);
            for(uint32_t i=0;i<meta.total_chunks;++i)assert(cat.get_chunk_holders(meta.file_id,i).count(7));
            auto path=diskroot/(FileChunker::hash_to_hex(meta.file_id)+"_chunk_0.bin");
            disk::atomic_write(path,{1});
        }
        {
            FileCatalog cat(7,diskroot);
            assert(!cat.get_chunk_holders(meta.file_id,0).count(7));
            assert(cat.get_chunk_holders(meta.file_id,1).count(7));
        }
        std::cout<<"PASS: durable catalog, chunk hash recovery, corruption excluded, no-clobber verified assembly\n";
    }catch(...){std::filesystem::remove_all(root);throw;}
    std::filesystem::remove_all(root);
}
