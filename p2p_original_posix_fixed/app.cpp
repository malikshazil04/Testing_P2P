#include "chat/chat.hpp"
#include "chat/console.hpp"
#include "membership/membership.hpp"
#include "storage/file_catalog.hpp"
#include "storage/file_module.hpp"
#include "storage/disk_io.hpp"
#include "transport/reliability/include/auth.hpp"
#include <sys/file.h>
#include <random>
#include "transport/net/include/udp_wrapper.h"
#include "transport/reliability/include/reliability_engine.hpp"

#include <arpa/inet.h>
#include <atomic>
#include <csignal>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <deque>
#include <mutex>
#include <sstream>
#include <thread>

namespace {
std::atomic<bool> running{true}, stopping{false};
void stop_signal(int) { stopping.store(true); }

p2p::PeerIdentity identity(uint32_t ip, uint16_t port) { return {ip, port}; }
}

int main(int argc, char** argv) {
    uint16_t port = p2p::DEFAULT_UDP_PORT;
    std::string bootstrap_ip, key;
    std::filesystem::path chunk_root;
    bool broadcast=true,insecure=false;
    uint16_t bootstrap_port = 0;
    auto parsePort=[](const std::string& value){size_t used=0;auto n=std::stoul(value,&used);if(used!=value.size()||!n||n>65535)throw std::runtime_error("invalid port");return uint16_t(n);};
    try {
    for (int i=1;i<argc;++i) {
        const std::string arg=argv[i];
        if(arg=="--port" && i+1<argc) port=parsePort(argv[++i]);
        else if(arg=="--bootstrap" && i+1<argc) {
            std::string value=argv[++i]; auto colon=value.rfind(':');
            if(colon==std::string::npos) { std::cerr<<"--bootstrap requires ip:port\n"; return 2; }
            bootstrap_ip=value.substr(0,colon); bootstrap_port=parsePort(value.substr(colon+1));
        } else if(arg=="--data-dir" && i+1<argc) chunk_root=argv[++i];
        else if(arg=="--no-broadcast") broadcast=false;
        else if(arg=="--insecure-lab") insecure=true;
        else if(arg=="--key" && i+1<argc) key=argv[++i];
        else if(arg=="--help") { std::cout<<"usage: p2p_node [--port PORT] [--bootstrap IP:PORT] [--key PASSPHRASE] [--data-dir DIR] [--no-broadcast] [--insecure-lab]\nSet P2P_GROUP_KEY to the same strong secret on each node.\n"; return 0; }
        else throw std::runtime_error("unknown/incomplete option: "+arg);
    }
    if(!bootstrap_ip.empty()){in_addr ip{};if(inet_pton(AF_INET,bootstrap_ip.c_str(),&ip)!=1)throw std::runtime_error("bootstrap must be IPv4:port");}
    std::string group_secret;
    if(const char* group=std::getenv("P2P_GROUP_KEY"))group_secret=group;
    if(group_secret.empty()&&!insecure)throw std::runtime_error("P2P_GROUP_KEY required; use --insecure-lab only for isolated demonstrations");
    if(!group_secret.empty()&&(group_secret.size()<16||group_secret.size()>1024))throw std::runtime_error("P2P_GROUP_KEY must be 16..1024 characters; use a random secret");
    if(chunk_root.empty())chunk_root=".p2p_chunks_"+std::to_string(port);
    p2p::storage::disk::private_dir(chunk_root);
    p2p::storage::disk::Fd lock(::open((chunk_root/".lock").c_str(),O_CREAT|O_RDWR|O_NOFOLLOW|O_CLOEXEC,0600));
    if(lock.fd<0||flock(lock.fd,LOCK_EX|LOCK_NB))throw std::runtime_error("data directory already in use");
    uint16_t persistent_id=0;
    auto identity_path=chunk_root/"node.id";
    if(std::filesystem::exists(identity_path)){auto b=p2p::storage::disk::read(identity_path,2);if(b.size()!=2)throw std::runtime_error("bad node.id");persistent_id=uint16_t((uint16_t(b[0])<<8)|b[1]);if(!persistent_id||persistent_id==65535)throw std::runtime_error("bad node ID");}
    else {std::random_device rd;do{persistent_id=uint16_t(rd());}while(!persistent_id||persistent_id==65535);p2p::storage::disk::atomic_write(identity_path,{uint8_t(persistent_id>>8),uint8_t(persistent_id)},false);}
    if(key.empty()) { const char* env=std::getenv("P2P_CHAT_KEY"); if(env) key=env; }
    std::signal(SIGINT,stop_signal); std::signal(SIGTERM,stop_signal);

    if(udp_startup()!=UDP_OK) { std::cerr<<"UDP startup failed\n"; return 1; }
    udp_socket_t* socket=nullptr;
    if(udp_socket_create(&socket,UDP_IPV4)!=UDP_OK) { udp_cleanup(); std::cerr<<"UDP socket creation failed\n"; return 1; }
    udp_endpoint_t local{}; udp_endpoint_any(&local,UDP_IPV4,port);
    if(udp_set_broadcast(socket,1)!=UDP_OK || udp_socket_bind(socket,&local)!=UDP_OK) {
        std::cerr<<"could not bind UDP port "<<port<<"\n"; udp_socket_destroy(socket); udp_cleanup(); return 1;
    }

    p2p::membership::MembershipManager membership(port, [socket](uint32_t ip,uint16_t dst_port,const std::vector<uint8_t>& bytes) {
        udp_endpoint_t dst{}; if(udp_endpoint_from_ipv4(&dst,ip,dst_port)!=UDP_OK) return false;
        return udp_send_to(socket,bytes.data(),bytes.size(),&dst,nullptr)==UDP_OK;
    },persistent_id);
    membership.set_broadcast(broadcast);
    membership.set_cache_path(chunk_root/"peers.txt");
    p2p::EngineConfig config; config.local_incarnation=membership.local_incarnation();
    if(!group_secret.empty())config.group_key=p2p::deriveGroupKey(group_secret);
    if(config.group_key.empty())std::cerr<<"WARNING: unauthenticated LAN lab mode; set identical P2P_GROUP_KEY on every node.\n";
    config.max_backlog_per_stream=256;
    config.max_streams_per_peer=16; // chat, metadata and bounded multiplexed file streams
    p2p::chat::ChatManager* chat_ptr=nullptr;
    p2p::files::FileModule* files_ptr=nullptr;
    struct PendingError{p2p::PeerIdentity peer;uint16_t stream;p2p::ErrorCode code;std::string message;};
    std::mutex error_mutex;std::deque<PendingError> errors;

    auto send_datagram=[socket](const p2p::PeerIdentity& peer,const std::vector<uint8_t>& bytes) {
        udp_endpoint_t dst{}; if(udp_endpoint_from_ipv4(&dst,peer.ip,peer.port)!=UDP_OK) return p2p::SendStatus::PERMANENT_FAILURE;
        const udp_status_t status=udp_send_to(socket,bytes.data(),bytes.size(),&dst,nullptr);
        if(status==UDP_OK) return p2p::SendStatus::OK;
        return udp_status_is_retryable(status) ? p2p::SendStatus::TEMPORARY_FAILURE : p2p::SendStatus::PERMANENT_FAILURE;
    };

    p2p::ReliabilityEngine engine(config,send_datagram,
        [&](const p2p::PeerIdentity& from,const p2p::Packet& packet,bool reliable) {
            if(!reliable) {
                membership.handle_control_packet(packet.header.msg_type,packet.payload.data(),packet.payload.size(),from.ip,from.port);
                return;
            }
            membership.notify_activity_by_endpoint(from.ip,from.port);
            if(packet.header.msg_type==p2p::CHAT_MSG && chat_ptr) chat_ptr->onPacket(from,packet);
            else if(files_ptr) files_ptr->onPacket(from,packet);
        },
        [&](const p2p::PeerIdentity& peer,uint16_t stream,p2p::ErrorCode code,const std::string& message) {
            // Engine callbacks may be synchronous inside a file send. Defer them so a
            // callback cannot recursively erase a Download currently being scheduled.
            if(code==p2p::ErrorCode::PEER_UNREACHABLE||code==p2p::ErrorCode::LOCAL_SEND_FAILURE||code==p2p::ErrorCode::SESSION_MISMATCH)membership.request_reconnect(peer.ip,peer.port);
            if(code==p2p::ErrorCode::AUTH_FAILED||code==p2p::ErrorCode::UNKNOWN_PEER||code==p2p::ErrorCode::MALFORMED_PACKET)return;
            std::lock_guard<std::mutex> lock(error_mutex);
            if(errors.size()<512)errors.push_back({peer,stream,code,message});

        });

    membership.set_control_send_fn([&engine](uint8_t type,uint32_t ip,uint16_t p,const std::vector<uint8_t>& data){engine.sendUnreliable({ip,p},p2p::STREAM_CONTROL,type,data);});
    const uint16_t self=membership.local_peer_id();
    auto peer_view=[&membership] {
        std::vector<p2p::chat::PeerView> out;
        for(const auto& p:membership.get_active_peers()) out.push_back({p.peer_id,{p.ipv4,p.port}});
        return out;
    };
    p2p::ui::Console console;
    console.setExternalStop(&stopping);
    p2p::chat::ChatManager chat(engine,peer_view,[&membership]{return membership.local_peer_id();},[&console](const std::string& s){console.print(s);});
    chat_ptr=&chat;
    if(!key.empty()) chat.setCipher(std::make_shared<p2p::chat::crypto::ChatCipher>(key));

    p2p::storage::FileCatalog catalog(self,chunk_root);
    p2p::files::FileModule files(catalog,self,peer_view,
        [&engine](const p2p::PeerIdentity& p,uint16_t stream,uint8_t type,const std::vector<uint8_t>& payload,uint8_t flags){return engine.sendReliable(p,stream,type,payload,flags);},
        [&engine](const p2p::PeerIdentity& p,uint16_t stream){engine.cancelStream(p,stream);},
        [&console](const std::string& s){console.print(s);},chunk_root);
    files_ptr=&files;
    if(const char* env=std::getenv("P2P_FILE_KEY")) files.setFileKey(env);

    membership.on_peer_joined([&](const p2p::membership::ActivePeer& p) {
        const p2p::PeerIdentity peer{p.ipv4,p.port}; engine.registerPeer(peer,p.remote_session,p.local_session);
        files.onPeerJoined(peer);
    });
    membership.on_peer_failed([&](uint16_t id) {
        for(const auto& p:membership.get_all_peers()) if(p.peer_id==id) {
            const p2p::PeerIdentity peer{p.ipv4,p.port}; engine.removePeer(peer); chat.onPeerGone(peer,id); files.onPeerGone(id);
        }
    });
    membership.on_peer_restarted([&](uint16_t id) {
        for(const auto& p:membership.get_active_peers()) if(p.peer_id==id) {
            const p2p::PeerIdentity peer{p.ipv4,p.port}; engine.registerPeer(peer,p.remote_session,p.local_session); chat.onPeerReset(peer); files.onPeerReset(peer); files.onPeerJoined(peer);
        }
    });
    membership.on_peer_leaving([&](uint16_t,const std::vector<p2p::membership::ActivePeer>&){});

    console.registerCommand("/help","list commands",[&](const std::string&){console.print(console.helpText());});
    console.registerCommand("/chat","/chat <text>",[&](const std::string& a){console.print(chat.formatReport(chat.sendToAll(a)));});
    console.registerCommand("/msg","/msg <peer_id> <text>",[&](const std::string& a){std::istringstream in(a);unsigned id=0;in>>std::hex>>id;std::string text;std::getline(in,text);if(!text.empty()&&text[0]==' ')text.erase(0,1);console.print(chat.formatReport(chat.sendPrivate(static_cast<uint16_t>(id),text)));});
    console.registerCommand("/peers","show active peers",[&](const std::string&){auto v=membership.get_active_peers(); console.print("peers="+std::to_string(v.size())); for(const auto& p:v) {std::ostringstream line;line<<"peer="<<std::hex<<p.peer_id<<" "<<p2p::PeerIdentity{p.ipv4,p.port}.toString();console.print(line.str());}});
    console.registerCommand("/selftest","/selftest [n]",[&](const std::string& a){uint32_t n=a.empty()?100:static_cast<uint32_t>(std::stoul(a));console.print(chat.formatReport(chat.runSelfTest(n)));});
    console.registerCommand("/history","show recent chat",[&](const std::string&){for(const auto& e:chat.history(20))console.print(e.who+": "+e.text);});
    console.registerCommand("/stats","show chat statistics",[&](const std::string&){auto net=engine.getEngineStatistics();console.print("auth_failures="+std::to_string(net.auth_failures)+" unknown_peer_drops="+std::to_string(net.unknown_peer_drops)+" malformed="+std::to_string(net.malformed_packets));auto s=chat.stats();console.print("sent="+std::to_string(s.messages_sent)+" received="+std::to_string(s.messages_received)+" delivery_failures="+std::to_string(s.delivery_failures));});
    console.registerCommand("/share","/share <path>",[&](const std::string& a){console.print(files.share(a));});
    console.registerCommand("/files","list known files",[&](const std::string&){console.print(files.listFiles());});
    console.registerCommand("/download","/download <file_id> [out_path]",[&](const std::string& a){console.print(files.startDownload(a));});
    console.registerCommand("/filekey","/filekey <passphrase|off>",[&](const std::string& a){files.setFileKey(a);console.print("file encryption updated");});
    console.registerCommand("/filestats","show transfer statistics",[&](const std::string&){console.print(files.stats());});
    console.registerCommand("/quit","leave and stop",[&](const std::string&){console.quit();});
    console.setDefaultHandler([&](const std::string& line){console.print(chat.formatReport(chat.sendToAll(line)));});

    std::thread network([&] {
        uint8_t buffer[UDP_WRAPPER_MAX_DATAGRAM];
        while(running.load()) {
            size_t n=0; udp_endpoint_t src{};
            const auto status=udp_recv_timeout(socket,buffer,sizeof(buffer),&n,&src,20);
            try {
            if(status==UDP_OK) {
                uint32_t ip=0; uint16_t src_port=0;
                if(udp_endpoint_to_ipv4(&src,&ip,&src_port)==UDP_OK) engine.processIncomingDatagram(identity(ip,src_port),buffer,n);
            }
            engine.handleTimeouts();
            std::deque<PendingError> pending;{std::lock_guard<std::mutex> lock(error_mutex);pending.swap(errors);}
            for(const auto& e:pending){chat.onEngineError(e.peer,e.stream,e.code,e.message);files.onEngineError(e.peer,e.stream,e.code);}
            chat.tick(); files.tick();
            }catch(const std::exception& e){console.print(std::string("[WORKER ERROR] ")+e.what());}
        }
    });
    std::cout<<"P2P node starting peer="<<std::hex<<self<<std::dec<<" port="<<port<<std::endl;
    membership.start(bootstrap_ip,bootstrap_port);
    console.run();
    files.beginDrain();
    auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(8);
    while(!files.drainComplete()&&std::chrono::steady_clock::now()<deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    if(!files.drainComplete())console.print("[LEAVE] replica drain incomplete; all local chunks retained");
    else console.print("[LEAVE] known remote replicas available (or no local chunks)");
    membership.stop(); running.store(false); if(network.joinable()) network.join();
    engine.stop(); udp_socket_destroy(socket); udp_cleanup();
    return 0;
    } catch(const std::exception& e){std::cerr<<"fatal: "<<e.what()<<std::endl;return 1;}
}
