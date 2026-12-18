#include "membership.hpp"
#include "../transport/reliability/include/protocol.hpp"
#include <iostream>
#include <random>
#include <set>
#include <algorithm>
#include <sstream>
#include "../storage/disk_io.hpp"
#include "../transport/reliability/include/auth.hpp"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#else
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#endif

namespace p2p::membership {

uint64_t MembershipManager::now_ms() {
    using namespace std::chrono;
    return static_cast<uint64_t>(
        duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
}

uint16_t MembershipManager::generate_candidate_id() const {
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<uint16_t> dist(1, 0xFFFE);
    return dist(gen);
}

std::vector<uint32_t> MembershipManager::get_broadcast_targets() const {
    std::set<uint32_t> targets;
    targets.insert(INADDR_BROADCAST);

#ifdef _WIN32
    ULONG buf_len = 15000;
    std::vector<uint8_t> buf(buf_len);
    auto* addrs = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data());
    if (GetAdaptersAddresses(AF_INET, GAA_FLAG_INCLUDE_PREFIX, nullptr, addrs, &buf_len) == NO_ERROR) {
        for (auto* a = addrs; a != nullptr; a = a->Next) {
            if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
            for (auto* u = a->FirstUnicastAddress; u != nullptr; u = u->Next) {
                auto* sin = reinterpret_cast<sockaddr_in*>(u->Address.lpSockaddr);
                uint32_t ip = ntohl(sin->sin_addr.s_addr);
                uint8_t prefix = u->OnLinkPrefixLength;
                uint32_t mask = (prefix == 0) ? 0 : (0xFFFFFFFFu << (32 - prefix));
                targets.insert(ip | ~mask);
            }
        }
    }
#else
    struct ifaddrs* ifaddr = nullptr;
    if (getifaddrs(&ifaddr) == 0) {
        for (auto* ifa = ifaddr; ifa != nullptr; ifa = ifa->ifa_next) {
            if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) continue;
            if (!(ifa->ifa_flags & IFF_UP) || !(ifa->ifa_flags & IFF_BROADCAST) || (ifa->ifa_flags & IFF_LOOPBACK)) continue;
            auto* sin = reinterpret_cast<sockaddr_in*>(ifa->ifa_addr);
            auto* net = reinterpret_cast<sockaddr_in*>(ifa->ifa_netmask);
            uint32_t ip = ntohl(sin->sin_addr.s_addr);
            uint32_t mask = net ? ntohl(net->sin_addr.s_addr) : 0xFFFFFF00u;
            targets.insert(ip | ~mask);
        }
        freeifaddrs(ifaddr);
    }
#endif
    return {targets.begin(), targets.end()};
}

uint32_t MembershipManager::resolve_local_ip_for(uint32_t remote_ip_host) const {
    if (remote_ip_host == INADDR_LOOPBACK) return INADDR_LOOPBACK;

#ifdef _WIN32
    ULONG buf_len = 15000;
    std::vector<uint8_t> buf(buf_len);
    auto* addrs = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data());
    if (GetAdaptersAddresses(AF_INET, GAA_FLAG_INCLUDE_PREFIX, nullptr, addrs, &buf_len) == NO_ERROR) {
        for (auto* a = addrs; a != nullptr; a = a->Next) {
            if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
            for (auto* u = a->FirstUnicastAddress; u != nullptr; u = u->Next) {
                auto* sin = reinterpret_cast<sockaddr_in*>(u->Address.lpSockaddr);
                uint32_t ip = ntohl(sin->sin_addr.s_addr);
                uint8_t prefix = u->OnLinkPrefixLength;
                uint32_t mask = (prefix == 0) ? 0 : (0xFFFFFFFFu << (32 - prefix));
                if ((ip & mask) == (remote_ip_host & mask)) return ip;
            }
        }
    }
#else
    struct ifaddrs* ifaddr = nullptr;
    if (getifaddrs(&ifaddr) == 0) {
        uint32_t matched = 0;
        for (auto* ifa = ifaddr; ifa != nullptr; ifa = ifa->ifa_next) {
            if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) continue;
            if (!(ifa->ifa_flags & IFF_UP) || (ifa->ifa_flags & IFF_LOOPBACK)) continue;
            auto* sin = reinterpret_cast<sockaddr_in*>(ifa->ifa_addr);
            auto* net = reinterpret_cast<sockaddr_in*>(ifa->ifa_netmask);
            uint32_t ip = ntohl(sin->sin_addr.s_addr);
            uint32_t mask = net ? ntohl(net->sin_addr.s_addr) : 0xFFFFFF00u;
            if ((ip & mask) == (remote_ip_host & mask)) {
                matched = ip;
                break;
            }
        }
        freeifaddrs(ifaddr);
        if (matched != 0) return matched;
    }
#endif
    return INADDR_LOOPBACK;
}

MembershipManager::MembershipManager(uint16_t listen_port, SendDatagramFn send_fn, uint16_t persistent_id)
    : listen_port_(listen_port), send_fn_(std::move(send_fn)) {
    std::random_device rd;
    std::mt19937 gen(rd());
    do { local_incarnation_ = gen(); } while(!local_incarnation_);
    local_peer_id_.store(persistent_id ? persistent_id : generate_candidate_id());
}

MembershipManager::~MembershipManager() {
    stop();
}

void MembershipManager::set_send_fn(SendDatagramFn send_fn) {
    send_fn_ = std::move(send_fn);
}

void MembershipManager::set_control_send_fn(ControlSendFn fn) {
    control_send_=std::move(fn); // Set before start().
}

void MembershipManager::start(const std::string& bootstrap_ip, uint16_t bootstrap_port) {
    if (running_.exchange(true)) return;
    joined_.store(true);
    run_discovery(bootstrap_ip, bootstrap_port);
    heartbeat_thread_ = std::thread(&MembershipManager::heartbeat_loop, this);
    sweeper_thread_   = std::thread(&MembershipManager::sweeper_loop, this);
}

void MembershipManager::stop() {
    if (!running_.exchange(false)) return;

    if (heartbeat_thread_.joinable()) heartbeat_thread_.join();
    if (sweeper_thread_.joinable()) sweeper_thread_.join();
    auto active  = get_active_peers();
    uint16_t my_id = local_peer_id_.load();

    std::vector<ActivePeer> remaining;
    remaining.reserve(active.size());
    for (const auto& p : active) {
        if (p.peer_id != my_id && p.status != PeerStatus::DEAD) {
            remaining.push_back(p);
        }
    }

    std::vector<PeerLeavingCb> l_cbs;
    {
        std::lock_guard<std::mutex> lock(cb_mutex_);
        l_cbs = leaving_cbs_;
    }
    for (const auto& cb : l_cbs) {
        cb(my_id, remaining);
    }

    for (const auto& p : active) {
        if (p.peer_id != my_id) {
            send_msg(LEAVE,p.ipv4,p.port,encode(MemberInfo{my_id,listen_port_,JOIN_STATUS_OK,local_incarnation_,p.marker,p.control_tx+1}));
        }
    }

    if (heartbeat_thread_.joinable()) heartbeat_thread_.join();
    if (sweeper_thread_.joinable()) sweeper_thread_.join();
}

void MembershipManager::on_peer_failed(PeerFailedCb cb) {
    std::lock_guard<std::mutex> lock(cb_mutex_);
    failed_cbs_.push_back(std::move(cb));
}

void MembershipManager::on_peer_left(PeerFailedCb cb) {
    std::lock_guard<std::mutex> lock(cb_mutex_);
    failed_cbs_.push_back(std::move(cb));
}

void MembershipManager::on_peer_joined(PeerJoinedCb cb) {
    std::lock_guard<std::mutex> lock(cb_mutex_);
    join_cbs_.push_back(std::move(cb));
}

void MembershipManager::on_peer_leaving(PeerLeavingCb cb) {
    std::lock_guard<std::mutex> lock(cb_mutex_);
    leaving_cbs_.push_back(std::move(cb));
}

void MembershipManager::on_peer_restarted(SessionResetCb cb) {
    std::lock_guard<std::mutex> lock(cb_mutex_);
    reset_cbs_.push_back(std::move(cb));
}

std::vector<ActivePeer> MembershipManager::get_active_peers() const {
    std::shared_lock<std::shared_mutex> lock(table_mutex_);
    std::vector<ActivePeer> out;
    out.reserve(peers_.size());
    for (const auto& [id, peer] : peers_) {
        if (peer.status == PeerStatus::ALIVE && id!=local_peer_id_.load()) {
            out.push_back(peer);
        }
    }
    return out;
}

std::vector<ActivePeer> MembershipManager::get_all_peers() const {
    std::shared_lock<std::shared_mutex> lock(table_mutex_);
    std::vector<ActivePeer> out;
    out.reserve(peers_.size());
    for (const auto& [id, peer] : peers_) {
        out.push_back(peer);
    }
    return out;
}

void MembershipManager::send_msg(uint8_t msg_type, uint32_t dst_ipv4_host, uint16_t dst_port,
                                 const std::vector<uint8_t>& payload) {
    if(control_send_) {control_send_(msg_type,dst_ipv4_host,dst_port,payload);return;}
    std::vector<uint8_t> datagram;
    if (!encodePacket(msg_type, 0, STREAM_CONTROL, 0, 0, payload, datagram)) return;
    if (send_fn_) send_fn_(dst_ipv4_host, dst_port, datagram);
}

namespace {
uint64_t challenge(){
    uint64_t n=0;
    std::random_device rd;
    do{n=(uint64_t(rd())<<32)|uint64_t(rd());}while(!n);
    return n;
}
bool valid_endpoint(uint32_t ip,uint16_t port) {
    return port && ip && ip!=0xffffffffu && (ip>>24)!=0 && (ip>>28)<14;
}
}

void MembershipManager::remember(uint32_t ip,uint16_t port,bool pinned) {
    if(!valid_endpoint(ip,port))return;
    auto key=std::make_pair(ip,port);
    auto it=candidates_.find(key);
    if(it==candidates_.end()){
        if(candidates_.size()>=MAX_CANDIDATES){
            auto oldest=candidates_.end();
            for(auto c=candidates_.begin();c!=candidates_.end();++c)
                if(!c->second.pinned&&(oldest==candidates_.end()||c->second.last_seen<oldest->second.last_seen))oldest=c;
            if(oldest==candidates_.end())return;
            candidates_.erase(oldest);
        }
        it=candidates_.try_emplace(key).first;
    }
    it->second.last_seen=now_ms();
    it->second.pinned=it->second.pinned||pinned;
}

void MembershipManager::probe(uint32_t ip,uint16_t port) {
    auto it=candidates_.find({ip,port});
    if(it==candidates_.end())return;
    auto& c=it->second;
    const uint64_t now=now_ms();
    if(c.last_probe&&now-c.last_probe<700)return;
    c.last_probe=now;
    if(c.expires<now)c.stage=0;
    if(c.stage==3||c.stage==4)return;
    if(!c.stage){
        c.join=challenge();c.answer=0;c.remote_id=0;c.remote_boot=0;c.expires=now+15000;c.stage=1;
    }
    auto status=c.stage==2?JOIN_STATUS_CONFIRM:JOIN_STATUS_OK;
    send_msg(c.stage==2?JOIN_ACK:JOIN,ip,port,
             encode(MemberInfo{local_peer_id(),listen_port_,status,local_incarnation_,c.join,c.answer}));
}
void MembershipManager::request_reconnect(uint32_t ip,uint16_t port){
    std::lock_guard<std::mutex> lock(reconnect_mutex_);
    if(reconnect_.size()<MAX_PEERS)reconnect_.emplace(ip,port);
}
void MembershipManager::mark_failed(uint16_t id){
    bool removed=false;
    {
        std::unique_lock<std::shared_mutex> lock(table_mutex_);
        auto it=peers_.find(id);
        if(it!=peers_.end()&&it->second.status!=PeerStatus::DEAD){
            it->second.status=PeerStatus::DEAD;removed=true;
            auto c=candidates_.find({it->second.ipv4,it->second.port});
            if(c!=candidates_.end()){c->second.stage=0;c->second.last_probe=0;}
        }
    }
    if(removed){
        std::vector<PeerFailedCb> callbacks;
        {std::lock_guard<std::mutex> lock(cb_mutex_);callbacks=failed_cbs_;}
        for(auto& cb:callbacks)try{cb(id);}catch(const std::exception& e){std::cerr<<"membership callback: "<<e.what()<<'\n';}
    }
}
void MembershipManager::activate(uint32_t ip,uint16_t port,uint16_t remote_id,uint32_t boot,uint64_t join,uint64_t answer){
    uint64_t t=now_ms();
    bool lower=local_peer_id()<remote_id;
    ByteWriter transcript;transcript.text("P2P-membership-session-1");
    transcript.u16(lower?local_peer_id():remote_id);transcript.u16(lower?remote_id:local_peer_id());
    transcript.u32(lower?local_incarnation_:boot);transcript.u32(lower?boot:local_incarnation_);
    transcript.u64(join);transcript.u64(answer);
    auto digest=sha256(transcript.buffer);
    ByteReader r(digest.data(),digest.size());
    uint32_t first=r.u32(),second=r.u32();uint64_t marker=r.u64();
    if(!first)first=1;
    if(!second)second=1;
    if(!marker)marker=1;
    ActivePeer peer{remote_id,ip,port,PeerStatus::ALIVE,boot,t,t};
    peer.local_session=lower?first:second;peer.remote_session=lower?second:first;peer.marker=marker;
    bool fresh=false,restarted=false;
    {
        std::unique_lock<std::shared_mutex> lock(table_mutex_);
        auto it=peers_.find(remote_id);
        for(const auto& entry:peers_)
            if(entry.first!=remote_id&&entry.second.status!=PeerStatus::DEAD&&entry.second.ipv4==ip&&entry.second.port==port)return;
        if(it!=peers_.end()&&it->second.status!=PeerStatus::DEAD&&(it->second.ipv4!=ip||it->second.port!=port))return;
        if(it!=peers_.end()&&it->second.status!=PeerStatus::DEAD&&it->second.marker==marker)return;
        if(it==peers_.end()&&peers_.size()>=MAX_PEERS){
            auto dead=std::find_if(peers_.begin(),peers_.end(),[](const auto& e){return e.second.status==PeerStatus::DEAD;});
            if(dead!=peers_.end())peers_.erase(dead);else return;
        }
        it=peers_.find(remote_id);
        fresh=it==peers_.end()||it->second.status==PeerStatus::DEAD;
        restarted=!fresh;
        peers_[remote_id]=peer;
    }
    if(verified_.size()>=MAX_PEERS)verified_.erase(verified_.begin());
    verified_.emplace(ip,port);save_cache();
    std::vector<PeerJoinedCb> joined;std::vector<SessionResetCb> reset;
    {std::lock_guard<std::mutex> lock(cb_mutex_);if(fresh)joined=join_cbs_;if(restarted)reset=reset_cbs_;}
    for(auto& cb:reset)try{cb(remote_id);}catch(const std::exception& e){std::cerr<<"membership reset callback: "<<e.what()<<'\n';}
    for(auto& cb:joined)try{cb(peer);}catch(const std::exception& e){std::cerr<<"membership join callback: "<<e.what()<<'\n';}
}
void MembershipManager::send_peer_list(uint32_t ip,uint16_t port){
    std::vector<PeerEntry> list;
    for(const auto& peer:get_active_peers())
        if(peer.ipv4!=ip||peer.port!=port)list.push_back({peer.peer_id,peer.ipv4,peer.port});
    send_msg(PEER_LIST,ip,port,encode(list));
}

void MembershipManager::save_cache(){
    if(cache_path_.empty())return;
    std::ostringstream out;
    for(const auto& ep:verified_)out<<ep.first<<" "<<ep.second<<"\n";
    auto s=out.str();
    try{storage::disk::atomic_write(cache_path_,std::vector<uint8_t>(s.begin(),s.end()));}
    catch(const std::exception& e){std::cerr<<"peer cache: "<<e.what()<<'\n';}
}
void MembershipManager::run_discovery(const std::string& bootstrap_ip, uint16_t bootstrap_port) {
    std::lock_guard<std::mutex> serial(transition_mutex_);
    if(!cache_path_.empty()&&std::filesystem::exists(cache_path_)){
        try{auto b=storage::disk::read(cache_path_,8192);std::istringstream in(std::string(b.begin(),b.end()));uint32_t ip;unsigned port;
            while(in>>ip>>port&&verified_.size()<MAX_PEERS){if(port<=65535&&valid_endpoint(ip,uint16_t(port))){remember(ip,uint16_t(port));verified_.emplace(ip,uint16_t(port));}}
        }catch(const std::exception&){}
    }
    if(!bootstrap_ip.empty()&&bootstrap_port){
        in_addr addr{};
        if(inet_pton(AF_INET,bootstrap_ip.c_str(),&addr)==1){
            auto ip=ntohl(addr.s_addr);
            remember(ip,bootstrap_port,true);
            probe(ip,bootstrap_port);
        }
    }
}

void MembershipManager::notify_activity_by_id(uint16_t peer_id) {
    uint64_t t = now_ms();
    std::unique_lock<std::shared_mutex> lock(table_mutex_);
    auto it = peers_.find(peer_id);
    if (it != peers_.end() && it->second.status != PeerStatus::DEAD) {
        it->second.last_seen_ms = t;
        if (it->second.status == PeerStatus::SUSPECT) it->second.status = PeerStatus::ALIVE;
    }
}

void MembershipManager::notify_activity_by_endpoint(uint32_t src_ipv4_host, uint16_t src_port) {
    uint64_t t = now_ms();
    std::unique_lock<std::shared_mutex> lock(table_mutex_);
    for (auto& [id, peer] : peers_) {
        if (peer.ipv4 == src_ipv4_host && peer.port == src_port && peer.status != PeerStatus::DEAD) {
            peer.last_seen_ms = t;
            if (peer.status == PeerStatus::SUSPECT) peer.status = PeerStatus::ALIVE;
            break;
        }
    }
}

void MembershipManager::handle_control_packet(uint8_t type,const uint8_t* bytes,size_t len,uint32_t ip,uint16_t port) {
    if(!running_.load()||!valid_endpoint(ip,port)||len>MAX_PAYLOAD_SIZE)return;
    std::lock_guard<std::mutex> serial(transition_mutex_);
    if(!running_.load())return;
    const uint64_t t=now_ms();
    std::vector<uint8_t> payload;
    if(len){if(!bytes)return;payload.assign(bytes,bytes+len);}
    if(type==PEER_LIST){
        // Lists are untrusted hints. Only a directly confirmed member may share them.
        auto peers=get_active_peers();
        if(std::none_of(peers.begin(),peers.end(),[&](const ActivePeer& p){return p.ipv4==ip&&p.port==port;}))return;
        std::vector<PeerEntry> entries;
        if(!decode(payload,entries)||entries.size()>MAX_PEERS)return;
        for(const auto& e:entries){
            if(e.peer_id==local_peer_id()||e.peer_id==PEER_ID_NONE||e.peer_id==0xffff)continue;
            if(!valid_endpoint(e.ipv4,e.port))continue;
            // 127/8 advertised by another LAN machine is not our loopback.
            if((e.ipv4>>24)==127&&(ip>>24)!=127)continue;
            if(std::any_of(peers.begin(),peers.end(),[&](const ActivePeer& p){return p.ipv4==e.ipv4&&p.port==e.port;}))continue;
            remember(e.ipv4,e.port);
            probe(e.ipv4,e.port);
        }
        return;
    }
    if(type!=DISCOVER&&type!=JOIN&&type!=JOIN_ACK&&type!=LEAVE&&type!=HEARTBEAT)return;
    MemberInfo m{};
    if(!decode(payload,m)||!m.incarnation||!m.peer_id||m.peer_id==0xffff)return;
    if(m.peer_id==local_peer_id()){
        if(type==JOIN&&m.incarnation!=local_incarnation_)
            send_msg(JOIN_ACK,ip,port,encode(MemberInfo{m.peer_id,listen_port_,JOIN_STATUS_ID_TAKEN,local_incarnation_,m.nonce,0}));
        return;
    }
    if(type==DISCOVER){
        if(m.status!=JOIN_STATUS_OK)return;
        auto peers=get_active_peers();
        if(std::any_of(peers.begin(),peers.end(),[&](const ActivePeer& p){return p.peer_id==m.peer_id&&p.ipv4==ip&&p.port==port&&p.incarnation==m.incarnation;}))return;
        remember(ip,port);probe(ip,port);return;
    }
    if(type==HEARTBEAT||type==LEAVE){
        // Reject stale boot IDs, wrong endpoints, wrong session marker, replayed control counters.
        bool leave=false;
        {
            std::unique_lock<std::shared_mutex> lock(table_mutex_);
            auto it=peers_.find(m.peer_id);
            if(m.status!=JOIN_STATUS_OK||it==peers_.end()||it->second.status==PeerStatus::DEAD||
                it->second.ipv4!=ip||it->second.port!=port||it->second.incarnation!=m.incarnation||
                m.nonce!=it->second.marker||m.echo<=it->second.control_rx)return;
            it->second.control_rx=m.echo;
            it->second.last_seen_ms=t;it->second.status=PeerStatus::ALIVE;leave=type==LEAVE;
        }
        if(leave)mark_failed(m.peer_id);
        return;
    }
    if(!m.nonce||m.status==JOIN_STATUS_ID_TAKEN)return;
    if(type==JOIN){
        if(m.status!=JOIN_STATUS_OK||m.echo)return;
        remember(ip,port);
        auto pos=candidates_.find({ip,port});if(pos==candidates_.end())return;
        auto& c=pos->second;
        if(local_peer_id()<m.peer_id){
            // Deterministic initiator resolves simultaneous joins.
            if(c.stage==3||c.stage==4)c.stage=0;
            probe(ip,port);return;
        }
        if((c.stage!=3&&c.stage!=4)||c.expires<t||c.join!=m.nonce||c.remote_id!=m.peer_id||c.remote_boot!=m.incarnation){
            c.stage=3;c.join=m.nonce;c.answer=challenge();c.remote_id=m.peer_id;c.remote_boot=m.incarnation;c.expires=t+15000;
        }
        send_msg(JOIN_ACK,ip,port,encode(MemberInfo{local_peer_id(),listen_port_,JOIN_STATUS_OK,local_incarnation_,c.answer,c.join}));
        return;
    }
    auto pos=candidates_.find({ip,port});if(pos==candidates_.end())return;
    auto& c=pos->second;
    if(c.expires<t)return;
    if(m.status==JOIN_STATUS_OK&&local_peer_id()<m.peer_id&&(c.stage==1||c.stage==2)&&m.echo==c.join){
        if(c.stage==2&&(c.answer!=m.nonce||c.remote_id!=m.peer_id||c.remote_boot!=m.incarnation))return;
        c.stage=2;c.answer=m.nonce;c.remote_id=m.peer_id;c.remote_boot=m.incarnation;
        activate(ip,port,m.peer_id,m.incarnation,c.join,c.answer);
        send_msg(JOIN_ACK,ip,port,encode(MemberInfo{local_peer_id(),listen_port_,JOIN_STATUS_CONFIRM,local_incarnation_,c.join,c.answer}));
    }else if(m.status==JOIN_STATUS_CONFIRM&&m.peer_id<local_peer_id()&&(c.stage==3||c.stage==4)&&
        c.join==m.nonce&&c.answer==m.echo&&c.remote_id==m.peer_id&&c.remote_boot==m.incarnation){
        activate(ip,port,m.peer_id,m.incarnation,c.join,c.answer);
        c.stage=4;c.expires=t+15000;
        send_msg(JOIN_ACK,ip,port,encode(MemberInfo{local_peer_id(),listen_port_,JOIN_STATUS_CONFIRMED,local_incarnation_,c.answer,c.join}));
        send_peer_list(ip,port);
    }else if(m.status==JOIN_STATUS_CONFIRMED&&local_peer_id()<m.peer_id&&c.stage==2&&
        c.join==m.echo&&c.answer==m.nonce&&c.remote_id==m.peer_id&&c.remote_boot==m.incarnation){
        c.stage=0;send_peer_list(ip,port);
    }

}

void MembershipManager::heartbeat_loop() {
    while(running_.load()){
        std::this_thread::sleep_for(std::chrono::milliseconds(SWEEPER_TICK_MS));
        if(!running_.load())break;
        std::lock_guard<std::mutex> serial(transition_mutex_);
        const uint64_t t=now_ms();
        std::set<std::pair<uint32_t,uint16_t>> failed;
        {std::lock_guard<std::mutex> lock(reconnect_mutex_);failed.swap(reconnect_);}
        for(const auto& ep:failed){
            for(const auto& p:get_all_peers())if(p.ipv4==ep.first&&p.port==ep.second&&p.status!=PeerStatus::DEAD)mark_failed(p.peer_id);
            remember(ep.first,ep.second);
            if(auto it=candidates_.find(ep);it!=candidates_.end()){it->second.stage=0;it->second.last_probe=0;probe(ep.first,ep.second);}
        }
        std::vector<ActivePeer> targets;
        {
            std::unique_lock<std::shared_mutex> lock(table_mutex_);
            for(auto& [id,p]:peers_)
                if(id!=local_peer_id()&&p.status!=PeerStatus::DEAD&&t-p.last_tx_ms>=HEARTBEAT_INTERVAL_MS){
                    p.last_tx_ms=t;++p.control_tx;targets.push_back(p);
                }
        }
        for(const auto& p:targets)send_msg(HEARTBEAT,p.ipv4,p.port,encode(MemberInfo{local_peer_id(),listen_port_,JOIN_STATUS_OK,local_incarnation_,p.marker,p.control_tx}));
        if(t-last_discovery_<2500)continue;
        last_discovery_=t;
        auto active=get_active_peers();
        auto payload=encode(MemberInfo{local_peer_id(),listen_port_,JOIN_STATUS_OK,local_incarnation_});
        if(broadcast_)for(auto b:get_broadcast_targets())send_msg(DISCOVER,b,listen_port_,payload);
        for(auto& [endpoint,c]:candidates_){
            (void)c;
            if(c.stage==2||std::none_of(active.begin(),active.end(),[&](const ActivePeer& p){return p.ipv4==endpoint.first&&p.port==endpoint.second;}))
                probe(endpoint.first,endpoint.second);
        }
        for(const auto& p:active)send_peer_list(p.ipv4,p.port);
    }
}

void MembershipManager::sweeper_loop() {
    while (running_.load()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(SWEEPER_TICK_MS));
        if (!running_.load()) break;
        std::lock_guard<std::mutex> serial(transition_mutex_);

        uint16_t my_id = local_peer_id_.load();
        std::vector<uint16_t> failed_peers;

        {
            std::unique_lock<std::shared_mutex> lock(table_mutex_);
            uint64_t t = now_ms();
            for (auto& [id, p] : peers_) {
                if (id == my_id || p.status == PeerStatus::DEAD || t <= p.last_seen_ms) continue;
                uint64_t silence = t - p.last_seen_ms;
                if (silence > DEAD_TIMEOUT_MS) {
                    p.status = PeerStatus::DEAD;
                    if(auto c=candidates_.find({p.ipv4,p.port});c!=candidates_.end()){c->second.stage=0;c->second.last_probe=0;}
                    failed_peers.push_back(id);
                } else if (silence > SUSPECT_TIMEOUT_MS && p.status == PeerStatus::ALIVE) {
                    p.status = PeerStatus::SUSPECT;
                }
            }
        }

        if (!failed_peers.empty()) {
            std::vector<PeerFailedCb> f_cbs;
            {
                std::lock_guard<std::mutex> lock(cb_mutex_);
                f_cbs = failed_cbs_;
            }
            for (uint16_t dead_id : failed_peers) {
                for (const auto& cb : f_cbs) cb(dead_id);
            }
        }
    }
}

} // namespace p2p::membership
