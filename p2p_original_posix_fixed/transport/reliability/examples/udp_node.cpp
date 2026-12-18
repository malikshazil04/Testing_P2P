/**
 * @file udp_node.cpp
 * @brief UdpNode: the ONE place where the process's UDP socket is used. Built on udp_wrapper (no OS socket code here).
 *
 * Owner: Noman (socket loop). Other members do not touch the socket.
 *
 * Usage
 * -----
 *   UdpNode node;
 *   node.open(9000);                                  // 0 = let the OS choose a port
 *   EngineConfig cfg; cfg.local_incarnation = generateIncarnation();
 *   ReliabilityEngine engine(cfg,
 *       [&node](const PeerIdentity& to, const std::vector<uint8_t>& d) { return node.sendDatagram(to, d); },
 *       deliver_cb, error_cb);
 *   std::atomic<bool> running{true};
 *   std::thread loop([&] { node.run(engine, running); });   // or call node.run() on the main thread
 *   ...
 *   running = false; loop.join();
 */
#ifndef P2P_UDP_NODE_CPP
#define P2P_UDP_NODE_CPP

#include "reliability_engine.hpp"
#include "udp_wrapper.h"

#include <atomic>
#include <cstdint>
#include <vector>

namespace p2p {

class UdpNode {
public:
    /** Largest datagram the engine can produce (header + max payload + auth tag). */
    static constexpr size_t RECV_BUFFER = 2048;

    UdpNode() = default;
    ~UdpNode() { close(); }
    UdpNode(const UdpNode&) = delete;
    UdpNode& operator=(const UdpNode&) = delete;

    /** Start the wrapper and bind one IPv4 UDP socket on all interfaces. port 0 = any free port. */
    bool open(uint16_t port) {
        if (udp_startup() != UDP_OK) return false;
        if (udp_socket_create(&sock_, UDP_IPV4) != UDP_OK) { udp_cleanup(); return false; }
        udp_endpoint_t any;
        udp_endpoint_any(&any, UDP_IPV4, port);
        if (udp_socket_bind(sock_, &any) != UDP_OK) { close(); return false; }
        udp_set_buffer_sizes(sock_, 1u << 20, 1u << 20);       // bigger buffers survive bursts
        udp_set_broadcast(sock_, 1);                            // needed for LAN discovery (DISCOVER / JOIN broadcast)
        udp_endpoint_t local;
        if (udp_socket_get_local_endpoint(sock_, &local) == UDP_OK) local_port_ = local.port;
        return true;
    }

    void close() {
        if (sock_ != nullptr) { udp_socket_destroy(sock_); sock_ = nullptr; udp_cleanup(); }
    }

    /** The port actually bound (useful after open(0)). */
    uint16_t localPort() const { return local_port_; }

    /**
     * SendCallback for the engine. Translates the wrapper's status into the engine's SendStatus.
     * May be called from any thread (the wrapper is thread-safe).
     */
    SendStatus sendDatagram(const PeerIdentity& to, const std::vector<uint8_t>& datagram) {
        if (sock_ == nullptr) return SendStatus::PERMANENT_FAILURE;
        udp_endpoint_t dest;
        if (udp_endpoint_from_ipv4(&dest, to.ip, to.port) != UDP_OK) return SendStatus::PERMANENT_FAILURE;
        switch (udp_send_to(sock_, datagram.data(), datagram.size(), &dest, nullptr)) {
            case UDP_OK:
                return SendStatus::OK;
            case UDP_WOULD_BLOCK:
            case UDP_ERR_TRANSIENT:
                return SendStatus::TEMPORARY_FAILURE;      // retried by the engine; does not use the loss budget
            default:
                return SendStatus::PERMANENT_FAILURE;      // bad address, closed socket, too large ...
        }
    }

    /**
     * Receive loop. Run it on ONE thread until `running` becomes false.
     * Each pass: wait up to 10 ms for a datagram, hand it to the engine, then run the engine's timers.
     */
    void run(ReliabilityEngine& engine, std::atomic<bool>& running) {
        uint8_t buf[RECV_BUFFER];
        while (running.load()) {
            size_t n = 0;
            udp_endpoint_t from;
            udp_status_t st = udp_recv_timeout(sock_, buf, sizeof(buf), &n, &from, 10);
            if (st == UDP_OK) {
                PeerIdentity peer;
                if (udp_endpoint_to_ipv4(&from, &peer.ip, &peer.port) == UDP_OK)
                    engine.processIncomingDatagram(peer, buf, n);   // IPv6 senders are ignored (engine is IPv4 only)
            }
            // UDP_TIMEOUT: nothing arrived; UDP_ERR_MSG_TOO_LARGE: oversized datagram dropped by the wrapper.
            engine.handleTimeouts();                            // retransmissions, delayed ACKs, send retries
        }
    }

private:
    udp_socket_t* sock_ = nullptr;
    uint16_t local_port_ = 0;
};

}  // namespace p2p

#endif  // P2P_UDP_NODE_CPP
