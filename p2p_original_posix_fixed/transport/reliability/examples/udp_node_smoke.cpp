#include "udp_node.cpp"
#include <atomic>
#include <cstdio>
#include <mutex>
#include <thread>
#include <string>
using namespace p2p;
int main() {
    UdpNode na, nb;
    if (!na.open(0) || !nb.open(0)) { std::printf("open failed\n"); return 1; }
    PeerIdentity A{0x7F000001u, na.localPort()}, B{0x7F000001u, nb.localPort()};
    std::mutex m; int got = 0;
    EngineConfig ca; ca.local_incarnation = generateIncarnation();
    EngineConfig cb; cb.local_incarnation = generateIncarnation();
    ReliabilityEngine ea(ca, [&](const PeerIdentity& to, const std::vector<uint8_t>& d) { return na.sendDatagram(to, d); },
                         [](const PeerIdentity&, const Packet&, bool) {});
    ReliabilityEngine eb(cb, [&](const PeerIdentity& to, const std::vector<uint8_t>& d) { return nb.sendDatagram(to, d); },
                         [&](const PeerIdentity&, const Packet& p, bool reliable) {
                             if (reliable) { std::lock_guard<std::mutex> g(m); got++; } (void)p; });
    ea.registerPeer(B, cb.local_incarnation); eb.registerPeer(A, ca.local_incarnation);
    std::atomic<bool> run{true};
    std::thread ta([&] { na.run(ea, run); }), tb([&] { nb.run(eb, run); });
    for (int i = 0; i < 20; i++) ea.sendReliable(B, STREAM_CHAT, CHAT_MSG, encodeText("hi " + std::to_string(i)));
    for (int w = 0; w < 300; w++) { { std::lock_guard<std::mutex> g(m); if (got >= 20) break; } std::this_thread::sleep_for(std::chrono::milliseconds(10)); }
    run = false; ta.join(); tb.join();
    std::printf("two nodes over udp_wrapper: %d/20 chat messages delivered, pending=%zu\n", got, ea.getPendingPackets(B, STREAM_CHAT));
    return got == 20 ? 0 : 1;
}
