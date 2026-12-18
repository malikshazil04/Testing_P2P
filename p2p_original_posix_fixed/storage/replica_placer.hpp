#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace p2p::storage {

struct PeerCandidate {
    uint32_t peer_id;
    std::string ip;
    uint16_t port;
};

class ReplicaPlacer {
public:
    // Selects the same globally ranked target peers at every node using
    // Rendezvous (HRW) hashing over (file_id, chunk_index, peer_id). The local
    // id is retained in the signature for compatibility, but placement must
    // not depend on which peer happens to run the calculation.
    static std::vector<PeerCandidate> select_targets(
        const std::string& file_id,
        uint32_t chunk_index,
        uint32_t local_peer_id,
        const std::vector<PeerCandidate>& active_peers,
        size_t replication_factor = 2) {
        if (replication_factor == 0 || active_peers.empty()) {
            return {};
        }

        std::vector<PeerCandidate> unique_peers;
        unique_peers.reserve(active_peers.size());
        for (const auto& peer : active_peers) {
            const auto existing = std::find_if(
                unique_peers.begin(), unique_peers.end(),
                [&peer](const PeerCandidate& candidate) {
                    return candidate.peer_id == peer.peer_id;
                });
            if (existing != unique_peers.end()) {
                continue;
            }
            unique_peers.push_back(peer);
        }

        (void)local_peer_id;
        struct ScoredPeer {
            PeerCandidate candidate;
            uint64_t weight;
        };
        std::vector<ScoredPeer> scored;
        scored.reserve(unique_peers.size());
        for (const auto& peer : unique_peers) {
            scored.push_back({peer, compute_hrw_weight(file_id, chunk_index, peer.peer_id)});
        }

        std::sort(scored.begin(), scored.end(),
                  [](const ScoredPeer& lhs, const ScoredPeer& rhs) {
                      if (lhs.weight != rhs.weight) {
                          return lhs.weight > rhs.weight;
                      }
                      return lhs.candidate.peer_id < rhs.candidate.peer_id;
                  });

        const size_t target_count = std::min(replication_factor, scored.size());
        std::vector<PeerCandidate> targets;
        targets.reserve(target_count);
        for (size_t i = 0; i < target_count; ++i) {
            targets.push_back(scored[i].candidate);
        }
        return targets;
    }

private:
    static uint64_t compute_hrw_weight(
        const std::string& file_id,
        uint32_t chunk_index,
        uint32_t peer_id) {
        // FNV-1a over a length-prefixed, fixed-width encoding of the tuple.
        uint64_t hash = UINT64_C(14695981039346656037);
        const auto add_byte = [&hash](uint8_t byte) {
            hash ^= byte;
            hash *= UINT64_C(1099511628211);
        };

        uint64_t length = static_cast<uint64_t>(file_id.size());
        for (unsigned int shift = 0; shift < 64; shift += 8) {
            add_byte(static_cast<uint8_t>(length >> shift));
        }
        for (unsigned char byte : file_id) {
            add_byte(byte);
        }
        for (unsigned int shift = 0; shift < 32; shift += 8) {
            add_byte(static_cast<uint8_t>(chunk_index >> shift));
        }
        for (unsigned int shift = 0; shift < 32; shift += 8) {
            add_byte(static_cast<uint8_t>(peer_id >> shift));
        }
        return hash;
    }
};

} // namespace p2p::storage
