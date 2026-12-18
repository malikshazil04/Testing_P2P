#pragma once

#include "reliability_engine.hpp"

#include <cstdint>
#include <functional>
#include <vector>

namespace p2p::chat {

struct PeerView {
    uint16_t peer_id = 0;
    PeerIdentity endpoint;
};

using PeerListFn = std::function<std::vector<PeerView>()>;
using LocalIdFn = std::function<uint16_t()>;

} // namespace p2p::chat
