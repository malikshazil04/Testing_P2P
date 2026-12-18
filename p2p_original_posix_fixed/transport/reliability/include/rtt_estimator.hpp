// rtt_estimator.hpp -- Jacobson/Karels RTT estimation and retransmission timeout (RTO)
//
//   first sample R :  SRTT = R,  RTTVAR = R / 2
//   later samples  :  RTTVAR = (1 - beta)  * RTTVAR + beta  * |SRTT - R|     (beta  = 1/4)
//                     SRTT   = (1 - alpha) * SRTT   + alpha * R               (alpha = 1/8)
//   RTO = SRTT + 4 * RTTVAR, clamped to [min_rto, max_rto]
//
// Karn's algorithm: the CALLER must only feed samples measured from packets that were never
// retransmitted (an ACK for a retransmitted packet could belong to the first or the second copy).
// The ReliabilityEngine enforces this. Backoff for repeated timeouts is applied per packet:
// timeout = RTO * 2^(number of retransmissions so far), never above max_rto.
#pragma once

#include <chrono>
#include <cstdint>

namespace p2p {

using Clock = std::chrono::steady_clock;   // monotonic: unaffected by system clock changes
using TimePoint = Clock::time_point;

// Milliseconds from `from` to `to` (negative if `to` is earlier, e.g. an invalid timestamp).
inline double elapsedMs(TimePoint from, TimePoint to) {
    return std::chrono::duration<double, std::milli>(to - from).count();
}

struct RttConfig {
    double initial_rto_ms = 200.0;     // used until the first valid sample
    double min_rto_ms = 50.0;          // LAN friendly; avoids spurious retransmits from timer jitter
    double max_rto_ms = 2000.0;
    double max_sample_ms = 60000.0;    // samples above this are treated as invalid
    double alpha = 0.125;
    double beta = 0.25;
};

class RttEstimator {
public:
    explicit RttEstimator(const RttConfig& config = RttConfig());

    // Feed one RTT measurement. Returns false (and ignores it) if the value is negative, NaN,
    // infinite or above max_sample_ms.
    bool addSample(double rtt_ms);

    double rtoMs() const { return rto_ms_; }                     // base RTO without backoff
    double rtoWithBackoffMs(uint32_t retransmissions) const;     // RTO * 2^retransmissions, clamped
    double srttMs() const { return srtt_ms_; }
    double rttvarMs() const { return rttvar_ms_; }
    bool hasSample() const { return has_sample_; }
    const RttConfig& config() const { return config_; }

    void reset();                                                // new peer session: forget everything

private:
    double clampRto(double rto_ms) const;

    RttConfig config_;
    bool has_sample_ = false;
    double srtt_ms_ = 0.0;
    double rttvar_ms_ = 0.0;
    double rto_ms_ = 0.0;
};

} // namespace p2p
