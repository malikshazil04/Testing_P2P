#include "rtt_estimator.hpp"

#include <algorithm>
#include <cmath>

namespace p2p {

namespace {
constexpr double RTTVAR_MULTIPLIER = 4.0;   // the "4" in RTO = SRTT + 4 * RTTVAR
}

RttEstimator::RttEstimator(const RttConfig& config) : config_(config) {
    // Defend against nonsense configuration so the estimator can never produce invalid timeouts.
    if (!(config_.min_rto_ms > 0.0)) config_.min_rto_ms = 1.0;
    if (!(config_.max_rto_ms >= config_.min_rto_ms)) config_.max_rto_ms = config_.min_rto_ms;
    if (!(config_.max_sample_ms > 0.0)) config_.max_sample_ms = 60000.0;
    if (!(config_.alpha > 0.0 && config_.alpha < 1.0)) config_.alpha = 0.125;
    if (!(config_.beta > 0.0 && config_.beta < 1.0)) config_.beta = 0.25;
    if (!std::isfinite(config_.initial_rto_ms)) config_.initial_rto_ms = config_.min_rto_ms;
    reset();
}

void RttEstimator::reset() {
    has_sample_ = false;
    srtt_ms_ = 0.0;
    rttvar_ms_ = 0.0;
    rto_ms_ = clampRto(config_.initial_rto_ms);
}

double RttEstimator::clampRto(double rto_ms) const {
    return std::min(config_.max_rto_ms, std::max(config_.min_rto_ms, rto_ms));
}

bool RttEstimator::addSample(double rtt_ms) {
    if (!std::isfinite(rtt_ms) || rtt_ms < 0.0 || rtt_ms > config_.max_sample_ms) return false;

    if (!has_sample_) {
        srtt_ms_ = rtt_ms;
        rttvar_ms_ = rtt_ms / 2.0;
        has_sample_ = true;
    } else {
        // RTTVAR is updated with the OLD srtt, then srtt moves (order matters, see RFC 6298).
        rttvar_ms_ = (1.0 - config_.beta) * rttvar_ms_ + config_.beta * std::fabs(srtt_ms_ - rtt_ms);
        srtt_ms_ = (1.0 - config_.alpha) * srtt_ms_ + config_.alpha * rtt_ms;
    }
    rto_ms_ = clampRto(srtt_ms_ + RTTVAR_MULTIPLIER * rttvar_ms_);
    return true;
}

double RttEstimator::rtoWithBackoffMs(uint32_t retransmissions) const {
    double timeout = rto_ms_;
    // Doubling stops as soon as we hit the maximum, so a huge retransmission count cannot overflow.
    for (uint32_t i = 0; i < retransmissions && timeout < config_.max_rto_ms; i++) timeout *= 2.0;
    return std::min(timeout, config_.max_rto_ms);
}

} // namespace p2p
