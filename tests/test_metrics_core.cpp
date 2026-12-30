#include "../src/metrics_core.h"
#include <cassert>
#include <cmath>

int main() {
    // One core fully occupied for one second = 100%.
    assert(std::fabs(R530Metrics::ProcessCpuPercent(10000000ULL, 1000) - 100.0) < 0.001);
    // Two fully occupied cores may report 200%.
    assert(std::fabs(R530Metrics::ProcessCpuPercent(20000000ULL, 1000) - 200.0) < 0.001);
    assert(R530Metrics::ProcessCpuPercent(1000ULL, 0) < 0.0);

    // All safety gates pass.
    assert(R530Metrics::ShouldBoost(95.0, 82.0, true, 3, 3, true, true,
                                    25.0, 10.0, false, false, false));
    // Do not boost an unrelated foreground process when another process causes load.
    assert(!R530Metrics::ShouldBoost(99.0, 82.0, true, 3, 3, true, true,
                                     2.0, 10.0, false, false, false));
    assert(!R530Metrics::ShouldBoost(99.0, 82.0, false, 3, 3, true, true,
                                     50.0, 10.0, false, false, false));
    assert(!R530Metrics::ShouldBoost(99.0, 82.0, true, 3, 3, true, true,
                                     50.0, 10.0, true, false, false));
    assert(!R530Metrics::ShouldBoost(99.0, 82.0, true, 3, 3, true, true,
                                     50.0, 10.0, false, true, false));
    assert(!R530Metrics::ShouldBoost(99.0, 82.0, true, 3, 3, true, true,
                                     50.0, 10.0, false, false, true));
    assert(!R530Metrics::ShouldBoost(81.0, 82.0, true, 3, 3, true, true,
                                     50.0, 10.0, false, false, false));
    assert(!R530Metrics::ShouldBoost(99.0, 82.0, true, 2, 3, true, true,
                                     50.0, 10.0, false, false, false));
    return 0;
}
