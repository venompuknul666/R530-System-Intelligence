#ifndef R530_METRICS_CORE_H
#define R530_METRICS_CORE_H

namespace R530Metrics {

// GetProcessTimes returns CPU time in 100 ns units. Normalize to one logical CPU:
// 100% means one fully occupied core; multithreaded processes may exceed 100%.
inline double ProcessCpuPercent(unsigned long long cpuDelta100ns, unsigned long long elapsedMs) {
    if (elapsedMs == 0) return -1.0;
    return static_cast<double>(cpuDelta100ns) * 100.0 /
           (static_cast<double>(elapsedMs) * 10000.0);
}

// Final safety gate for an automatic priority increase. The caller separately
// confirms that the target belongs to the foreground app and is not R530 itself.
inline bool ShouldBoost(double effectiveLoad,
                        double threshold,
                        bool enoughMemory,
                        int highLoadSamples,
                        int requiredSamples,
                        bool foregroundValid,
                        bool targetValid,
                        double targetCpuOneCore,
                        double minimumTargetCpu,
                        bool protectedProcess,
                        bool manualPriorityChange,
                        bool alreadyBoosted) {
    return effectiveLoad >= threshold &&
           enoughMemory &&
           highLoadSamples >= requiredSamples &&
           foregroundValid &&
           targetValid &&
           targetCpuOneCore >= minimumTargetCpu &&
           !protectedProcess &&
           !manualPriorityChange &&
           !alreadyBoosted;
}

} // namespace R530Metrics

#endif // R530_METRICS_CORE_H
