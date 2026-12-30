#ifndef R530_DIAGNOSTICS_CORE_H
#define R530_DIAGNOSTICS_CORE_H

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace R530Diagnostics {

struct SmartAttributeRecord {
    unsigned id;
    std::uint16_t flags;
    unsigned char current;
    unsigned char worst;
    std::uint64_t raw;
    bool thresholdKnown;
    unsigned char threshold;
    bool thresholdFailed;

    SmartAttributeRecord()
        : id(0), flags(0), current(0), worst(0), raw(0), thresholdKnown(false),
          threshold(0), thresholdFailed(false) {}
};

struct SmartAttributeSummary {
    unsigned attributes;
    bool thresholdFailure;
    bool otherCriticalRawWarning;
    std::uint64_t reallocated;
    std::uint64_t pending;
    std::uint64_t uncorrectable;
    std::vector<SmartAttributeRecord> records;

    SmartAttributeSummary()
        : attributes(0), thresholdFailure(false), otherCriticalRawWarning(false),
          reallocated(0), pending(0), uncorrectable(0) {}
};

inline bool SmartChecksumValid(const unsigned char* bytes, std::size_t length) {
    if (!bytes || length == 0) return false;
    unsigned int sum = 0;
    for (std::size_t i = 0; i < length; ++i) sum = (sum + bytes[i]) & 0xFFu;
    return sum == 0;
}

inline bool SmartThresholdFailed(unsigned char current, unsigned char threshold) {
    // A normalized current value of zero is also below every nonzero failure threshold.
    return threshold != 0 && current < threshold;
}

inline bool SmartCriticalRawAttribute(unsigned char id) {
    // Widely used ATA attributes that merit attention when raw values are non-zero.
    // Their exact raw semantics remain vendor-specific; this is a conservative warning list.
    return id == 5 || id == 10 || id == 184 || id == 187 || id == 197 || id == 198;
}

inline std::uint64_t SmartRaw48(const unsigned char* raw) {
    if (!raw) return 0;
    std::uint64_t value = 0;
    for (unsigned i = 0; i < 6; ++i) value |= ((std::uint64_t)raw[i]) << (i * 8);
    return value;
}

inline bool AnalyzeAtaSmartPages(const unsigned char* dataPage, std::size_t dataLength,
                                 const unsigned char* thresholdPage, std::size_t thresholdLength,
                                 bool thresholdsRequested, SmartAttributeSummary& result) {
    result = SmartAttributeSummary();
    if (!dataPage || dataLength < 512 || !SmartChecksumValid(dataPage, 512)) return false;

    unsigned char thresholdValue[256] = {0};
    bool thresholdPresent[256] = {false};
    if (thresholdsRequested && thresholdPage && thresholdLength >= 512 &&
        SmartChecksumValid(thresholdPage, 512)) {
        for (unsigned i = 0; i < 30; ++i) {
            const unsigned char* entry = thresholdPage + 2 + i * 12;
            if (entry[0] != 0) {
                thresholdValue[entry[0]] = entry[1];
                thresholdPresent[entry[0]] = true;
            }
        }
    }

    for (unsigned i = 0; i < 30; ++i) {
        const unsigned char* entry = dataPage + 2 + i * 12;
        const unsigned char id = entry[0];
        if (id == 0) continue;
        ++result.attributes;
        SmartAttributeRecord record;
        record.id = id;
        record.flags = (std::uint16_t)entry[1] | ((std::uint16_t)entry[2] << 8);
        record.current = entry[3];
        record.worst = entry[4];
        record.raw = SmartRaw48(entry + 5);
        record.thresholdKnown = thresholdPresent[id];
        record.threshold = thresholdValue[id];
        record.thresholdFailed = record.thresholdKnown && SmartThresholdFailed(record.current, record.threshold);
        if (record.thresholdFailed) result.thresholdFailure = true;
        result.records.push_back(record);

        if (SmartCriticalRawAttribute(id) && record.raw > 0) {
            if (id == 5) result.reallocated = record.raw;
            else if (id == 197) result.pending = record.raw;
            else if (id == 198) result.uncorrectable = record.raw;
            else result.otherCriticalRawWarning = true;
        }
    }
    return true;
}

inline bool AddressInModule(std::uint64_t address, std::uint64_t base, std::uint64_t imageSize) {
    return imageSize != 0 && address >= base && address - base < imageSize;
}

inline bool EtwPerfInfoDpcOpcode(unsigned char opcode) {
    return opcode == 66 || opcode == 68 || opcode == 69;
}

inline bool EtwPerfInfoIsrOpcode(unsigned char opcode) {
    return opcode == 67;
}

inline bool EtwPerfInfoRoutineAddress(unsigned char opcode, const unsigned char* payload,
                                      std::size_t payloadLength, std::uint32_t& routine) {
    routine = 0;
    if ((!EtwPerfInfoDpcOpcode(opcode) && !EtwPerfInfoIsrOpcode(opcode)) ||
        !payload || payloadLength < 12) return false;
    std::memcpy(&routine, payload + 8, sizeof(routine));
    return routine != 0;
}

} // namespace R530Diagnostics

#endif
