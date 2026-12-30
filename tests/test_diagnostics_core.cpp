#include "../src/diagnostics_core.h"
#include <cassert>
#include <cstdint>
#include <cstring>

static void SetSmartChecksum(unsigned char page[512]) {
    unsigned sum = 0;
    for (unsigned i = 0; i < 511; ++i) sum = (sum + page[i]) & 0xFFu;
    page[511] = static_cast<unsigned char>((256u - sum) & 0xFFu);
}

static void SetSmartAttribute(unsigned char page[512], unsigned slot, unsigned char id,
                              unsigned char current, std::uint64_t raw) {
    unsigned char* entry = page + 2 + slot * 12;
    entry[0] = id;
    entry[3] = current;
    for (unsigned i = 0; i < 6; ++i) entry[5 + i] = static_cast<unsigned char>((raw >> (8 * i)) & 0xFFu);
}

int main() {
    using namespace R530Diagnostics;

    const unsigned char validSmartPage[4] = { 1, 2, 3, 250 };
    const unsigned char invalidSmartPage[4] = { 1, 2, 3, 4 };
    assert(SmartChecksumValid(validSmartPage, sizeof(validSmartPage)));
    assert(!SmartChecksumValid(invalidSmartPage, sizeof(invalidSmartPage)));
    assert(!SmartChecksumValid(NULL, 4));
    assert(SmartThresholdFailed(10, 20));
    assert(!SmartThresholdFailed(20, 20));
    assert(SmartThresholdFailed(0, 20));
    assert(!SmartThresholdFailed(10, 0));
    assert(SmartCriticalRawAttribute(5));
    assert(SmartCriticalRawAttribute(10));
    assert(SmartCriticalRawAttribute(184));
    assert(SmartCriticalRawAttribute(187));
    assert(SmartCriticalRawAttribute(197));
    assert(SmartCriticalRawAttribute(198));
    assert(!SmartCriticalRawAttribute(9));
    assert(SmartRaw48(NULL) == 0);
    const unsigned char sixBytes[6] = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB };
    assert(SmartRaw48(sixBytes) == 0xAB8967452301ULL);

    unsigned char data[512] = {0};
    unsigned char thresholds[512] = {0};
    SetSmartAttribute(data, 0, 5, 100, 2);
    SetSmartAttribute(data, 1, 197, 50, 3);
    SetSmartAttribute(data, 2, 198, 100, 1);
    SetSmartAttribute(data, 3, 187, 100, 1);
    data[2 + 1] = 0x34; data[2 + 2] = 0x12; data[2 + 4] = 90;
    thresholds[2] = 5; thresholds[3] = 10;
    thresholds[14] = 197; thresholds[15] = 60;
    SetSmartChecksum(data);
    SetSmartChecksum(thresholds);
    SmartAttributeSummary smart;
    assert(AnalyzeAtaSmartPages(data, sizeof(data), thresholds, sizeof(thresholds), true, smart));
    assert(smart.attributes == 4);
    assert(smart.records.size() == 4);
    assert(smart.records[0].id == 5);
    assert(smart.records[0].flags == 0x1234);
    assert(smart.records[0].current == 100);
    assert(smart.records[0].worst == 90);
    assert(smart.records[0].thresholdKnown && smart.records[0].threshold == 10);
    assert(smart.records[1].thresholdKnown && smart.records[1].threshold == 60);
    assert(smart.records[1].thresholdFailed);
    assert(smart.reallocated == 2);
    assert(smart.pending == 3);
    assert(smart.uncorrectable == 1);
    assert(smart.otherCriticalRawWarning);
    assert(smart.thresholdFailure);

    // A valid data page remains useful when the drive/controller does not expose thresholds.
    SmartAttributeSummary withoutThresholds;
    assert(AnalyzeAtaSmartPages(data, sizeof(data), thresholds, sizeof(thresholds), false, withoutThresholds));
    assert(withoutThresholds.attributes == 4);
    assert(!withoutThresholds.records[0].thresholdKnown);
    assert(!withoutThresholds.thresholdFailure);
    assert(withoutThresholds.pending == 3 && withoutThresholds.uncorrectable == 1);

    // A corrupt thresholds page must not be trusted or cause false threshold warnings.
    unsigned char badThresholds[512];
    std::memcpy(badThresholds, thresholds, sizeof(badThresholds));
    badThresholds[511] ^= 0x80;
    SmartAttributeSummary badThresholdSummary;
    assert(AnalyzeAtaSmartPages(data, sizeof(data), badThresholds, sizeof(badThresholds), true, badThresholdSummary));
    assert(!badThresholdSummary.records[0].thresholdKnown);
    assert(!badThresholdSummary.thresholdFailure);

    assert(!AnalyzeAtaSmartPages(data, 100, thresholds, sizeof(thresholds), true, smart));
    data[511] ^= 0x01;
    assert(!AnalyzeAtaSmartPages(data, sizeof(data), thresholds, sizeof(thresholds), true, smart));

    assert(AddressInModule(0x10001000u, 0x10000000u, 0x2000u));
    assert(!AddressInModule(0x10002000u, 0x10000000u, 0x2000u));
    assert(!AddressInModule(0x0FFFFFFFu, 0x10000000u, 0x2000u));
    assert(EtwPerfInfoDpcOpcode(66));
    assert(EtwPerfInfoDpcOpcode(68));
    assert(EtwPerfInfoDpcOpcode(69));
    assert(EtwPerfInfoIsrOpcode(67));
    assert(!EtwPerfInfoDpcOpcode(67));
    assert(!EtwPerfInfoIsrOpcode(68));

    unsigned char payload[12] = {0};
    const std::uint32_t address = 0x12345678u;
    std::memcpy(payload + 8, &address, sizeof(address));
    std::uint32_t parsedAddress = 0;
    assert(EtwPerfInfoRoutineAddress(66, payload, sizeof(payload), parsedAddress));
    assert(parsedAddress == address);
    assert(EtwPerfInfoRoutineAddress(68, payload, sizeof(payload), parsedAddress));
    assert(EtwPerfInfoRoutineAddress(69, payload, sizeof(payload), parsedAddress));
    assert(EtwPerfInfoRoutineAddress(67, payload, sizeof(payload), parsedAddress));
    assert(!EtwPerfInfoRoutineAddress(67, payload, 11, parsedAddress));
    assert(!EtwPerfInfoRoutineAddress(42, payload, sizeof(payload), parsedAddress));
    assert(!EtwPerfInfoRoutineAddress(68, NULL, sizeof(payload), parsedAddress));
    return 0;
}
