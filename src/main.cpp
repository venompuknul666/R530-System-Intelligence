#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN
#define _WIN32_DCOM
#define NOMINMAX
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#ifndef WINVER
#define WINVER 0x0601
#endif
#include <windows.h>
#include <winioctl.h>
#include <commctrl.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <pdh.h>

// MinGW-w64 headers may omit these documented PDH status constants.
#ifndef PDH_CSTATUS_VALID_DATA
#define PDH_CSTATUS_VALID_DATA ((DWORD)0x00000000L)
#endif
#ifndef PDH_CSTATUS_NEW_DATA
#define PDH_CSTATUS_NEW_DATA ((DWORD)0x00000001L)
#endif
#include <powrprof.h>
#include <shlobj.h>
#include <shellapi.h>
#include <wbemidl.h>
#include <oleauto.h>
#include <evntrace.h>
#include <evntcons.h>
#include <string>
#include <vector>
#include <map>
#include <utility>
#include <algorithm>
#include <sstream>
#include <iomanip>
#include <fstream>
#include <ctime>
#include <cwctype>
#include <cwchar>
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <process.h>
#include "metrics_core.h"
#include "diagnostics_core.h"

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "pdh.lib")
#pragma comment(lib, "powrprof.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "advapi32.lib")

static const wchar_t* APP_NAME = L"R530 System Intelligence 0.4.0-alpha";
static const UINT_PTR TIMER_ID = 1;
static const UINT TIMER_INTERVAL_MS = 3000;

enum ControlId {
    IDC_TITLE = 100,
    IDC_CPU = 101,
    IDC_RAM = 102,
    IDC_DISK = 103,
    IDC_FREQ = 104,
    IDC_CORES = 105,
    IDC_STATUS = 106,
    IDC_MODE = 200,
    IDC_ADAPTIVE = 201,
    IDC_REFRESH = 202,
    IDC_PRIORITY_LOW = 203,
    IDC_PRIORITY_NORMAL = 204,
    IDC_PRIORITY_HIGH = 205,
    IDC_RESTORE = 206,
    IDC_LOGS = 207,
    IDC_PROCESS_LIST = 208,
    IDC_DIAG = 209,
    IDC_GPU = 210,
    IDC_ALL_CORES = 211,
    IDC_POWER_BALANCED = 212,
    IDC_ETW_CAPTURE = 213
};

enum WorkMode { MODE_MONITOR = 0, MODE_BALANCED = 1, MODE_GAME = 2, MODE_BROWSER = 3 };

struct ProcessSample {
    ULONGLONG cpu100ns;
    ULONGLONG sampleTick;
    ULONGLONG creationTime;
    ULONGLONG readBytes;
    ULONGLONG writeBytes;
};

struct ProcessInfo {
    DWORD pid;
    DWORD parentPid;
    std::wstring name;
    double cpu;
    SIZE_T workingSet;
    SIZE_T privateBytes;
    double readMBps;
    double writeMBps;
    DWORD priority;
    DWORD threadCount;
    DWORD_PTR affinityMask;
    bool cpuValid;
    bool memoryValid;
    bool ioValid;
    bool priorityValid;
    bool affinityValid;
};

struct ThreadSample {
    ULONGLONG cpu100ns;
    ULONGLONG sampleTick;
    ULONGLONG creationTime;
};

struct TopThreadInfo {
    DWORD tid;
    double cpu;
};

struct PriorityChange {
    DWORD oldClass;
    DWORD appliedClass;
    ULONGLONG creationTime;
    bool automatic;
};

struct AffinityChange {
    DWORD_PTR oldMask;
    DWORD_PTR appliedMask;
    ULONGLONG creationTime;
};

// The SDK documentation notes this structure was omitted from WinNT.h.
// Define a private project type to avoid depending on a particular SDK header version.
struct R530_PROCESSOR_POWER_INFORMATION {
    ULONG Number;
    ULONG MaxMhz;
    ULONG CurrentMhz;
    ULONG MhzLimit;
    ULONG MaxIdleState;
    ULONG CurrentIdleState;
};

struct PerfCounter {
    PDH_HCOUNTER handle;
    double value;
    bool valid;
    PerfCounter() : handle(NULL), value(0.0), valid(false) {}
};

struct PerfData {
    PDH_HQUERY query;
    std::vector<PerfCounter> cores;
    PerfCounter diskLatency;
    PerfCounter diskQueue;
    PerfCounter pageReads;
    PerfCounter dpcTime;
    PerfCounter interruptTime;
    bool ready;
    PerfData() : query(NULL), ready(false) {}

    bool Add(PerfCounter& c, const wchar_t* path) {
        if (!query) return false;
        PDH_HCOUNTER h = NULL;
        PDH_STATUS s = PdhAddEnglishCounterW(query, path, 0, &h);
        if (s != ERROR_SUCCESS) return false;
        c.handle = h;
        return true;
    }

    void Init(DWORD processorCount) {
        if (PdhOpenQueryW(NULL, 0, &query) != ERROR_SUCCESS) return;
        DWORD coreCount = processorCount > 64 ? 64 : processorCount;
        cores.resize(coreCount);
        for (DWORD i = 0; i < coreCount; ++i) {
            wchar_t path[128];
            wsprintfW(path, L"\\Processor(%lu)\\%% Processor Time", (unsigned long)i);
            Add(cores[i], path); // Keep the index even if a localized/missing counter fails.
        }
        Add(diskLatency, L"\\PhysicalDisk(_Total)\\Avg. Disk sec/Transfer");
        Add(diskQueue, L"\\PhysicalDisk(_Total)\\Current Disk Queue Length");
        Add(pageReads, L"\\Memory\\Pages Input/sec");
        Add(dpcTime, L"\\Processor(_Total)\\% DPC Time");
        Add(interruptTime, L"\\Processor(_Total)\\% Interrupt Time");
        PdhCollectQueryData(query);
        ready = true;
    }

    void Read(PerfCounter& c) {
        c.valid = false;
        if (!c.handle) return;
        PDH_FMT_COUNTERVALUE v;
        DWORD type = 0;
        PDH_STATUS s = PdhGetFormattedCounterValue(c.handle, PDH_FMT_DOUBLE, &type, &v);
        if (s == ERROR_SUCCESS && (v.CStatus == PDH_CSTATUS_VALID_DATA || v.CStatus == PDH_CSTATUS_NEW_DATA)) {
            c.value = v.doubleValue;
            c.valid = true;
        }
    }

    void Collect() {
        if (!ready || !query) return;
        if (PdhCollectQueryData(query) != ERROR_SUCCESS) return;
        for (size_t i = 0; i < cores.size(); ++i) Read(cores[i]);
        Read(diskLatency);
        Read(diskQueue);
        Read(pageReads);
        Read(dpcTime);
        Read(interruptTime);
    }

    void Close() {
        if (query) PdhCloseQuery(query);
        query = NULL;
        ready = false;
    }
};


#pragma pack(push, 1)
struct R530_IDEREGS {
    BYTE bFeaturesReg;
    BYTE bSectorCountReg;
    BYTE bSectorNumberReg;
    BYTE bCylLowReg;
    BYTE bCylHighReg;
    BYTE bDriveHeadReg;
    BYTE bCommandReg;
    BYTE bReserved;
};
struct R530_SENDCMDINPARAMS {
    DWORD cBufferSize;
    R530_IDEREGS irDriveRegs;
    BYTE bDriveNumber;
    BYTE bReserved[3];
    DWORD dwReserved[4];
    BYTE bBuffer[1];
};
struct R530_DRIVERSTATUS {
    BYTE bDriverError;
    BYTE bIDEStatus;
    BYTE bReserved[2];
    DWORD dwReserved[2];
};
struct R530_SENDCMDOUTPARAMS {
    DWORD cBufferSize;
    R530_DRIVERSTATUS DriverStatus;
    BYTE bBuffer[1];
};
#pragma pack(pop)

struct R530SmartDisk {
    DWORD number;
    std::wstring model;
    bool smartAvailable;
    bool predictionValid;
    bool failurePredicted;
    bool thresholdFailure;
    bool otherCriticalRawWarning;
    ULONGLONG reallocated;
    ULONGLONG pending;
    ULONGLONG uncorrectable;
    unsigned attributes;
    std::vector<R530Diagnostics::SmartAttributeRecord> smartAttributes;
    std::wstring health;
    R530SmartDisk() : number(0), smartAvailable(false), predictionValid(false), failurePredicted(false),
        thresholdFailure(false), otherCriticalRawWarning(false), reallocated(0), pending(0), uncorrectable(0), attributes(0) {}
};

struct R530NvApiThermalSensor {
    DWORD controller;
    LONG defaultMinTemp;
    LONG defaultMaxTemp;
    LONG currentTemp;
    LONG target;
};
struct R530NvApiThermalSettingsV2 {
    DWORD version;
    DWORD count;
    R530NvApiThermalSensor sensor[3];
};
struct R530NvApiUtilDomain {
    DWORD flags;
    DWORD percentage;
};
struct R530NvApiDynamicPstatesInfoEx {
    DWORD version;
    DWORD flags;
    R530NvApiUtilDomain utilization[8];
};
struct R530DriverRange {
    ULONG_PTR base;
    DWORD imageSize;
    std::wstring name;
};
struct R530EtwDriverCount {
    unsigned long long dpc;
    unsigned long long isr;
};

static HWND g_main = NULL;
static HANDLE g_singleInstanceMutex = NULL;
static HWND g_titleLabel = NULL;
static HWND g_cpuLabel = NULL, g_ramLabel = NULL, g_diskLabel = NULL, g_freqLabel = NULL;
static HWND g_coreLabel = NULL, g_statusLabel = NULL, g_gpuLabel = NULL, g_diagLabel = NULL;
static HWND g_modeCombo = NULL, g_adaptiveButton = NULL, g_processList = NULL;
static HFONT g_font = NULL, g_titleFont = NULL;
static SYSTEM_INFO g_sysInfo;
static PerfData g_perf;
static std::map<DWORD, ProcessSample> g_processSamples;
static std::map<DWORD, ProcessSample> g_ioSamples;
static std::map<DWORD, ThreadSample> g_threadSamples;
static std::vector<TopThreadInfo> g_topThreads;
static DWORD g_threadOwnerPid = 0;
static std::map<DWORD, PriorityChange> g_priorityChanges;
static std::map<DWORD, AffinityChange> g_affinityChanges;
static std::vector<std::string> g_unresolvedRecoveryRows;
static DWORD_PTR g_systemAffinityMask = 0;
static FILETIME g_prevIdle = {0,0}, g_prevKernel = {0,0}, g_prevUser = {0,0};
static bool g_haveSystemTimes = false;
static bool g_cpuTotalValid = false;
static double g_cpuTotal = 0.0;
static std::vector<double> g_coreLoads;
static MEMORYSTATUSEX g_memory;
static bool g_memoryValid = false;
static double g_diskLatencyMs = -1.0;
static double g_diskQueue = -1.0;
static double g_pagesInput = -1.0;
static double g_dpcTime = -1.0;
static double g_interruptTime = -1.0;
static double g_commitPercent = 0.0;
static DWORD g_currentMHz = 0, g_maxMHz = 0, g_thermalLimitMHz = 0;
static bool g_frequencyValid = false;
static bool g_smartWarning = false;
static std::vector<R530SmartDisk> g_smartDisks;
static CRITICAL_SECTION g_smartLock;
static bool g_smartLockInitialized = false;
static HANDLE g_smartStopEvent = NULL;
static HANDLE g_smartThread = NULL;
static std::wstring g_smartSummary = L"SMART: ожидание опроса";
static std::wstring g_smartLogFile, g_smartAttributesLogFile;
static bool g_acpiThermalValid = false;
static double g_acpiThermalC = 0.0;
static unsigned g_acpiThermalZones = 0;
static bool g_nvApiAvailable = false;
static bool g_nvGpuLoadValid = false;
static double g_nvGpuLoad = 0.0;
static bool g_nvGpuTempValid = false;
static double g_nvGpuTempC = 0.0;
static std::wstring g_sensorStatus = L"Датчики: запуск";
static CRITICAL_SECTION g_sensorLock;
static bool g_sensorLockInitialized = false;
static HANDLE g_sensorStopEvent = NULL;
static HANDLE g_sensorThread = NULL;
static HANDLE g_etwThread = NULL;
static HANDLE g_etwCancelEvent = NULL;
static volatile LONG g_etwState = 0;
static wchar_t g_etwStatus[512] = L"ETW: не запускалась";
static std::wstring g_etwEtlFile;
static std::wstring g_etwCsvFile;
static HWND g_storageLabel = NULL;
static std::vector<R530DriverRange> g_etwDriverRanges;
static std::map<std::wstring, R530EtwDriverCount> g_etwCounts;
static std::wstring g_powerPlanName = L"неизвестен";
struct R530PowerValuePair {
    DWORD ac;
    DWORD dc;
    bool acValid;
    bool dcValid;
    R530PowerValuePair() : ac(0), dc(0), acValid(false), dcValid(false) {}
};
static R530PowerValuePair g_cpuMinPower, g_cpuMaxPower, g_coolingPower;
static std::wstring g_powerDetails = L"параметры CPU power plan недоступны";
static DWORD g_hungWindows = 0;
static std::wstring g_gpuName;
static std::wstring g_appDir, g_logDir, g_logFile, g_processLogFile, g_threadLogFile, g_iniFile, g_recoveryFile, g_eventLogFile;
static const char* SYSTEM_CSV_HEADER = "timestamp,cpu_total_percent,core0_percent,core1_percent,available_ram_mb,commit_used_percent,commit_used_mb,commit_limit_mb,disk_latency_ms,disk_queue,pages_input_sec,dpc_percent,interrupt_percent,current_mhz,max_mhz,reported_frequency_limit_mhz,hung_windows,gpu_load_percent,gpu_temp_c,acpi_thermal_zone_max_c,smart_warning,processor_min_ac_percent,processor_max_ac_percent,processor_min_dc_percent,processor_max_dc_percent,cooling_ac_policy,cooling_dc_policy";
static const char* PROCESS_CSV_HEADER = "timestamp,pid,process,cpu_percent_one_core,working_set_mb,private_mb,threads,priority,affinity,read_mb_s,write_mb_s";
static const char* THREAD_CSV_HEADER = "timestamp,owner_pid,mode,thread_id,cpu_percent_one_core";
static const char* EVENT_CSV_HEADER = "timestamp,event,pid,details";
static const char* SMART_CSV_HEADER = "timestamp,disk,model,smart_available,prediction_valid,failure_predicted,threshold_failure,reallocated,pending,uncorrectable,attribute_count,health";
static const char* SMART_ATTRIBUTES_CSV_HEADER = "timestamp,disk,model,attribute_id,flags,current,worst,raw_value,threshold_known,threshold,threshold_failed";
static ULONGLONG g_lastLogTick = 0;
static WorkMode g_mode = MODE_MONITOR;
static bool g_adaptiveEnabled = false;
static int g_highLoadSamples = 0;
static int g_lowLoadSamples = 0;
static DWORD g_autoBoostPid = 0;
static DWORD g_autoBoostOwnerPid = 0;
static DWORD g_candidateForegroundPid = 0;
static std::vector<ProcessInfo> g_processes;
static std::wstring g_diagnostic = L"Сбор исходных показателей...";

static void RefreshAll();

static ULONGLONG FileTimeToU64(const FILETIME& ft) {
    ULARGE_INTEGER u;
    u.LowPart = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;
    return u.QuadPart;
}

static std::wstring Number(double value, int decimals = 0) {
    std::wostringstream s;
    s << std::fixed << std::setprecision(decimals) << value;
    return s.str();
}

static std::wstring PriorityName(DWORD p) {
    if (p == IDLE_PRIORITY_CLASS) return L"Idle";
    if (p == BELOW_NORMAL_PRIORITY_CLASS) return L"Ниже";
    if (p == NORMAL_PRIORITY_CLASS) return L"Обычный";
    if (p == ABOVE_NORMAL_PRIORITY_CLASS) return L"Выше";
    if (p == HIGH_PRIORITY_CLASS) return L"Высокий";
    if (p == REALTIME_PRIORITY_CLASS) return L"Realtime";
    return L"?";
}

static std::string WideToUtf8(const std::wstring& value) {
    if (value.empty()) return std::string();
    int needed = WideCharToMultiByte(CP_UTF8, 0, value.c_str(), (int)value.size(), NULL, 0, NULL, NULL);
    if (needed <= 0) return std::string();
    std::string result((size_t)needed, '\0');
    WideCharToMultiByte(CP_UTF8, 0, value.c_str(), (int)value.size(), &result[0], needed, NULL, NULL);
    return result;
}

static std::string CsvEscape(const std::string& value) {
    std::string out = "\"";
    for (size_t i = 0; i < value.size(); ++i) {
        if (value[i] == '"') out += "\"\"";
        else out += value[i];
    }
    out += "\"";
    return out;
}

static const char* CsvHeaderForPath(const std::wstring& path) {
    if (path == g_logFile) return SYSTEM_CSV_HEADER;
    if (path == g_processLogFile) return PROCESS_CSV_HEADER;
    if (path == g_threadLogFile) return THREAD_CSV_HEADER;
    if (path == g_eventLogFile) return EVENT_CSV_HEADER;
    if (path == g_smartLogFile) return SMART_CSV_HEADER;
    if (path == g_smartAttributesLogFile) return SMART_ATTRIBUTES_CSV_HEADER;
    return NULL;
}

static void AppendUtf8(const std::wstring& path, const std::string& data) {
    const ULONGLONG maxLogBytes = 8ULL * 1024ULL * 1024ULL;
    HANDLE h = CreateFileW(path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                           OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return;

    bool rotated = false;
    LARGE_INTEGER existingSize;
    existingSize.QuadPart = 0;
    if (GetFileSizeEx(h, &existingSize) && (ULONGLONG)existingSize.QuadPart >= maxLogBytes) {
        CloseHandle(h);
        h = INVALID_HANDLE_VALUE;
        std::wstring backupPath = path + L".1";
        DeleteFileW(backupPath.c_str());
        if (MoveFileExW(path.c_str(), backupPath.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
            rotated = true;
        h = CreateFileW(path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                        OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h == INVALID_HANDLE_VALUE) return;
    }

    existingSize.QuadPart = 0;
    if (GetFileSizeEx(h, &existingSize) && existingSize.QuadPart == 0) {
        const BYTE bom[3] = { 0xEF, 0xBB, 0xBF };
        DWORD bomWritten = 0;
        if (WriteFile(h, bom, sizeof(bom), &bomWritten, NULL) && bomWritten == sizeof(bom) && rotated) {
            const char* header = CsvHeaderForPath(path);
            if (header) {
                std::string headerLine = std::string(header) + "\r\n";
                DWORD headerWritten = 0;
                WriteFile(h, headerLine.data(), (DWORD)headerLine.size(), &headerWritten, NULL);
            }
        }
    }
    DWORD written = 0;
    if (!data.empty()) WriteFile(h, data.data(), (DWORD)data.size(), &written, NULL);
    CloseHandle(h);
}

static void AppendEvent(const char* eventName, DWORD pid, const std::wstring& details) {
    SYSTEMTIME st;
    GetLocalTime(&st);
    char timebuf[64];
    std::sprintf(timebuf, "%04u-%02u-%02u %02u:%02u:%02u", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    std::ostringstream row;
    row << timebuf << "," << CsvEscape(eventName ? eventName : "event") << "," << pid << ","
        << CsvEscape(WideToUtf8(details)) << "\r\n";
    AppendUtf8(g_eventLogFile, row.str());
}

static void PersistRecoveryState() {
    if (g_recoveryFile.empty()) return;
    std::ostringstream rows;
    for (std::map<DWORD, PriorityChange>::const_iterator it = g_priorityChanges.begin(); it != g_priorityChanges.end(); ++it) {
        rows << "P," << it->first << "," << it->second.creationTime << ","
             << it->second.oldClass << "," << it->second.appliedClass << "\r\n";
    }
    for (std::map<DWORD, AffinityChange>::const_iterator it = g_affinityChanges.begin(); it != g_affinityChanges.end(); ++it) {
        rows << "A," << it->first << "," << it->second.creationTime << ","
             << (unsigned long long)it->second.oldMask << "," << (unsigned long long)it->second.appliedMask << "\r\n";
    }
    // Keep recovery entries that could not be restored because Windows denied access.
    for (size_t i = 0; i < g_unresolvedRecoveryRows.size(); ++i)
        rows << g_unresolvedRecoveryRows[i] << "\r\n";
    std::string data = rows.str();
    if (data.empty()) {
        DeleteFileW(g_recoveryFile.c_str());
        return;
    }
    std::wstring tempPath = g_recoveryFile + L".tmp";
    HANDLE h = CreateFileW(tempPath.c_str(), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD written = 0;
    BOOL ok = WriteFile(h, data.data(), (DWORD)data.size(), &written, NULL);
    if (ok && written == data.size()) FlushFileBuffers(h);
    CloseHandle(h);
    if (ok && written == data.size()) MoveFileExW(tempPath.c_str(), g_recoveryFile.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
    else DeleteFileW(tempPath.c_str());
}

static void RecoverPreviousSession() {
    HANDLE h = CreateFileW(g_recoveryFile.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) g_unresolvedRecoveryRows.clear();
        return;
    }
    DWORD size = GetFileSize(h, NULL);
    if (size == INVALID_FILE_SIZE || size > 65536) { CloseHandle(h); return; }
    std::string data((size_t)size, '\0');
    DWORD readBytes = 0;
    BOOL readOk = TRUE;
    if (size) readOk = ReadFile(h, &data[0], size, &readBytes, NULL);
    CloseHandle(h);
    if (!readOk || readBytes != size) return; // Never delete recovery data after an incomplete read.
    data.resize(readBytes);

    std::istringstream input(data);
    std::string line;
    std::vector<std::string> unresolved;
    unsigned restored = 0, skipped = 0;
    while (std::getline(input, line)) {
        if (line.empty()) continue;
        std::istringstream row(line);
        char kind = 0, c1 = 0, c2 = 0, c3 = 0, c4 = 0;
        unsigned long pidValue = 0;
        unsigned long long created = 0, oldValue = 0, appliedValue = 0;
        row >> kind >> c1 >> pidValue >> c2 >> created >> c3 >> oldValue >> c4 >> appliedValue;
        if (!row || c1 != ',' || c2 != ',' || c3 != ',' || c4 != ',' || pidValue == 0 || (kind != 'P' && kind != 'A')) {
            ++skipped;
            continue;
        }
        HANDLE proc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_SET_INFORMATION, FALSE, (DWORD)pidValue);
        if (!proc) {
            DWORD err = GetLastError();
            if (err == ERROR_ACCESS_DENIED) unresolved.push_back(line);
            else ++skipped; // Most commonly the process has already exited.
            continue;
        }
        FILETIME ct, et, kt, ut;
        if (!GetProcessTimes(proc, &ct, &et, &kt, &ut)) {
            unresolved.push_back(line);
            CloseHandle(proc);
            continue;
        }
        if (FileTimeToU64(ct) != (ULONGLONG)created) {
            ++skipped; // PID has been reused; never touch a different process instance.
            CloseHandle(proc);
            continue;
        }
        bool done = false;
        if (kind == 'P') {
            DWORD current = GetPriorityClass(proc);
            if (!current) {
                unresolved.push_back(line);
            } else if (current != (DWORD)appliedValue) {
                done = true; // Another actor changed it; do not overwrite that change.
                ++skipped;
            } else if (SetPriorityClass(proc, (DWORD)oldValue)) {
                done = true;
                ++restored;
            } else {
                unresolved.push_back(line);
            }
        } else {
            DWORD_PTR currentMask = 0, systemMask = 0;
            if (!GetProcessAffinityMask(proc, &currentMask, &systemMask)) {
                unresolved.push_back(line);
            } else if (currentMask != (DWORD_PTR)appliedValue) {
                done = true;
                ++skipped;
            } else if ((DWORD_PTR)oldValue && (((DWORD_PTR)oldValue & systemMask) == (DWORD_PTR)oldValue) &&
                       SetProcessAffinityMask(proc, (DWORD_PTR)oldValue)) {
                done = true;
                ++restored;
            } else {
                unresolved.push_back(line);
            }
        }
        (void)done;
        CloseHandle(proc);
    }

    g_unresolvedRecoveryRows = unresolved;
    if (unresolved.empty()) {
        DeleteFileW(g_recoveryFile.c_str());
    } else {
        std::ostringstream out;
        for (size_t i = 0; i < unresolved.size(); ++i) out << unresolved[i] << "\r\n";
        std::string remain = out.str();
        std::wstring tempPath = g_recoveryFile + L".tmp";
        HANDLE outFile = CreateFileW(tempPath.c_str(), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                                     FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, NULL);
        if (outFile != INVALID_HANDLE_VALUE) {
            DWORD written = 0;
            BOOL ok = WriteFile(outFile, remain.data(), (DWORD)remain.size(), &written, NULL);
            if (ok && written == remain.size()) FlushFileBuffers(outFile);
            CloseHandle(outFile);
            if (ok && written == remain.size()) MoveFileExW(tempPath.c_str(), g_recoveryFile.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
            else DeleteFileW(tempPath.c_str());
        }
    }
    if (restored || skipped) {
        std::wostringstream detail;
        detail << L"Предыдущая сессия: восстановлено " << restored << L", пропущено " << skipped
               << L", ожидают доступа " << unresolved.size();
        AppendEvent("crash_recovery", 0, detail.str());
    }
}

static void InitPaths() {
    wchar_t appData[MAX_PATH] = {0};
    if (SHGetFolderPathW(NULL, CSIDL_APPDATA | CSIDL_FLAG_CREATE, NULL, SHGFP_TYPE_CURRENT, appData) != S_OK) {
        GetTempPathW(MAX_PATH, appData);
    }
    g_appDir = appData;
    g_appDir += L"\\R530";
    g_logDir = g_appDir + L"\\Logs";
    g_logFile = g_logDir + L"\\system-log-v3.csv";
    g_processLogFile = g_logDir + L"\\process-log-v2.csv";
    g_threadLogFile = g_logDir + L"\\thread-log-v1.csv";
    g_iniFile = g_appDir + L"\\settings.ini";
    g_recoveryFile = g_appDir + L"\\pending-recovery.csv";
    g_eventLogFile = g_logDir + L"\\events.csv";
    g_smartLogFile = g_logDir + L"\\smart-log-v1.csv";
    g_smartAttributesLogFile = g_logDir + L"\\smart-attributes-v1.csv";
    CreateDirectoryW(g_appDir.c_str(), NULL);
    CreateDirectoryW(g_logDir.c_str(), NULL);
    if (GetFileAttributesW(g_logFile.c_str()) == INVALID_FILE_ATTRIBUTES) {
        AppendUtf8(g_logFile, std::string(SYSTEM_CSV_HEADER) + "\r\n");
    }
    if (GetFileAttributesW(g_processLogFile.c_str()) == INVALID_FILE_ATTRIBUTES) {
        AppendUtf8(g_processLogFile, std::string(PROCESS_CSV_HEADER) + "\r\n");
    }
    if (GetFileAttributesW(g_threadLogFile.c_str()) == INVALID_FILE_ATTRIBUTES) {
        AppendUtf8(g_threadLogFile, std::string(THREAD_CSV_HEADER) + "\r\n");
    }
    if (GetFileAttributesW(g_eventLogFile.c_str()) == INVALID_FILE_ATTRIBUTES) {
        AppendUtf8(g_eventLogFile, std::string(EVENT_CSV_HEADER) + "\r\n");
    }
    if (GetFileAttributesW(g_smartLogFile.c_str()) == INVALID_FILE_ATTRIBUTES) {
        AppendUtf8(g_smartLogFile, std::string(SMART_CSV_HEADER) + "\r\n");
    }
    if (GetFileAttributesW(g_smartAttributesLogFile.c_str()) == INVALID_FILE_ATTRIBUTES) {
        AppendUtf8(g_smartAttributesLogFile, std::string(SMART_ATTRIBUTES_CSV_HEADER) + "\r\n");
    }
}

static void LoadSettings() {
    g_mode = (WorkMode)GetPrivateProfileIntW(L"General", L"Mode", MODE_MONITOR, g_iniFile.c_str());
    if (g_mode < MODE_MONITOR || g_mode > MODE_BROWSER) g_mode = MODE_MONITOR;
    g_adaptiveEnabled = GetPrivateProfileIntW(L"General", L"Adaptive", 0, g_iniFile.c_str()) != 0;
    if (g_mode == MODE_MONITOR) g_adaptiveEnabled = false;
}

static void SaveSettings() {
    wchar_t value[32];
    wsprintfW(value, L"%d", (int)g_mode);
    WritePrivateProfileStringW(L"General", L"Mode", value, g_iniFile.c_str());
    wsprintfW(value, L"%d", g_adaptiveEnabled ? 1 : 0);
    WritePrivateProfileStringW(L"General", L"Adaptive", value, g_iniFile.c_str());
}

static void InitGpuName() {
    std::wstring firstName;
    for (DWORD i = 0; i < 16; ++i) {
        DISPLAY_DEVICEW dd;
        ZeroMemory(&dd, sizeof(dd));
        dd.cb = sizeof(dd);
        if (!EnumDisplayDevicesW(NULL, i, &dd, 0)) break;
        if (firstName.empty()) firstName = dd.DeviceString;
        std::wstring lower = dd.DeviceString;
        for (size_t j = 0; j < lower.size(); ++j) lower[j] = (wchar_t)std::towlower(lower[j]);
        if (lower.find(L"nvidia") != std::wstring::npos) { g_gpuName = dd.DeviceString; break; }
        if (lower.find(L"amd") != std::wstring::npos || lower.find(L"radeon") != std::wstring::npos) {
            if (g_gpuName.empty()) g_gpuName = dd.DeviceString;
        }
    }
    if (g_gpuName.empty()) g_gpuName = firstName;
    if (g_gpuName.empty()) g_gpuName = L"Не определена";
}

static void ReadCpuFrequency() {
    g_currentMHz = 0;
    g_maxMHz = 0;
    g_thermalLimitMHz = 0;
    g_frequencyValid = false;
    DWORD n = g_sysInfo.dwNumberOfProcessors;
    if (n == 0 || n > 64) n = 1;
    std::vector<R530_PROCESSOR_POWER_INFORMATION> info(n);
    LONG st = CallNtPowerInformation(ProcessorInformation, NULL, 0, &info[0], (ULONG)(sizeof(R530_PROCESSOR_POWER_INFORMATION) * n));
    if (st == 0) {
        DWORD current = 0, maximum = 0, thermalLimit = 0;
        for (DWORD i = 0; i < n; ++i) {
            current += info[i].CurrentMhz;
            maximum += info[i].MaxMhz;
            thermalLimit += info[i].MhzLimit;
        }
        g_currentMHz = current / n;
        g_maxMHz = maximum / n;
        g_thermalLimitMHz = thermalLimit / n;
        g_frequencyValid = maximum > 0;
    }
}


// Built-in Windows power scheme GUIDs (Windows 7 and later).
static const GUID R530_POWER_SAVER = {0xA1841308,0x3541,0x4FAB,{0xBC,0x81,0xF7,0x15,0x56,0xF2,0x0B,0x4A}};
static const GUID R530_POWER_BALANCED = {0x381B4222,0xF694,0x41F0,{0x96,0x85,0xFF,0x5B,0xB2,0x60,0xDF,0x2E}};
static const GUID R530_POWER_HIGH = {0x8C5E7FDA,0xE8BF,0x4A96,{0x9A,0x85,0xA6,0xE2,0x3A,0x8C,0x63,0x5C}};

static const GUID R530_PROCESSOR_SETTINGS_SUBGROUP =
    {0x54533251,0x82BE,0x4824,{0x96,0xC1,0x47,0xB6,0x0B,0x74,0x0D,0x00}};
static const GUID R530_PROCESSOR_THROTTLE_MINIMUM =
    {0x893DEE8E,0x2BEF,0x41E0,{0x89,0xC6,0xB5,0x5D,0x09,0x29,0x96,0x4C}};
static const GUID R530_PROCESSOR_THROTTLE_MAXIMUM =
    {0xBC5038F7,0x23E0,0x4960,{0x96,0xDA,0x33,0xAB,0xAF,0x59,0x35,0xEC}};
static const GUID R530_SYSTEM_COOLING_POLICY =
    {0x94D3A615,0xA899,0x4AC5,{0xAE,0x2B,0xE4,0xD8,0xF6,0x34,0x36,0x7F}};

static R530PowerValuePair ReadPowerValuePair(const GUID& scheme, const GUID& setting) {
    R530PowerValuePair result;
    result.acValid = PowerReadACValueIndex(NULL, &scheme, &R530_PROCESSOR_SETTINGS_SUBGROUP,
                                           &setting, &result.ac) == ERROR_SUCCESS && result.ac <= 100;
    result.dcValid = PowerReadDCValueIndex(NULL, &scheme, &R530_PROCESSOR_SETTINGS_SUBGROUP,
                                           &setting, &result.dc) == ERROR_SUCCESS && result.dc <= 100;
    return result;
}

static std::wstring PowerPairText(const R530PowerValuePair& value, bool policy) {
    std::wstring ac = value.acValid ? Number((double)value.ac, 0) : L"--";
    std::wstring dc = value.dcValid ? Number((double)value.dc, 0) : L"--";
    if (policy) {
        if (value.acValid) ac = value.ac == 0 ? L"Passive" : value.ac == 1 ? L"Active" : L"unknown";
        if (value.dcValid) dc = value.dc == 0 ? L"Passive" : value.dc == 1 ? L"Active" : L"unknown";
    }
    return L"AC " + ac + L" / DC " + dc;
}

static void ReadPowerPlanDetails(const GUID& scheme) {
    g_cpuMinPower = ReadPowerValuePair(scheme, R530_PROCESSOR_THROTTLE_MINIMUM);
    g_cpuMaxPower = ReadPowerValuePair(scheme, R530_PROCESSOR_THROTTLE_MAXIMUM);
    g_coolingPower = ReadPowerValuePair(scheme, R530_SYSTEM_COOLING_POLICY);
    g_powerDetails = L"CPU min% " + PowerPairText(g_cpuMinPower, false) +
        L"; max% " + PowerPairText(g_cpuMaxPower, false) +
        L"; cooling " + PowerPairText(g_coolingPower, true);
}

static void ReadActivePowerPlan() {
    GUID* active = NULL;
    DWORD status = PowerGetActiveScheme(NULL, &active);
    g_powerPlanName = L"неизвестен / API недоступен";
    g_powerDetails = L"параметры CPU power plan недоступны";
    if (status != ERROR_SUCCESS || !active) return;
    if (IsEqualGUID(*active, R530_POWER_SAVER)) g_powerPlanName = L"Экономия энергии";
    else if (IsEqualGUID(*active, R530_POWER_BALANCED)) g_powerPlanName = L"Сбалансированный";
    else if (IsEqualGUID(*active, R530_POWER_HIGH)) g_powerPlanName = L"Высокая производительность";
    else g_powerPlanName = L"Пользовательский";
    ReadPowerPlanDetails(*active);
    LocalFree(active);
}

static bool SetBalancedPowerPlan() {
    DWORD status = PowerSetActiveScheme(NULL, &R530_POWER_BALANCED);
    ReadActivePowerPlan();
    return status == ERROR_SUCCESS;
}

// ATA SMART query definitions. Windows drivers may reject this legacy interface when the
// controller exposes the disk only through an abstraction (for example some AHCI/RAID/NVMe paths).
static const DWORD R530_SMART_RCV_DRIVE_DATA = CTL_CODE(IOCTL_DISK_BASE, 0x0022, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS);
static const BYTE R530_SMART_CMD = 0xB0;
static const BYTE R530_SMART_READ_DATA = 0xD0;
static const BYTE R530_SMART_READ_THRESHOLDS = 0xD1;

static std::wstring ReadStorageModel(HANDLE disk, DWORD diskNumber) {
    STORAGE_PROPERTY_QUERY query;
    ZeroMemory(&query, sizeof(query));
    query.PropertyId = StorageDeviceProperty;
    query.QueryType = PropertyStandardQuery;
    BYTE buffer[2048];
    ZeroMemory(buffer, sizeof(buffer));
    DWORD returned = 0;
    if (DeviceIoControl(disk, IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof(query),
                        buffer, sizeof(buffer), &returned, NULL) &&
        returned >= sizeof(STORAGE_DEVICE_DESCRIPTOR)) {
        STORAGE_DEVICE_DESCRIPTOR* descriptor = (STORAGE_DEVICE_DESCRIPTOR*)buffer;
        if (descriptor->ProductIdOffset > 0 && descriptor->ProductIdOffset < returned) {
            const char* model = (const char*)buffer + descriptor->ProductIdOffset;
            size_t available = returned - descriptor->ProductIdOffset;
            size_t length = 0;
            while (length < available && model[length]) ++length;
            if (length) {
                int needed = MultiByteToWideChar(CP_ACP, 0, model, (int)length, NULL, 0);
                if (needed > 0) {
                    std::wstring out((size_t)needed, L'\0');
                    MultiByteToWideChar(CP_ACP, 0, model, (int)length, &out[0], needed);
                    return out;
                }
            }
        }
    }
    return L"PhysicalDrive" + Number((double)diskNumber, 0);
}

static bool ReadAtaSmartPage(HANDLE disk, BYTE feature, BYTE page[512]) {
    R530_SENDCMDINPARAMS input;
    ZeroMemory(&input, sizeof(input));
    input.cBufferSize = 512;
    input.irDriveRegs.bFeaturesReg = feature;
    input.irDriveRegs.bSectorCountReg = 1;
    input.irDriveRegs.bSectorNumberReg = 1;
    input.irDriveRegs.bCylLowReg = 0x4F;
    input.irDriveRegs.bCylHighReg = 0xC2;
    input.irDriveRegs.bDriveHeadReg = 0xA0;
    input.irDriveRegs.bCommandReg = R530_SMART_CMD;
    BYTE output[sizeof(R530_SENDCMDOUTPARAMS) - 1 + 512];
    ZeroMemory(output, sizeof(output));
    DWORD returned = 0;
    BOOL ok = DeviceIoControl(disk, R530_SMART_RCV_DRIVE_DATA,
        &input, sizeof(input) - 1, output, sizeof(output), &returned, NULL);
    if (!ok || returned < sizeof(R530_SENDCMDOUTPARAMS) - 1 + 512 || output[sizeof(DWORD)] != 0) return false;
    const BYTE* data = output + sizeof(R530_SENDCMDOUTPARAMS) - 1;
    if (!R530Diagnostics::SmartChecksumValid(data, 512)) return false;
    memcpy(page, data, 512);
    return true;
}

static void ReadSmartDiagnostics() {
    std::vector<R530SmartDisk> disks;
    bool smartWarning = false;
    bool foundDrive = false;

    for (DWORD diskNumber = 0; diskNumber < 16; ++diskNumber) {
        wchar_t path[64];
        wsprintfW(path, L"\\\\.\\PhysicalDrive%lu", (unsigned long)diskNumber);
        HANDLE disk = CreateFileW(path, GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (disk == INVALID_HANDLE_VALUE) {
            disk = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                NULL, OPEN_EXISTING, 0, NULL);
        }
        if (disk == INVALID_HANDLE_VALUE) continue;
        foundDrive = true;

        R530SmartDisk info;
        info.number = diskNumber;
        info.model = ReadStorageModel(disk, diskNumber);

        STORAGE_PREDICT_FAILURE prediction;
        ZeroMemory(&prediction, sizeof(prediction));
        DWORD predictionBytes = 0;
        if (DeviceIoControl(disk, IOCTL_STORAGE_PREDICT_FAILURE, NULL, 0,
                            &prediction, sizeof(prediction), &predictionBytes, NULL) &&
            predictionBytes >= sizeof(prediction)) {
            info.predictionValid = true;
            info.failurePredicted = prediction.PredictFailure != 0;
        }

        BYTE dataPage[512], thresholdPage[512];
        ZeroMemory(dataPage, sizeof(dataPage));
        ZeroMemory(thresholdPage, sizeof(thresholdPage));
        if (ReadAtaSmartPage(disk, R530_SMART_READ_DATA, dataPage)) {
            info.smartAvailable = true;
            bool thresholdValid = ReadAtaSmartPage(disk, R530_SMART_READ_THRESHOLDS, thresholdPage);
            R530Diagnostics::SmartAttributeSummary summary;
            if (R530Diagnostics::AnalyzeAtaSmartPages(dataPage, sizeof(dataPage),
                    thresholdPage, sizeof(thresholdPage), thresholdValid, summary)) {
                info.attributes = summary.attributes;
                info.smartAttributes = summary.records;
                info.thresholdFailure = summary.thresholdFailure;
                info.otherCriticalRawWarning = summary.otherCriticalRawWarning;
                info.reallocated = summary.reallocated;
                info.pending = summary.pending;
                info.uncorrectable = summary.uncorrectable;
            } else {
                info.smartAvailable = false;
            }
        }

        if (info.failurePredicted || info.thresholdFailure || info.pending > 0 || info.uncorrectable > 0 || info.otherCriticalRawWarning)
            info.health = L"ПРЕДУПРЕЖДЕНИЕ: проверь диск и сделай резервную копию";
        else if (info.reallocated > 0)
            info.health = L"Внимание: есть переназначенные сектора; наблюдай динамику";
        else if (info.smartAvailable)
            info.health = L"SMART получен; критических признаков по проверенным полям нет";
        else if (info.predictionValid)
            info.health = info.failurePredicted ? L"Предсказан отказ" : L"SMART ATA недоступен; prediction не сообщил об отказе";
        else
            info.health = L"ATA SMART / prediction не предоставлены контроллером";

        if (info.failurePredicted || info.thresholdFailure || info.pending > 0 || info.uncorrectable > 0 ||
            info.otherCriticalRawWarning || info.reallocated > 0) smartWarning = true;
        disks.push_back(info);
        CloseHandle(disk);
    }

    std::wstring smartSummary;
    if (!disks.empty()) {
        for (size_t i = 0; i < disks.size(); ++i) {
            const R530SmartDisk& d = disks[i];
            if (!smartSummary.empty()) smartSummary += L" | ";
            smartSummary += L"Диск " + Number((double)d.number, 0) + L" " + d.model + L": ";
            if (d.smartAvailable) smartSummary += L"атрибутов " + Number((double)d.attributes, 0);
            else smartSummary += L"ATA SMART недоступен";
            if (d.predictionValid && d.failurePredicted) smartSummary += L", прогноз отказа";
            if (d.thresholdFailure) smartSummary += L", порог SMART нарушен";
            if (d.reallocated || d.pending || d.uncorrectable) {
                smartSummary += L", 05=" + Number((double)d.reallocated, 0) +
                    L" 197=" + Number((double)d.pending, 0) + L" 198=" + Number((double)d.uncorrectable, 0);
            }
        }
    } else {
        smartSummary = foundDrive ? L"Диски обнаружены, но драйвер не предоставил SMART-показатели" : L"Физические диски недоступны для опроса";
    }

    SYSTEMTIME st;
    GetLocalTime(&st);
    char timebuf[64];
    std::sprintf(timebuf, "%04u-%02u-%02u %02u:%02u:%02u", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    std::ostringstream rows;
    std::ostringstream attributeRows;
    for (size_t i = 0; i < disks.size(); ++i) {
        const R530SmartDisk& d = disks[i];
        rows << timebuf << "," << d.number << "," << CsvEscape(WideToUtf8(d.model)) << ","
             << (d.smartAvailable ? 1 : 0) << "," << (d.predictionValid ? 1 : 0) << ","
             << (d.failurePredicted ? 1 : 0) << "," << (d.thresholdFailure ? 1 : 0) << ","
             << d.reallocated << "," << d.pending << "," << d.uncorrectable << ","
             << d.attributes << "," << CsvEscape(WideToUtf8(d.health)) << "\r\n";
        for (size_t attributeIndex = 0; attributeIndex < d.smartAttributes.size(); ++attributeIndex) {
            const R530Diagnostics::SmartAttributeRecord& a = d.smartAttributes[attributeIndex];
            attributeRows << timebuf << "," << d.number << "," << CsvEscape(WideToUtf8(d.model)) << ","
                << a.id << "," << a.flags << "," << (unsigned)a.current << "," << (unsigned)a.worst << ","
                << a.raw << "," << (a.thresholdKnown ? 1 : 0) << ",";
            if (a.thresholdKnown) attributeRows << (unsigned)a.threshold;
            attributeRows << "," << (a.thresholdFailed ? 1 : 0) << "\r\n";
        }
    }
    if (!rows.str().empty()) AppendUtf8(g_smartLogFile, rows.str());
    // Store all attributes the drive exposes, retaining vendor-specific raw values without guessing units.
    if (!attributeRows.str().empty()) AppendUtf8(g_smartAttributesLogFile, attributeRows.str());

    if (g_smartLockInitialized) EnterCriticalSection(&g_smartLock);
    g_smartDisks.swap(disks);
    g_smartSummary.swap(smartSummary);
    g_smartWarning = smartWarning;
    if (g_smartLockInitialized) LeaveCriticalSection(&g_smartLock);
}


static unsigned __stdcall SmartWorkerProc(void*) {
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
    for (;;) {
        if (WaitForSingleObject(g_smartStopEvent, 0) == WAIT_OBJECT_0) break;
        DWORD scanStarted = GetTickCount();
        ReadSmartDiagnostics();
        DWORD elapsed = GetTickCount() - scanStarted;
        DWORD waitMs = elapsed >= 30000 ? 0 : 30000 - elapsed;
        if (WaitForSingleObject(g_smartStopEvent, waitMs) == WAIT_OBJECT_0) break;
    }
    return 0;
}

static void StartSmartWorker() {
    InitializeCriticalSection(&g_smartLock);
    g_smartLockInitialized = true;
    g_smartStopEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (g_smartStopEvent) g_smartThread = (HANDLE)_beginthreadex(NULL, 0, SmartWorkerProc, NULL, 0, NULL);
    if (!g_smartThread) {
        if (g_smartStopEvent) { CloseHandle(g_smartStopEvent); g_smartStopEvent = NULL; }
        g_smartSummary = L"SMART: не удалось запустить фоновую диагностику";
    }
}


static const GUID R530_CLSID_WbemLocator =
    {0x4590F811, 0x1D3A, 0x11D0, {0x89,0x1F,0x00,0xAA,0x00,0x4B,0x2E,0x24}};
static const GUID R530_IID_WbemLocator =
    {0xDC12A687, 0x737F, 0x11CF, {0x88,0x4D,0x00,0xAA,0x00,0x4B,0x2E,0x24}};

// WMI ACPI thermal zones are not guaranteed to be CPU sensors. The UI labels this
// source explicitly instead of presenting it as an actual CPU package temperature.
static bool ReadAcpiThermalZones(double& maximumC, unsigned& zoneCount) {
    maximumC = 0.0;
    zoneCount = 0;
    HRESULT initialized = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    bool mustUninitialize = SUCCEEDED(initialized);
    if (FAILED(initialized) && initialized != RPC_E_CHANGED_MODE) return false;

    CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT,
                        RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE, NULL);

    IWbemLocator* locator = NULL;
    IWbemServices* services = NULL;
    IEnumWbemClassObject* enumerator = NULL;
    HRESULT hr = CoCreateInstance(R530_CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER,
                                  R530_IID_WbemLocator, (void**)&locator);
    if (SUCCEEDED(hr) && locator) {
        BSTR nameSpace = SysAllocString(L"ROOT\\WMI");
        hr = locator->ConnectServer(nameSpace, NULL, NULL, NULL, 0, NULL, NULL, &services);
        if (nameSpace) SysFreeString(nameSpace);
    }
    if (SUCCEEDED(hr) && services) {
        CoSetProxyBlanket(services, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, NULL,
                          RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE);
        BSTR language = SysAllocString(L"WQL");
        BSTR query = SysAllocString(L"SELECT CurrentTemperature FROM MSAcpi_ThermalZoneTemperature");
        hr = services->ExecQuery(language, query,
            WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &enumerator);
        if (language) SysFreeString(language);
        if (query) SysFreeString(query);
    }
    if (SUCCEEDED(hr) && enumerator) {
        DWORD enumerationStarted = GetTickCount();
        for (;;) {
            IWbemClassObject* object = NULL;
            ULONG returned = 0;
            HRESULT next = enumerator->Next(500, 1, &object, &returned);
            if (returned == 0 || !object) {
                if (next == WBEM_S_TIMEDOUT && GetTickCount() - enumerationStarted < 5000) continue;
                break;
            }
            if (FAILED(next)) { if (object) object->Release(); break; }
            VARIANT value;
            VariantInit(&value);
            HRESULT get = object->Get(L"CurrentTemperature", 0, &value, NULL, NULL);
            if (SUCCEEDED(get)) {
                VARIANT converted;
                VariantInit(&converted);
                if (SUCCEEDED(VariantChangeType(&converted, &value, 0, VT_R8))) {
                    double celsius = converted.dblVal / 10.0 - 273.15;
                    if (celsius >= 0.0 && celsius <= 150.0) {
                        if (zoneCount == 0 || celsius > maximumC) maximumC = celsius;
                        ++zoneCount;
                    }
                }
                VariantClear(&converted);
            }
            VariantClear(&value);
            object->Release();
        }
    }
    if (enumerator) enumerator->Release();
    if (services) services->Release();
    if (locator) locator->Release();
    if (mustUninitialize) CoUninitialize();
    return zoneCount > 0;
}

static void ReadNvidiaSensors(bool& apiAvailable, bool& loadValid, double& load,
                              bool& temperatureValid, double& temperature) {
    apiAvailable = false;
    loadValid = false;
    temperatureValid = false;
    load = 0.0;
    temperature = 0.0;
    std::wstring lower = g_gpuName;
    for (size_t i = 0; i < lower.size(); ++i) lower[i] = (wchar_t)std::towlower(lower[i]);
    if (lower.find(L"nvidia") == std::wstring::npos) return;

    HMODULE library = LoadLibraryW(L"nvapi.dll");
    if (!library) return;
    typedef void* (__cdecl *QueryInterfaceFn)(unsigned int);
    QueryInterfaceFn query = (QueryInterfaceFn)GetProcAddress(library, "nvapi_QueryInterface");
    if (!query) { FreeLibrary(library); return; }
    typedef int (__cdecl *InitializeFn)();
    typedef int (__cdecl *UnloadFn)();
    typedef int (__cdecl *EnumPhysicalGpusFn)(void**, int*);
    typedef int (__cdecl *ThermalFn)(void*, unsigned int, R530NvApiThermalSettingsV2*);
    typedef int (__cdecl *DynamicFn)(void*, R530NvApiDynamicPstatesInfoEx*);
    InitializeFn initialize = (InitializeFn)query(0x0150E828u);
    UnloadFn unload = (UnloadFn)query(0xD22BDD7Eu);
    EnumPhysicalGpusFn enumerate = (EnumPhysicalGpusFn)query(0xE5AC921Fu);
    ThermalFn thermalQuery = (ThermalFn)query(0xE3640A56u);
    DynamicFn dynamicQuery = (DynamicFn)query(0x60DED2EDu);
    // Require a matching unload entry point before initializing NVAPI. If the driver
    // lacks it, do not initialize and then unload a still-referenced NVAPI module.
    if (!initialize || !unload || !enumerate || initialize() != 0) { FreeLibrary(library); return; }

    void* handles[64];
    ZeroMemory(handles, sizeof(handles));
    int count = 0;
    if (enumerate(handles, &count) == 0 && count > 0 && handles[0]) {
        apiAvailable = true;
        if (dynamicQuery) {
            R530NvApiDynamicPstatesInfoEx dynamicInfo;
            ZeroMemory(&dynamicInfo, sizeof(dynamicInfo));
            dynamicInfo.version = (DWORD)sizeof(dynamicInfo) | (1u << 16);
            if (dynamicQuery(handles[0], &dynamicInfo) == 0 &&
                (dynamicInfo.utilization[0].flags & 1u) != 0 &&
                dynamicInfo.utilization[0].percentage <= 100) {
                load = (double)dynamicInfo.utilization[0].percentage;
                loadValid = true;
            }
        }
        if (thermalQuery) {
            R530NvApiThermalSettingsV2 thermalInfo;
            ZeroMemory(&thermalInfo, sizeof(thermalInfo));
            thermalInfo.version = (DWORD)sizeof(thermalInfo) | (2u << 16);
            int thermalStatus = thermalQuery(handles[0], 15u, &thermalInfo);
            if (thermalStatus != 0) {
                ZeroMemory(&thermalInfo, sizeof(thermalInfo));
                thermalInfo.version = (DWORD)sizeof(thermalInfo) | (1u << 16);
                thermalStatus = thermalQuery(handles[0], 15u, &thermalInfo);
            }
            if (thermalStatus == 0 && thermalInfo.count <= 3) {
                for (DWORD i = 0; i < thermalInfo.count; ++i) {
                    LONG current = thermalInfo.sensor[i].currentTemp;
                    if (current >= 0 && current <= 150 &&
                        (!temperatureValid || thermalInfo.sensor[i].target == 1 || current > temperature)) {
                        temperature = (double)current;
                        temperatureValid = true;
                        if (thermalInfo.sensor[i].target == 1) break;
                    }
                }
            }
        }
    }
    // NvAPI_Initialize increments an internal reference counter; balance it before
    // unloading the driver DLL so repeated 15-second polling does not leak references.
    unload();
    FreeLibrary(library);
}

static unsigned __stdcall SensorWorkerProc(void*) {
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
    for (;;) {
        if (WaitForSingleObject(g_sensorStopEvent, 0) == WAIT_OBJECT_0) break;
        double acpiTemp = 0.0, gpuLoad = 0.0, gpuTemp = 0.0;
        unsigned acpiZones = 0;
        bool acpiValid = ReadAcpiThermalZones(acpiTemp, acpiZones);
        bool nvAvailable = false, gpuLoadValid = false, gpuTempValid = false;
        ReadNvidiaSensors(nvAvailable, gpuLoadValid, gpuLoad, gpuTempValid, gpuTemp);
        if (g_sensorLockInitialized) EnterCriticalSection(&g_sensorLock);
        g_acpiThermalValid = acpiValid;
        g_acpiThermalC = acpiTemp;
        g_acpiThermalZones = acpiZones;
        g_nvApiAvailable = nvAvailable;
        g_nvGpuLoadValid = gpuLoadValid;
        g_nvGpuLoad = gpuLoad;
        g_nvGpuTempValid = gpuTempValid;
        g_nvGpuTempC = gpuTemp;
        g_sensorStatus = L"ACPI зоны: ";
        g_sensorStatus += acpiValid ? Number((double)acpiZones, 0) + L"; максимум " + Number(acpiTemp, 1) + L" C" : L"нет данных";
        g_sensorStatus += L" | NVIDIA NVAPI: ";
        g_sensorStatus += nvAvailable ? L"доступен" : L"нет / не поддерживается драйвером";
        if (g_sensorLockInitialized) LeaveCriticalSection(&g_sensorLock);
        if (WaitForSingleObject(g_sensorStopEvent, 15000) == WAIT_OBJECT_0) break;
    }
    return 0;
}

static void StartSensorWorker() {
    InitializeCriticalSection(&g_sensorLock);
    g_sensorLockInitialized = true;
    g_sensorStopEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (g_sensorStopEvent) g_sensorThread = (HANDLE)_beginthreadex(NULL, 0, SensorWorkerProc, NULL, 0, NULL);
    if (!g_sensorThread) g_sensorStatus = L"Датчики недоступны: не удалось запустить worker";
}

static const GUID R530_SYSTEM_TRACE_CONTROL_GUID =
    {0x9E814AAD, 0x3204, 0x11D2, {0x9A,0x82,0x00,0x60,0x08,0xA8,0x69,0x39}};
static const GUID R530_PERF_INFO_GUID =
    {0xCE1DBFB4, 0x137E, 0x4DA6, {0x87,0xB0,0x3F,0x59,0xAA,0x10,0x2C,0xBC}};
static const wchar_t* R530_KERNEL_LOGGER_NAME = L"NT Kernel Logger";
static const UINT WM_R530_ETW_DONE = WM_APP + 41;

static DWORD ReadDriverImageSize(const std::wstring& driverPath) {
    std::wstring path = driverPath;
    if (path.find(L"\\SystemRoot\\") == 0) {
        wchar_t windowsDir[MAX_PATH] = {0};
        GetWindowsDirectoryW(windowsDir, MAX_PATH);
        path = std::wstring(windowsDir) + path.substr(11);
    }
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return 0;
    IMAGE_DOS_HEADER dos;
    DWORD readBytes = 0;
    bool ok = ReadFile(file, &dos, sizeof(dos), &readBytes, NULL) && readBytes == sizeof(dos) && dos.e_magic == IMAGE_DOS_SIGNATURE;
    DWORD imageSize = 0;
    if (ok && dos.e_lfanew > 0 && dos.e_lfanew < 0x100000) {
        SetLastError(NO_ERROR);
        DWORD seekResult = SetFilePointer(file, dos.e_lfanew, NULL, FILE_BEGIN);
        if (seekResult != INVALID_SET_FILE_POINTER || GetLastError() == NO_ERROR) {
            DWORD signature = 0;
            IMAGE_FILE_HEADER fileHeader;
            WORD magic = 0;
            if (ReadFile(file, &signature, sizeof(signature), &readBytes, NULL) && readBytes == sizeof(signature) && signature == IMAGE_NT_SIGNATURE &&
                ReadFile(file, &fileHeader, sizeof(fileHeader), &readBytes, NULL) && readBytes == sizeof(fileHeader) &&
                fileHeader.SizeOfOptionalHeader >= sizeof(IMAGE_OPTIONAL_HEADER32) &&
                ReadFile(file, &magic, sizeof(magic), &readBytes, NULL) && readBytes == sizeof(magic) && magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
                IMAGE_OPTIONAL_HEADER32 optionalHeader;
                ZeroMemory(&optionalHeader, sizeof(optionalHeader));
                optionalHeader.Magic = magic;
                if (ReadFile(file, ((BYTE*)&optionalHeader) + sizeof(magic), sizeof(optionalHeader) - sizeof(magic), &readBytes, NULL) &&
                    readBytes == sizeof(optionalHeader) - sizeof(magic)) imageSize = optionalHeader.SizeOfImage;
            }
        }
    }
    CloseHandle(file);
    return imageSize;
}

static void BuildEtwDriverRanges() {
    g_etwDriverRanges.clear();
    LPVOID drivers[1024];
    DWORD needed = 0;
    if (!EnumDeviceDrivers(drivers, sizeof(drivers), &needed)) return;
    unsigned count = needed / sizeof(LPVOID);
    if (count > 1024) count = 1024;
    for (unsigned i = 0; i < count; ++i) {
        if (!drivers[i]) continue;
        wchar_t baseName[MAX_PATH] = {0};
        wchar_t imagePath[MAX_PATH] = {0};
        if (!GetDeviceDriverBaseNameW(drivers[i], baseName, MAX_PATH)) continue;
        if (!GetDeviceDriverFileNameW(drivers[i], imagePath, MAX_PATH)) continue;
        DWORD imageSize = ReadDriverImageSize(imagePath);
        if (!imageSize) continue;
        R530DriverRange range;
        range.base = (ULONG_PTR)drivers[i];
        range.imageSize = imageSize;
        range.name = baseName;
        g_etwDriverRanges.push_back(range);
    }
}

static std::wstring EtwModuleForAddress(DWORD address) {
    for (size_t i = 0; i < g_etwDriverRanges.size(); ++i) {
        if (R530Diagnostics::AddressInModule(address, (std::uint64_t)g_etwDriverRanges[i].base,
                                             g_etwDriverRanges[i].imageSize))
            return g_etwDriverRanges[i].name;
    }
    wchar_t unknown[64];
    wsprintfW(unknown, L"Unknown_0x%08lX", (unsigned long)address);
    return unknown;
}

static VOID WINAPI R530EtwEventRecordCallback(PEVENT_RECORD record) {
    if (!record || !IsEqualGUID(record->EventHeader.ProviderId, R530_PERF_INFO_GUID)) return;
    BYTE opcode = record->EventHeader.EventDescriptor.Opcode;
    bool isDpc = R530Diagnostics::EtwPerfInfoDpcOpcode(opcode);
    bool isIsr = R530Diagnostics::EtwPerfInfoIsrOpcode(opcode);
    if (!isDpc && !isIsr) return;
    if (!record->UserData || record->UserDataLength < 12) return;
    std::uint32_t routine = 0;
    if (!R530Diagnostics::EtwPerfInfoRoutineAddress(opcode,
            (const unsigned char*)record->UserData, record->UserDataLength, routine)) return;
    std::wstring module = EtwModuleForAddress((DWORD)routine);
    R530EtwDriverCount& counts = g_etwCounts[module];
    if (isDpc) ++counts.dpc;
    if (isIsr) ++counts.isr;
}

static bool WriteEtwReport(const std::wstring& etlPath, unsigned long long& totalDpc, unsigned long long& totalIsr) {
    totalDpc = 0;
    totalIsr = 0;
    BuildEtwDriverRanges();
    g_etwCounts.clear();
    EVENT_TRACE_LOGFILEW logFile;
    ZeroMemory(&logFile, sizeof(logFile));
    logFile.LogFileName = (LPWSTR)etlPath.c_str();
    logFile.ProcessTraceMode = PROCESS_TRACE_MODE_EVENT_RECORD;
    logFile.EventRecordCallback = R530EtwEventRecordCallback;
    TRACEHANDLE trace = OpenTraceW(&logFile);
    if (trace == INVALID_PROCESSTRACE_HANDLE) return false;
    ULONG result = ProcessTrace(&trace, 1, NULL, NULL);
    CloseTrace(trace);
    if (result != ERROR_SUCCESS && result != ERROR_CANCELLED) return false;

    std::vector<std::pair<std::wstring, R530EtwDriverCount> > rows(g_etwCounts.begin(), g_etwCounts.end());
    std::sort(rows.begin(), rows.end(), [](const std::pair<std::wstring, R530EtwDriverCount>& a,
                                           const std::pair<std::wstring, R530EtwDriverCount>& b) {
        return (a.second.dpc + a.second.isr) > (b.second.dpc + b.second.isr);
    });
    std::ostringstream csv;
    csv << "driver,dpc_events,isr_events,total_events\r\n";
    for (size_t i = 0; i < rows.size(); ++i) {
        totalDpc += rows[i].second.dpc;
        totalIsr += rows[i].second.isr;
        csv << CsvEscape(WideToUtf8(rows[i].first)) << "," << rows[i].second.dpc << ","
            << rows[i].second.isr << "," << rows[i].second.dpc + rows[i].second.isr << "\r\n";
    }
    AppendUtf8(g_etwCsvFile, csv.str());
    return true;
}

static void SetEtwStatusText(const wchar_t* text) {
    lstrcpynW(g_etwStatus, text ? text : L"ETW: неизвестное состояние", (int)(sizeof(g_etwStatus) / sizeof(g_etwStatus[0])));
}

static unsigned __stdcall EtwWorkerProc(void*) {
    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t suffix[96];
    wsprintfW(suffix, L"\\dpc-isr-%04u%02u%02u-%02u%02u%02u-pid%lu.etl",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, (unsigned long)GetCurrentProcessId());
    g_etwEtlFile = g_logDir + suffix;
    g_etwCsvFile = g_etwEtlFile.substr(0, g_etwEtlFile.size() - 4) + L"-drivers.csv";

    std::wstring loggerName = R530_KERNEL_LOGGER_NAME;
    size_t loggerOffset = sizeof(EVENT_TRACE_PROPERTIES);
    size_t logOffset = loggerOffset + (loggerName.size() + 1) * sizeof(wchar_t);
    size_t totalBytes = logOffset + (g_etwEtlFile.size() + 1) * sizeof(wchar_t);
    std::vector<BYTE> storage(totalBytes, 0);
    EVENT_TRACE_PROPERTIES* properties = (EVENT_TRACE_PROPERTIES*)&storage[0];
    properties->Wnode.BufferSize = (ULONG)storage.size();
    properties->Wnode.Guid = R530_SYSTEM_TRACE_CONTROL_GUID;
    properties->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    properties->Wnode.ClientContext = 1;
    properties->BufferSize = 64;
    properties->MinimumBuffers = 2;
    properties->MaximumBuffers = 16;
    properties->MaximumFileSize = 32;
    properties->LogFileMode = EVENT_TRACE_FILE_MODE_SEQUENTIAL;
    properties->FlushTimer = 1;
    properties->EnableFlags = EVENT_TRACE_FLAG_DPC | EVENT_TRACE_FLAG_INTERRUPT;
    properties->LoggerNameOffset = (ULONG)loggerOffset;
    properties->LogFileNameOffset = (ULONG)logOffset;
    wcscpy((wchar_t*)(&storage[loggerOffset]), loggerName.c_str());
    wcscpy((wchar_t*)(&storage[logOffset]), g_etwEtlFile.c_str());

    TRACEHANDLE session = 0;
    ULONG status = StartTraceW(&session, loggerName.c_str(), properties);
    if (status != ERROR_SUCCESS) {
        wchar_t message[256];
        wsprintfW(message, L"ETW не запущена (код %lu). Нужны права администратора; NT Kernel Logger может быть занят.", (unsigned long)status);
        SetEtwStatusText(message);
        InterlockedExchange(&g_etwState, 0);
        if (g_main) PostMessageW(g_main, WM_R530_ETW_DONE, 0, 0);
        return 0;
    }

    SetEtwStatusText(L"ETW: идёт 30-секундная запись DPC/ISR; не закрывай программу");
    if (g_main) PostMessageW(g_main, WM_R530_ETW_DONE, 2, 0);
    WaitForSingleObject(g_etwCancelEvent, 30000);

    std::vector<BYTE> stopStorage(totalBytes, 0);
    EVENT_TRACE_PROPERTIES* stopProperties = (EVENT_TRACE_PROPERTIES*)&stopStorage[0];
    stopProperties->Wnode.BufferSize = (ULONG)stopStorage.size();
    stopProperties->Wnode.Guid = R530_SYSTEM_TRACE_CONTROL_GUID;
    stopProperties->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    stopProperties->Wnode.ClientContext = 1;
    stopProperties->LoggerNameOffset = (ULONG)loggerOffset;
    stopProperties->LogFileNameOffset = (ULONG)logOffset;
    wcscpy((wchar_t*)(&stopStorage[loggerOffset]), loggerName.c_str());
    wcscpy((wchar_t*)(&stopStorage[logOffset]), g_etwEtlFile.c_str());
    // Stop by the owned session handle first, then by name as a fallback. Retry briefly
    // because ETW can transiently reject a stop while it is flushing the final buffers.
    // ERROR_WMI_INSTANCE_NOT_FOUND means the session is already gone, which is also safe.
    ULONG stopStatus = ERROR_GEN_FAILURE;
    bool sessionStopped = false;
    for (unsigned attempt = 0; attempt < 6; ++attempt) {
        stopStatus = ControlTraceW(session, NULL, stopProperties, EVENT_TRACE_CONTROL_STOP);
        if (stopStatus == ERROR_SUCCESS || stopStatus == ERROR_WMI_INSTANCE_NOT_FOUND) {
            sessionStopped = true;
            break;
        }
        stopStatus = ControlTraceW(0, loggerName.c_str(), stopProperties, EVENT_TRACE_CONTROL_STOP);
        if (stopStatus == ERROR_SUCCESS || stopStatus == ERROR_WMI_INSTANCE_NOT_FOUND) {
            sessionStopped = true;
            break;
        }
        Sleep(250);
    }
    if (!sessionStopped) {
        wchar_t message[256];
        wsprintfW(message, L"ETW: запись началась, но остановка вернула код %lu. ETL может быть неполным.", (unsigned long)stopStatus);
        SetEtwStatusText(message);
        InterlockedExchange(&g_etwState, 0);
        if (g_main) PostMessageW(g_main, WM_R530_ETW_DONE, 0, 0);
        return 0;
    }

    unsigned long long dpc = 0, isr = 0;
    bool parsed = WriteEtwReport(g_etwEtlFile, dpc, isr);
    wchar_t message[512];
    if (parsed) {
        wsprintfW(message, L"ETW завершена: DPC %I64u, ISR %I64u. Отчёт драйверов: %s",
            dpc, isr, g_etwCsvFile.c_str());
    } else {
        wsprintfW(message, L"ETW записана в %s, но разбор ETL не удался. Проверь права/целостность трассы.", g_etwEtlFile.c_str());
    }
    SetEtwStatusText(message);
    InterlockedExchange(&g_etwState, 0);
    if (g_main) PostMessageW(g_main, WM_R530_ETW_DONE, parsed ? 1 : 0, 0);
    return 0;
}

static void StartOrStopEtwCapture() {
    if (InterlockedCompareExchange(&g_etwState, 1, 1) == 1) {
        if (g_etwCancelEvent) SetEvent(g_etwCancelEvent);
        if (g_statusLabel) SetWindowTextW(g_statusLabel, L"ETW: запрос остановки отправлен");
        return;
    }
    if (g_etwThread) {
        // State is already idle; wait until the worker has fully returned before reusing globals.
        if (WaitForSingleObject(g_etwThread, INFINITE) == WAIT_OBJECT_0) {
            CloseHandle(g_etwThread);
            g_etwThread = NULL;
        } else {
            MessageBoxW(g_main, L"Предыдущая ETW-задача ещё не завершилась; повторный запуск отменён.", APP_NAME, MB_OK | MB_ICONWARNING);
            return;
        }
    }
    if (!g_etwCancelEvent) g_etwCancelEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!g_etwCancelEvent) {
        MessageBoxW(g_main, L"Не удалось создать событие управления ETW.", APP_NAME, MB_OK | MB_ICONWARNING);
        return;
    }
    ResetEvent(g_etwCancelEvent);
    InterlockedExchange(&g_etwState, 1);
    g_etwThread = (HANDLE)_beginthreadex(NULL, 0, EtwWorkerProc, NULL, 0, NULL);
    if (!g_etwThread) {
        InterlockedExchange(&g_etwState, 0);
        MessageBoxW(g_main, L"Не удалось запустить ETW worker.", APP_NAME, MB_OK | MB_ICONWARNING);
        return;
    }
    if (g_statusLabel) SetWindowTextW(g_statusLabel, L"ETW: запуск диагностической записи...");
}

static BOOL CALLBACK CountHungWindowProc(HWND hwnd, LPARAM lParam) {
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid == GetCurrentProcessId() || !IsWindowVisible(hwnd)) return TRUE;
    if (IsHungAppWindow(hwnd)) {
        DWORD* count = (DWORD*)lParam;
        ++(*count);
    }
    return TRUE;
}

static void ReadHungWindows() {
    g_hungWindows = 0;
    EnumWindows(CountHungWindowProc, (LPARAM)&g_hungWindows);
}

static double ReadSystemCpu() {
    FILETIME idle, kernel, user;
    g_cpuTotalValid = false;
    if (!GetSystemTimes(&idle, &kernel, &user)) return 0.0;
    if (!g_haveSystemTimes) {
        g_prevIdle = idle; g_prevKernel = kernel; g_prevUser = user;
        g_haveSystemTimes = true;
        return 0.0;
    }
    ULONGLONG di = FileTimeToU64(idle) - FileTimeToU64(g_prevIdle);
    ULONGLONG dk = FileTimeToU64(kernel) - FileTimeToU64(g_prevKernel);
    ULONGLONG du = FileTimeToU64(user) - FileTimeToU64(g_prevUser);
    g_prevIdle = idle; g_prevKernel = kernel; g_prevUser = user;
    ULONGLONG total = dk + du;
    if (total == 0 || di > total) return 0.0;
    g_cpuTotalValid = true;
    return 100.0 * (double)(total - di) / (double)total;
}

static void ReadMemory() {
    g_memoryValid = false;
    g_commitPercent = 0.0;
    ZeroMemory(&g_memory, sizeof(g_memory));
    g_memory.dwLength = sizeof(g_memory);
    if (!GlobalMemoryStatusEx(&g_memory)) return;
    g_memoryValid = true;
    if (g_memory.ullTotalPageFile > 0 && g_memory.ullAvailPageFile <= g_memory.ullTotalPageFile) {
        ULONGLONG used = g_memory.ullTotalPageFile - g_memory.ullAvailPageFile;
        g_commitPercent = 100.0 * (double)used / (double)g_memory.ullTotalPageFile;
    } else g_commitPercent = 0.0;
}

static void ReadPerformanceCounters() {
    g_perf.Collect();
    g_coreLoads.clear();
    for (size_t i = 0; i < g_perf.cores.size(); ++i) {
        if (g_perf.cores[i].valid) g_coreLoads.push_back(g_perf.cores[i].value);
        else g_coreLoads.push_back(-1.0);
    }
    g_diskLatencyMs = g_perf.diskLatency.valid ? g_perf.diskLatency.value * 1000.0 : -1.0;
    g_diskQueue = g_perf.diskQueue.valid ? g_perf.diskQueue.value : -1.0;
    g_pagesInput = g_perf.pageReads.valid ? g_perf.pageReads.value : -1.0;
    g_dpcTime = g_perf.dpcTime.valid ? g_perf.dpcTime.value : -1.0;
    g_interruptTime = g_perf.interruptTime.valid ? g_perf.interruptTime.value : -1.0;
}

static bool IsBrowserProcessName(const std::wstring& name) {
    static const wchar_t* browserNames[] = {
        L"chrome.exe", L"chromium.exe", L"firefox.exe", L"iexplore.exe", L"opera.exe",
        L"brave.exe", L"vivaldi.exe", L"waterfox.exe", L"palemoon.exe", L"mypal.exe",
        L"r3dfox.exe", L"supermium.exe", L"librewolf.exe", L"seamonkey.exe", L"thorium.exe",
        L"yandex.exe", L"maxthon.exe"
    };
    std::wstring lower = name;
    for (size_t i = 0; i < lower.size(); ++i) lower[i] = (wchar_t)std::towlower(lower[i]);
    for (size_t i = 0; i < sizeof(browserNames)/sizeof(browserNames[0]); ++i)
        if (lower == browserNames[i]) return true;
    return false;
}

static bool SameProcessImageName(const std::wstring& left, const std::wstring& right) {
    std::wstring a = left, b = right;
    for (size_t i = 0; i < a.size(); ++i) a[i] = (wchar_t)std::towlower(a[i]);
    for (size_t i = 0; i < b.size(); ++i) b[i] = (wchar_t)std::towlower(b[i]);
    return a == b;
}

static const ProcessInfo* FindProcessInfo(DWORD pid) {
    for (size_t i = 0; i < g_processes.size(); ++i)
        if (g_processes[i].pid == pid) return &g_processes[i];
    return NULL;
}

static DWORD GetBrowserFamilyRoot(DWORD foregroundPid, const std::wstring& imageName) {
    DWORD root = foregroundPid;
    DWORD current = foregroundPid;
    for (unsigned depth = 0; depth < 24; ++depth) {
        const ProcessInfo* currentInfo = FindProcessInfo(current);
        if (!currentInfo || !currentInfo->parentPid) break;
        const ProcessInfo* parentInfo = FindProcessInfo(currentInfo->parentPid);
        if (!parentInfo || !SameProcessImageName(parentInfo->name, imageName)) break;
        root = parentInfo->pid;
        current = parentInfo->pid;
    }
    return root;
}

static bool IsProcessDescendantOrSelf(DWORD candidatePid, DWORD rootPid) {
    DWORD current = candidatePid;
    for (unsigned depth = 0; depth < 32 && current; ++depth) {
        if (current == rootPid) return true;
        const ProcessInfo* info = FindProcessInfo(current);
        if (!info || info->parentPid == current) break;
        current = info->parentPid;
    }
    return false;
}

static DWORD GetModeTargetPid() {
    HWND fg = GetForegroundWindow();
    DWORD fgPid = 0;
    if (fg) GetWindowThreadProcessId(fg, &fgPid);
    if (!fgPid || g_mode != MODE_BROWSER) return fgPid;

    const ProcessInfo* foregroundInfo = FindProcessInfo(fgPid);
    if (!foregroundInfo || !IsBrowserProcessName(foregroundInfo->name)) return fgPid;
    DWORD familyRoot = GetBrowserFamilyRoot(fgPid, foregroundInfo->name);

    DWORD targetPid = fgPid;
    double busiestCpu = -1.0;
    for (size_t i = 0; i < g_processes.size(); ++i) {
        const ProcessInfo& p = g_processes[i];
        if (!p.cpuValid || !SameProcessImageName(p.name, foregroundInfo->name) ||
            !IsProcessDescendantOrSelf(p.pid, familyRoot)) continue;
        if (p.cpu > busiestCpu) { busiestCpu = p.cpu; targetPid = p.pid; }
    }
    return targetPid;
}

static std::vector<TopThreadInfo> ReadTopThreadsForProcess(DWORD pid) {
    std::vector<TopThreadInfo> top;
    std::map<DWORD, ThreadSample> fresh;
    g_threadOwnerPid = pid;
    if (!pid || pid == GetCurrentProcessId()) {
        g_threadSamples.clear();
        g_topThreads.clear();
        return top;
    }

    ULONGLONG now = GetTickCount64();
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snapshot == INVALID_HANDLE_VALUE) { g_topThreads.clear(); return top; }

    THREADENTRY32 entry;
    ZeroMemory(&entry, sizeof(entry));
    entry.dwSize = sizeof(entry);
    if (Thread32First(snapshot, &entry)) {
        do {
            if (entry.th32OwnerProcessID != pid) continue;
            HANDLE thread = OpenThread(THREAD_QUERY_INFORMATION, FALSE, entry.th32ThreadID);
            if (!thread) continue;
            FILETIME created, exited, kernel, user;
            if (GetThreadTimes(thread, &created, &exited, &kernel, &user)) {
                ULONGLONG creation = FileTimeToU64(created);
                ULONGLONG cpuNow = FileTimeToU64(kernel) + FileTimeToU64(user);
                std::map<DWORD, ThreadSample>::const_iterator old = g_threadSamples.find(entry.th32ThreadID);
                if (old != g_threadSamples.end() && old->second.creationTime == creation && now > old->second.sampleTick) {
                    ULONGLONG delta = cpuNow >= old->second.cpu100ns ? cpuNow - old->second.cpu100ns : 0;
                    TopThreadInfo item;
                    item.tid = entry.th32ThreadID;
                    item.cpu = R530Metrics::ProcessCpuPercent(delta, now - old->second.sampleTick);
                    if (item.cpu >= 0.0) top.push_back(item);
                }
                ThreadSample sample;
                sample.cpu100ns = cpuNow;
                sample.sampleTick = now;
                sample.creationTime = creation;
                fresh[entry.th32ThreadID] = sample;
            }
            CloseHandle(thread);
        } while (Thread32Next(snapshot, &entry));
    }
    CloseHandle(snapshot);
    g_threadSamples.swap(fresh);
    std::sort(top.begin(), top.end(), [](const TopThreadInfo& a, const TopThreadInfo& b) { return a.cpu > b.cpu; });
    if (top.size() > 5) top.resize(5);
    g_topThreads = top;
    return top;
}

static bool IsProtectedProcessName(const std::wstring& name) {
    static const wchar_t* protectedNames[] = {
        L"system", L"system idle process", L"smss.exe", L"csrss.exe", L"wininit.exe",
        L"winlogon.exe", L"services.exe", L"lsass.exe", L"svchost.exe", L"rundll32.exe",
        L"explorer.exe", L"dwm.exe", L"taskhost.exe", L"taskeng.exe", L"spoolsv.exe",
        L"wmiprvse.exe", L"dllhost.exe", L"trustedinstaller.exe", L"audiodg.exe", L"msmpeng.exe",
        L"searchindexer.exe"
    };
    std::wstring lower = name;
    for (size_t i = 0; i < lower.size(); ++i) lower[i] = (wchar_t)std::towlower(lower[i]);
    for (size_t i = 0; i < sizeof(protectedNames)/sizeof(protectedNames[0]); ++i)
        if (lower == protectedNames[i]) return true;
    return false;
}

static std::vector<ProcessInfo> ReadProcesses() {
    std::vector<ProcessInfo> list;
    ULONGLONG now = GetTickCount64();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return list;
    PROCESSENTRY32W pe;
    ZeroMemory(&pe, sizeof(pe));
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            ProcessInfo p;
            p.pid = pe.th32ProcessID;
            p.parentPid = pe.th32ParentProcessID;
            p.name = pe.szExeFile;
            p.cpu = 0.0;
            p.workingSet = 0;
            p.privateBytes = 0;
            p.readMBps = 0.0;
            p.writeMBps = 0.0;
            p.priority = 0;
            p.threadCount = pe.cntThreads;
            p.affinityMask = 0;
            p.cpuValid = false;
            p.memoryValid = false;
            p.ioValid = false;
            p.priorityValid = false;
            p.affinityValid = false;

            HANDLE proc = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, p.pid);
            if (proc) {
                FILETIME ct, et, kt, ut;
                ULONGLONG creationTime = 0;
                bool haveTimes = GetProcessTimes(proc, &ct, &et, &kt, &ut) != 0;
                if (haveTimes) {
                    creationTime = FileTimeToU64(ct);
                    ULONGLONG cpuNow = FileTimeToU64(kt) + FileTimeToU64(ut);
                    std::map<DWORD, ProcessSample>::iterator it = g_processSamples.find(p.pid);
                    if (it != g_processSamples.end() && it->second.creationTime == creationTime && now > it->second.sampleTick) {
                        ULONGLONG delta = cpuNow >= it->second.cpu100ns ? cpuNow - it->second.cpu100ns : 0;
                        ULONGLONG elapsed = now - it->second.sampleTick;
                        // 100% means one fully occupied logical CPU; a multithreaded process may exceed 100%.
                        p.cpu = R530Metrics::ProcessCpuPercent(delta, elapsed);
                        if (p.cpu < 0.0) p.cpu = 0.0;
                        p.cpuValid = true; // A rate is valid only after two samples of the same process instance.
                    }
                    ProcessSample sample;
                    sample.cpu100ns = cpuNow;
                    sample.sampleTick = now;
                    sample.creationTime = creationTime;
                    sample.readBytes = 0;
                    sample.writeBytes = 0;
                    g_processSamples[p.pid] = sample;
                }
                PROCESS_MEMORY_COUNTERS_EX pmc;
                ZeroMemory(&pmc, sizeof(pmc));
                pmc.cb = sizeof(pmc);
                if (GetProcessMemoryInfo(proc, (PROCESS_MEMORY_COUNTERS*)&pmc, sizeof(pmc))) {
                    p.workingSet = pmc.WorkingSetSize;
                    p.privateBytes = (SIZE_T)pmc.PrivateUsage;
                    p.memoryValid = true;
                }
                IO_COUNTERS io;
                if (GetProcessIoCounters(proc, &io) && haveTimes) {
                    std::map<DWORD, ProcessSample>::iterator ioIt = g_ioSamples.find(p.pid);
                    if (ioIt != g_ioSamples.end() && ioIt->second.creationTime == creationTime && now > ioIt->second.sampleTick) {
                        ULONGLONG elapsed = now - ioIt->second.sampleTick;
                        ULONGLONG readDelta = io.ReadTransferCount >= ioIt->second.readBytes ? io.ReadTransferCount - ioIt->second.readBytes : 0;
                        ULONGLONG writeDelta = io.WriteTransferCount >= ioIt->second.writeBytes ? io.WriteTransferCount - ioIt->second.writeBytes : 0;
                        p.readMBps = (double)readDelta * 1000.0 / ((double)elapsed * 1024.0 * 1024.0);
                        p.writeMBps = (double)writeDelta * 1000.0 / ((double)elapsed * 1024.0 * 1024.0);
                        p.ioValid = true; // First sample has counters but no measurable rate interval.
                    }
                    ProcessSample ioSample;
                    ioSample.cpu100ns = 0;
                    ioSample.sampleTick = now;
                    ioSample.creationTime = creationTime;
                    ioSample.readBytes = io.ReadTransferCount;
                    ioSample.writeBytes = io.WriteTransferCount;
                    g_ioSamples[p.pid] = ioSample;
                }
                p.priority = GetPriorityClass(proc);
                p.priorityValid = p.priority != 0;
                DWORD_PTR processMask = 0, systemMask = 0;
                if (GetProcessAffinityMask(proc, &processMask, &systemMask)) {
                    p.affinityMask = processMask;
                    p.affinityValid = true;
                    if (!g_systemAffinityMask) g_systemAffinityMask = systemMask;
                }
                CloseHandle(proc);
            }
            list.push_back(p);
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    std::sort(list.begin(), list.end(), [](const ProcessInfo& a, const ProcessInfo& b) { return a.cpu > b.cpu; });
    if (list.size() > 180) list.resize(180);
    if (g_processSamples.size() > 1000) {
        std::map<DWORD, ProcessSample> fresh;
        for (size_t i = 0; i < list.size(); ++i) {
            std::map<DWORD, ProcessSample>::iterator it = g_processSamples.find(list[i].pid);
            if (it != g_processSamples.end()) fresh[list[i].pid] = it->second;
        }
        g_processSamples.swap(fresh);
        std::map<DWORD, ProcessSample> freshIo;
        for (size_t i = 0; i < list.size(); ++i) {
            std::map<DWORD, ProcessSample>::iterator it = g_ioSamples.find(list[i].pid);
            if (it != g_ioSamples.end()) freshIo[list[i].pid] = it->second;
        }
        g_ioSamples.swap(freshIo);
    }
    return list;
}

static DWORD GetSelectedPid() {
    if (!g_processList) return 0;
    int selected = ListView_GetNextItem(g_processList, -1, LVNI_SELECTED);
    if (selected < 0) return 0;
    LVITEMW item;
    ZeroMemory(&item, sizeof(item));
    item.mask = LVIF_PARAM;
    item.iItem = selected;
    if (!ListView_GetItem(g_processList, &item)) return 0;
    return (DWORD)item.lParam;
}

static void PopulateProcessList() {
    if (!g_processList) return;
    DWORD keepPid = GetSelectedPid();
    ListView_DeleteAllItems(g_processList);
    for (size_t i = 0; i < g_processes.size(); ++i) {
        const ProcessInfo& p = g_processes[i];
        wchar_t pidText[32], cpuText[32], memText[32], privateText[32], threadsText[32], readText[32], writeText[32];
        wsprintfW(pidText, L"%lu", (unsigned long)p.pid);
        if (p.cpuValid) std::swprintf(cpuText, 32, L"%.1f%%", p.cpu); else std::wcscpy(cpuText, L"--");
        if (p.memoryValid) {
            std::swprintf(memText, 32, L"%.1f", (double)p.workingSet / (1024.0 * 1024.0));
            std::swprintf(privateText, 32, L"%.1f", (double)p.privateBytes / (1024.0 * 1024.0));
        } else {
            std::wcscpy(memText, L"--");
            std::wcscpy(privateText, L"--");
        }
        wsprintfW(threadsText, L"%lu", (unsigned long)p.threadCount);
        if (p.ioValid) {
            std::swprintf(readText, 32, L"%.2f", p.readMBps);
            std::swprintf(writeText, 32, L"%.2f", p.writeMBps);
        } else {
            std::wcscpy(readText, L"--");
            std::wcscpy(writeText, L"--");
        }
        LVITEMW item;
        ZeroMemory(&item, sizeof(item));
        item.mask = LVIF_TEXT | LVIF_PARAM;
        item.iItem = (int)i;
        item.pszText = (LPWSTR)p.name.c_str();
        item.lParam = (LPARAM)p.pid;
        int row = ListView_InsertItem(g_processList, &item);
        ListView_SetItemText(g_processList, row, 1, pidText);
        ListView_SetItemText(g_processList, row, 2, cpuText);
        ListView_SetItemText(g_processList, row, 3, memText);
        std::wstring pr = p.priorityValid ? PriorityName(p.priority) : L"--";
        ListView_SetItemText(g_processList, row, 4, privateText);
        ListView_SetItemText(g_processList, row, 5, threadsText);
        ListView_SetItemText(g_processList, row, 6, (LPWSTR)pr.c_str());
        std::wstring affinityText;
        for (unsigned int bit = 0; p.affinityValid && bit < sizeof(DWORD_PTR) * 8; ++bit) {
            if (p.affinityMask & ((DWORD_PTR)1 << bit)) {
                if (!affinityText.empty()) affinityText += L",";
                affinityText += Number((double)bit, 0);
            }
        }
        if (affinityText.empty()) affinityText = L"--";
        ListView_SetItemText(g_processList, row, 7, (LPWSTR)affinityText.c_str());
        ListView_SetItemText(g_processList, row, 8, readText);
        ListView_SetItemText(g_processList, row, 9, writeText);
        if (p.pid == keepPid) {
            ListView_SetItemState(g_processList, row, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
        }
    }
}

static bool ChangePriority(DWORD pid, DWORD newClass, bool automatic) {
    if (pid == 0 || pid == GetCurrentProcessId() || pid <= 4) return false;
    HANDLE proc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_SET_INFORMATION, FALSE, pid);
    if (!proc) return false;
    DWORD currentClass = GetPriorityClass(proc);
    FILETIME ct, et, kt, ut;
    if (!currentClass || !GetProcessTimes(proc, &ct, &et, &kt, &ut)) { CloseHandle(proc); return false; }
    if (automatic && currentClass != NORMAL_PRIORITY_CLASS && currentClass != BELOW_NORMAL_PRIORITY_CLASS) {
        CloseHandle(proc);
        return false;
    }

    ULONGLONG creationTime = FileTimeToU64(ct);
    std::map<DWORD, PriorityChange>::iterator existing = g_priorityChanges.find(pid);
    DWORD originalClass = (existing != g_priorityChanges.end() && existing->second.creationTime == creationTime)
        ? existing->second.oldClass : currentClass;
    bool ok = SetPriorityClass(proc, newClass) != 0;
    CloseHandle(proc);
    if (!ok) return false;

    PriorityChange change;
    change.oldClass = originalClass;
    change.appliedClass = newClass;
    change.creationTime = creationTime;
    change.automatic = automatic;
    g_priorityChanges[pid] = change;
    PersistRecoveryState();
    AppendEvent("priority_change", pid, PriorityName(currentClass) + L" -> " + PriorityName(newClass));
    return true;
}

static void RestorePriority(DWORD pid) {
    std::map<DWORD, PriorityChange>::iterator it = g_priorityChanges.find(pid);
    if (it == g_priorityChanges.end()) return;
    HANDLE proc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_SET_INFORMATION, FALSE, pid);
    bool resolved = false;
    if (!proc) {
        DWORD err = GetLastError();
        resolved = (err != ERROR_ACCESS_DENIED);
    } else {
        FILETIME ct, et, kt, ut;
        if (GetProcessTimes(proc, &ct, &et, &kt, &ut)) {
            if (FileTimeToU64(ct) != it->second.creationTime) {
                resolved = true;
            } else {
                DWORD current = GetPriorityClass(proc);
                if (current && current != it->second.appliedClass) resolved = true;
                else if (current == it->second.appliedClass && SetPriorityClass(proc, it->second.oldClass)) {
                    resolved = true;
                    AppendEvent("priority_restore", pid, PriorityName(it->second.appliedClass) + L" -> " + PriorityName(it->second.oldClass));
                }
            }
        }
        CloseHandle(proc);
    }
    if (resolved) {
        g_priorityChanges.erase(it);
        if (g_autoBoostPid == pid) {
            g_autoBoostPid = 0;
            g_autoBoostOwnerPid = 0;
        }
    }
    PersistRecoveryState();
}

static void RestoreAllPriorities(bool automaticOnly) {
    std::vector<DWORD> ids;
    for (std::map<DWORD, PriorityChange>::const_iterator it = g_priorityChanges.begin(); it != g_priorityChanges.end(); ++it) {
        if (!automaticOnly || it->second.automatic) ids.push_back(it->first);
    }
    for (size_t i = 0; i < ids.size(); ++i) RestorePriority(ids[i]);
}

static void RestoreAffinity(DWORD pid) {
    std::map<DWORD, AffinityChange>::iterator it = g_affinityChanges.find(pid);
    if (it == g_affinityChanges.end()) return;
    HANDLE proc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_SET_INFORMATION, FALSE, pid);
    bool resolved = false;
    if (!proc) {
        DWORD err = GetLastError();
        resolved = (err != ERROR_ACCESS_DENIED);
    } else {
        FILETIME ct, et, kt, ut;
        DWORD_PTR currentMask = 0, systemMask = 0;
        if (GetProcessTimes(proc, &ct, &et, &kt, &ut)) {
            if (FileTimeToU64(ct) != it->second.creationTime) {
                resolved = true;
            } else if (GetProcessAffinityMask(proc, &currentMask, &systemMask)) {
                if (currentMask != it->second.appliedMask) resolved = true;
                else if (it->second.oldMask && (it->second.oldMask & systemMask) == it->second.oldMask &&
                         SetProcessAffinityMask(proc, it->second.oldMask)) {
                    resolved = true;
                    AppendEvent("affinity_restore", pid, L"Исходная маска CPU восстановлена");
                }
            }
        }
        CloseHandle(proc);
    }
    if (resolved) g_affinityChanges.erase(it);
    PersistRecoveryState();
}

static void RestoreAllAffinities() {
    std::vector<DWORD> ids;
    for (std::map<DWORD, AffinityChange>::const_iterator it = g_affinityChanges.begin(); it != g_affinityChanges.end(); ++it)
        ids.push_back(it->first);
    for (size_t i = 0; i < ids.size(); ++i) RestoreAffinity(ids[i]);
}

static void SetSelectedAllCores() {
    DWORD pid = GetSelectedPid();
    if (pid == GetCurrentProcessId()) {
        MessageBoxW(g_main, L"R530 исключён из ручного изменения affinity.", APP_NAME, MB_OK | MB_ICONWARNING);
        return;
    }
    if (!pid) {
        MessageBoxW(g_main, L"Сначала выбери процесс в таблице.", APP_NAME, MB_OK | MB_ICONINFORMATION);
        return;
    }
    for (size_t i = 0; i < g_processes.size(); ++i) {
        if (g_processes[i].pid == pid && IsProtectedProcessName(g_processes[i].name)) {
            MessageBoxW(g_main, L"Этот системный процесс исключён из ручного управления.", APP_NAME, MB_OK | MB_ICONWARNING);
            return;
        }
    }
    HANDLE proc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_SET_INFORMATION, FALSE, pid);
    if (!proc) {
        MessageBoxW(g_main, L"Не удалось открыть процесс для изменения affinity.", APP_NAME, MB_OK | MB_ICONWARNING);
        return;
    }
    DWORD_PTR oldMask = 0, systemMask = 0;
    FILETIME ct, et, kt, ut;
    if (!GetProcessAffinityMask(proc, &oldMask, &systemMask) || !systemMask || !GetProcessTimes(proc, &ct, &et, &kt, &ut)) {
        CloseHandle(proc);
        MessageBoxW(g_main, L"Windows не вернула маску доступных процессоров или время создания процесса.", APP_NAME, MB_OK | MB_ICONWARNING);
        return;
    }
    ULONGLONG creationTime = FileTimeToU64(ct);
    if (oldMask == systemMask) {
        CloseHandle(proc);
        MessageBoxW(g_main, L"Процесс уже может использовать все доступные ядра.", APP_NAME, MB_OK | MB_ICONINFORMATION);
        return;
    }
    bool ok = SetProcessAffinityMask(proc, systemMask) != 0;
    CloseHandle(proc);
    if (!ok) {
        MessageBoxW(g_main, L"Windows не разрешила изменить affinity процесса.", APP_NAME, MB_OK | MB_ICONWARNING);
        return;
    }
    std::map<DWORD, AffinityChange>::iterator it = g_affinityChanges.find(pid);
    AffinityChange change;
    change.oldMask = (it != g_affinityChanges.end() && it->second.creationTime == creationTime) ? it->second.oldMask : oldMask;
    change.appliedMask = systemMask;
    change.creationTime = creationTime;
    g_affinityChanges[pid] = change;
    PersistRecoveryState();
    AppendEvent("affinity_change", pid, L"Процессу разрешены все доступные ядра");
    RefreshAll();
}

static void RunAdaptiveEngine() {
    if (!g_adaptiveEnabled || g_mode == MODE_MONITOR) {
        g_highLoadSamples = 0;
        g_lowLoadSamples = 0;
        RestoreAllPriorities(true);
        return;
    }
    double threshold = 88.0, restoreThreshold = 65.0;
    int required = 4, releaseRequired = 7;
    if (g_mode == MODE_GAME) {
        threshold = 92.0; restoreThreshold = 70.0; required = 5; releaseRequired = 8;
    } else if (g_mode == MODE_BROWSER) {
        threshold = 82.0; restoreThreshold = 58.0; required = 3; releaseRequired = 5;
    }
    double effectiveLoad = g_cpuTotalValid ? g_cpuTotal : -1.0;
    for (size_t i = 0; i < g_coreLoads.size(); ++i) if (g_coreLoads[i] > effectiveLoad) effectiveLoad = g_coreLoads[i];
    // On a 3 GB machine, keep a larger physical-memory reserve before changing scheduling priority.
    bool enoughMemory = g_memoryValid && g_memory.ullAvailPhys / (1024ULL * 1024ULL) > 512;

    HWND fg = GetForegroundWindow();
    DWORD fgPid = 0;
    if (fg) GetWindowThreadProcessId(fg, &fgPid);
    if (fgPid != g_candidateForegroundPid) {
        g_candidateForegroundPid = fgPid;
        g_highLoadSamples = 0;
        g_lowLoadSamples = 0;
    }

    DWORD targetPid = GetModeTargetPid();
    const ProcessInfo* targetInfo = NULL;
    for (size_t i = 0; i < g_processes.size(); ++i) {
        if (g_processes[i].pid == targetPid) { targetInfo = &g_processes[i]; break; }
    }

    if (effectiveLoad >= 0.0 && effectiveLoad >= threshold && enoughMemory) {
        ++g_highLoadSamples;
        g_lowLoadSamples = 0;
    } else if (effectiveLoad < restoreThreshold || !enoughMemory) {
        ++g_lowLoadSamples;
        g_highLoadSamples = 0;
    } else {
        g_highLoadSamples = 0;
        g_lowLoadSamples = 0;
    }

    bool boostedProcessStillListed = false;
    if (g_autoBoostPid) {
        for (size_t i = 0; i < g_processes.size(); ++i) {
            if (g_processes[i].pid == g_autoBoostPid) { boostedProcessStillListed = true; break; }
        }
    }
    if (g_autoBoostPid && (g_autoBoostOwnerPid != fgPid || g_lowLoadSamples >= releaseRequired ||
                           !enoughMemory || !boostedProcessStillListed)) {
        DWORD previousBoostPid = g_autoBoostPid;
        RestorePriority(previousBoostPid);
        if (g_autoBoostOwnerPid != fgPid) g_highLoadSamples = 0;
    }

    std::map<DWORD, PriorityChange>::const_iterator targetChange = g_priorityChanges.find(targetPid);
    bool hasManualPriorityChange = targetChange != g_priorityChanges.end() && !targetChange->second.automatic;
    if (g_highLoadSamples >= required && fgPid && fgPid != GetCurrentProcessId() && fgPid > 4 &&
        targetPid && targetPid != GetCurrentProcessId() && targetPid > 4 && targetInfo &&
        targetInfo->cpuValid && targetInfo->cpu >= 3.0 && !IsProtectedProcessName(targetInfo->name) &&
        !hasManualPriorityChange && g_autoBoostPid == 0 &&
        R530Metrics::ShouldBoost(effectiveLoad, threshold, enoughMemory, g_highLoadSamples, required,
                                 fgPid != 0, targetPid != 0, targetInfo ? targetInfo->cpu : -1.0,
                                 g_mode == MODE_BROWSER ? 10.0 : 8.0,
                                 targetInfo ? IsProtectedProcessName(targetInfo->name) : true,
                                 hasManualPriorityChange, g_autoBoostPid != 0)) {
        if (ChangePriority(targetPid, ABOVE_NORMAL_PRIORITY_CLASS, true)) {
            g_autoBoostPid = targetPid;
            g_autoBoostOwnerPid = fgPid;
        }
        g_highLoadSamples = 0;
    }
}

static void WriteLog() {
    ULONGLONG now = GetTickCount64();
    if (now - g_lastLogTick < 5000) return;
    g_lastLogTick = now;
    SYSTEMTIME st;
    GetLocalTime(&st);
    char timebuf[64];
    std::sprintf(timebuf, "%04u-%02u-%02u %02u:%02u:%02u", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    double avail = g_memoryValid ? (double)g_memory.ullAvailPhys / (1024.0 * 1024.0) : 0.0;
    std::ostringstream s;
    s << timebuf << ",";
    if (g_cpuTotalValid) s << std::fixed << std::setprecision(1) << g_cpuTotal;
    s << ",";
    if (g_coreLoads.size() > 0 && g_coreLoads[0] >= 0) s << g_coreLoads[0];
    s << ",";
    if (g_coreLoads.size() > 1 && g_coreLoads[1] >= 0) s << g_coreLoads[1];
    double commitUsedMb = g_memoryValid && g_memory.ullTotalPageFile >= g_memory.ullAvailPageFile
        ? (double)(g_memory.ullTotalPageFile - g_memory.ullAvailPageFile) / (1024.0 * 1024.0) : 0.0;
    double commitLimitMb = g_memoryValid ? (double)g_memory.ullTotalPageFile / (1024.0 * 1024.0) : 0.0;
    s << ",";
    if (g_memoryValid) s << avail;
    s << ",";
    if (g_memoryValid) s << g_commitPercent;
    s << ",";
    if (g_memoryValid) s << commitUsedMb;
    s << ",";
    if (g_memoryValid) s << commitLimitMb;
    s << ",";
    if (g_diskLatencyMs >= 0) s << g_diskLatencyMs;
    s << ",";
    if (g_diskQueue >= 0) s << g_diskQueue;
    s << ",";
    if (g_pagesInput >= 0) s << g_pagesInput;
    s << ",";
    if (g_dpcTime >= 0) s << g_dpcTime;
    s << ",";
    if (g_interruptTime >= 0) s << g_interruptTime;
    s << ",";
    if (g_frequencyValid) s << g_currentMHz;
    s << ",";
    if (g_frequencyValid) s << g_maxMHz;
    s << ",";
    if (g_frequencyValid && g_thermalLimitMHz) s << g_thermalLimitMHz;
    s << "," << g_hungWindows << ",";
    if (g_sensorLockInitialized) EnterCriticalSection(&g_sensorLock);
    if (g_nvGpuLoadValid) s << g_nvGpuLoad;
    s << ",";
    if (g_nvGpuTempValid) s << g_nvGpuTempC;
    s << ",";
    if (g_acpiThermalValid) s << g_acpiThermalC;
    if (g_sensorLockInitialized) LeaveCriticalSection(&g_sensorLock);
    bool smartWarningSnapshot = false;
    if (g_smartLockInitialized) EnterCriticalSection(&g_smartLock);
    smartWarningSnapshot = g_smartWarning;
    if (g_smartLockInitialized) LeaveCriticalSection(&g_smartLock);
    s << "," << (smartWarningSnapshot ? 1 : 0);
    s << ","; if (g_cpuMinPower.acValid) s << g_cpuMinPower.ac;
    s << ","; if (g_cpuMaxPower.acValid) s << g_cpuMaxPower.ac;
    s << ","; if (g_cpuMinPower.dcValid) s << g_cpuMinPower.dc;
    s << ","; if (g_cpuMaxPower.dcValid) s << g_cpuMaxPower.dc;
    s << ","; if (g_coolingPower.acValid) s << g_coolingPower.ac;
    s << ","; if (g_coolingPower.dcValid) s << g_coolingPower.dc;
    s << "\r\n";
    AppendUtf8(g_logFile, s.str());

    std::ostringstream processRows;
    size_t maxRows = g_processes.size() < 12 ? g_processes.size() : 12;
    for (size_t i = 0; i < maxRows; ++i) {
        const ProcessInfo& p = g_processes[i];
        std::string name = CsvEscape(WideToUtf8(p.name));
        std::wstring affinity;
        for (unsigned int bit = 0; bit < sizeof(DWORD_PTR) * 8; ++bit) {
            if (p.affinityMask & ((DWORD_PTR)1 << bit)) {
                if (!affinity.empty()) affinity += L";";
                affinity += Number((double)bit, 0);
            }
        }
        processRows << timebuf << "," << p.pid << "," << name << ",";
        if (p.cpuValid) processRows << std::fixed << std::setprecision(1) << p.cpu;
        processRows << ",";
        if (p.memoryValid) processRows << ((double)p.workingSet / (1024.0 * 1024.0));
        processRows << ",";
        if (p.memoryValid) processRows << ((double)p.privateBytes / (1024.0 * 1024.0));
        processRows << "," << p.threadCount << ",";
        if (p.priorityValid) processRows << WideToUtf8(PriorityName(p.priority));
        processRows << "," << CsvEscape(WideToUtf8(affinity)) << ",";
        if (p.ioValid) processRows << p.readMBps;
        processRows << ",";
        if (p.ioValid) processRows << p.writeMBps;
        processRows << "\r\n";
    }
    if (!processRows.str().empty()) AppendUtf8(g_processLogFile, processRows.str());

    if (!g_topThreads.empty()) {
        std::ostringstream threadRows;
        for (size_t i = 0; i < g_topThreads.size(); ++i) {
            threadRows << timebuf << "," << g_threadOwnerPid << "," << (int)g_mode << ","
                       << g_topThreads[i].tid << "," << std::fixed << std::setprecision(1)
                       << g_topThreads[i].cpu << "\r\n";
        }
        AppendUtf8(g_threadLogFile, threadRows.str());
    }
}

static void UpdateDiagnostics() {
    std::vector<std::wstring> notes;
    double avail = g_memoryValid ? (double)g_memory.ullAvailPhys / (1024.0 * 1024.0) : -1.0;
    if (g_cpuTotal >= 90.0) notes.push_back(L"Высокая общая загрузка CPU");
    double maxCore = -1.0;
    for (size_t i = 0; i < g_coreLoads.size(); ++i) if (g_coreLoads[i] > maxCore) maxCore = g_coreLoads[i];
    if (maxCore >= 85.0) notes.push_back(L"Одно или несколько ядер близки к пределу; возможное ограничение главного потока или CPU-насыщение");
    if (g_memoryValid && avail < 300.0) notes.push_back(L"Мало свободной физической памяти");
    if (g_diskLatencyMs > 50.0) notes.push_back(L"Высокая задержка дисковых операций");
    if (g_diskQueue > 1.5) notes.push_back(L"Очередь диска повышена");
    if (g_memoryValid && g_pagesInput > 20.0 && avail < 700.0) notes.push_back(L"Есть активное чтение страниц с диска после hard page faults (не обязательно из pagefile)");
    if (((g_cpuTotalValid && g_cpuTotal > 75.0) || maxCore > 75.0) && g_frequencyValid && g_thermalLimitMHz && (double)g_thermalLimitMHz < (double)g_maxMHz * 0.90)
        notes.push_back(L"Windows сообщает о снижении теплового предела частоты CPU; проверь охлаждение и вентиляцию");
    else if (((g_cpuTotalValid && g_cpuTotal > 75.0) || maxCore > 75.0) && g_frequencyValid && g_currentMHz && g_maxMHz && (double)g_currentMHz < (double)g_maxMHz * 0.70)
        notes.push_back(L"Частота CPU заметно ниже максимальной; проверь охлаждение и схему питания (само по себе это не доказывает троттлинг)");
    if (g_memoryValid && g_commitPercent > 85.0) notes.push_back(L"Системный Commit близок к лимиту; возможна нехватка виртуальной памяти");
    if (g_dpcTime > 10.0 || g_interruptTime > 5.0) notes.push_back(L"Повышенная активность DPC/прерываний — проверь драйверы; запусти ETW-запись для сопоставления DPC/ISR с .sys");
    std::vector<R530SmartDisk> smartSnapshot;
    if (g_smartLockInitialized) EnterCriticalSection(&g_smartLock);
    smartSnapshot = g_smartDisks;
    if (g_smartLockInitialized) LeaveCriticalSection(&g_smartLock);
    for (size_t diskIndex = 0; diskIndex < smartSnapshot.size(); ++diskIndex) {
        const R530SmartDisk& disk = smartSnapshot[diskIndex];
        if (disk.failurePredicted || disk.thresholdFailure || disk.pending > 0 || disk.uncorrectable > 0 || disk.otherCriticalRawWarning)
            notes.push_back(L"SMART предупреждение для диска " + Number((double)disk.number, 0) + L" (" + disk.model + L"): проверь резервную копию");
    }
    if (g_sensorLockInitialized) EnterCriticalSection(&g_sensorLock);
    if (g_nvGpuTempValid && g_nvGpuTempC >= 85.0) notes.push_back(L"Высокая температура GPU NVIDIA по NVAPI");
    if (g_acpiThermalValid && g_acpiThermalC >= 85.0) notes.push_back(L"ACPI thermal zone сообщает высокую температуру; это не обязательно температура CPU");
    if (g_sensorLockInitialized) LeaveCriticalSection(&g_sensorLock);
    HWND fgWindow = GetForegroundWindow();
    DWORD fgPid = 0;
    if (fgWindow) GetWindowThreadProcessId(fgWindow, &fgPid);
    if (fgPid && g_systemAffinityMask) {
        for (size_t i = 0; i < g_processes.size(); ++i) {
            if (g_processes[i].pid == fgPid && g_processes[i].affinityMask && g_processes[i].affinityMask != g_systemAffinityMask) {
                notes.push_back(L"Активное приложение ограничено маской CPU affinity; проверь, не закреплено ли оно за одним ядром");
                break;
            }
        }
    }
    if (g_hungWindows) notes.push_back(L"Обнаружены окна, временно не отвечающие на сообщения Windows");
    if (!g_unresolvedRecoveryRows.empty())
        notes.push_back(L"Есть записи восстановления из предыдущей сессии: " + Number((double)g_unresolvedRecoveryRows.size(), 0) + L"; R530 повторит попытку при откате/следующем запуске");

    std::wstring modeSummary;
    if (!g_topThreads.empty()) {
        modeSummary = L"Потоки активного процесса PID " + Number((double)g_threadOwnerPid, 0) + L": ";
        for (size_t i = 0; i < g_topThreads.size(); ++i) {
            if (i) modeSummary += L" | ";
            modeSummary += L"TID " + Number((double)g_topThreads[i].tid, 0) + L" " + Number(g_topThreads[i].cpu, 1) + L"%";
        }
    }
    if (g_mode == MODE_BROWSER) {
        unsigned browserCount = 0;
        double browserCpu = 0.0, browserPrivateMb = 0.0, browserWorkingSetMb = 0.0;
        HWND browserWindow = GetForegroundWindow();
        DWORD browserPid = 0;
        if (browserWindow) GetWindowThreadProcessId(browserWindow, &browserPid);
        const ProcessInfo* browserForeground = FindProcessInfo(browserPid);
        DWORD browserFamilyRoot = browserForeground && IsBrowserProcessName(browserForeground->name)
            ? GetBrowserFamilyRoot(browserPid, browserForeground->name) : 0;
        for (size_t i = 0; i < g_processes.size(); ++i) {
            const ProcessInfo& p = g_processes[i];
            if (!browserForeground || !browserFamilyRoot ||
                !SameProcessImageName(p.name, browserForeground->name) ||
                !IsProcessDescendantOrSelf(p.pid, browserFamilyRoot)) continue;
            ++browserCount;
            if (p.cpuValid) browserCpu += p.cpu;
            if (p.memoryValid) {
                browserPrivateMb += (double)p.privateBytes / (1024.0 * 1024.0);
                browserWorkingSetMb += (double)p.workingSet / (1024.0 * 1024.0);
            }
        }
        if (browserCount) {
            if (!modeSummary.empty()) modeSummary += L"\r\n";
            modeSummary += L"Browser Guard: процессов " + Number((double)browserCount, 0) +
                L" | CPU группы " + Number(browserCpu, 1) + L"% одного ядра | Private " +
                Number(browserPrivateMb, 0) + L" MB | Working Set " + Number(browserWorkingSetMb, 0) + L" MB";
        } else {
            if (!modeSummary.empty()) modeSummary += L"\r\n";
            modeSummary += L"Browser Guard: известные браузерные процессы не обнаружены; неизвестный браузер может не входить в список распознавания.";
        }
    } else if (g_mode == MODE_GAME) {
        HWND activeWindow = GetForegroundWindow();
        DWORD activePid = 0;
        if (activeWindow) GetWindowThreadProcessId(activeWindow, &activePid);
        for (size_t i = 0; i < g_processes.size(); ++i) {
            const ProcessInfo& p = g_processes[i];
            if (p.pid != activePid) continue;
            std::wstring activeCpuText = p.cpuValid ? Number(p.cpu, 1) + L"%" : std::wstring(L"--");
            if (!modeSummary.empty()) modeSummary += L"\r\n";
            modeSummary += L"Game Guard (активный процесс): " + p.name + L" | CPU* " +
                activeCpuText + L" | Потоки " + Number((double)p.threadCount, 0) + L" | Affinity ";
            if (!p.affinityValid || !p.affinityMask) modeSummary += L"--";
            else {
                bool first = true;
                for (unsigned int bit = 0; bit < sizeof(DWORD_PTR) * 8; ++bit) {
                    if (p.affinityMask & ((DWORD_PTR)1 << bit)) {
                        if (!first) modeSummary += L",";
                        modeSummary += Number((double)bit, 0);
                        first = false;
                    }
                }
            }
            break;
        }
        if (modeSummary.empty()) modeSummary = L"Game Guard: метрики активного процесса пока недоступны.";
    }

    if (notes.empty()) g_diagnostic = L"Явного узкого места по текущим показателям не обнаружено. Продолжай наблюдение во время фриза.";
    else {
        g_diagnostic.clear();
        for (size_t i = 0; i < notes.size(); ++i) {
            if (i) g_diagnostic += L"\r\n";
            g_diagnostic += L"• " + notes[i];
        }
    }
    if (!modeSummary.empty()) {
        if (!g_diagnostic.empty()) g_diagnostic += L"\r\n";
        g_diagnostic += modeSummary;
    }
    std::wstring sensorStatusSnapshot;
    if (g_sensorLockInitialized) EnterCriticalSection(&g_sensorLock);
    sensorStatusSnapshot = g_sensorStatus;
    if (g_sensorLockInitialized) LeaveCriticalSection(&g_sensorLock);
    if (!sensorStatusSnapshot.empty()) {
        if (!g_diagnostic.empty()) g_diagnostic += L"\r\n";
        g_diagnostic += L"Датчики: " + sensorStatusSnapshot;
    }
    if (!g_powerDetails.empty()) {
        if (!g_diagnostic.empty()) g_diagnostic += L"\r\n";
        g_diagnostic += L"План питания (только чтение): " + g_powerPlanName + L"; " + g_powerDetails;
    }
}

static void UpdateLabels() {
    std::wstring cpu = g_cpuTotalValid ? L"CPU общая: " + Number(g_cpuTotal, 0) + L"%" : L"CPU общая: --";
    SetWindowTextW(g_cpuLabel, cpu.c_str());

    double availMb = g_memoryValid ? (double)g_memory.ullAvailPhys / (1024.0 * 1024.0) : 0.0;
    double totalMb = g_memoryValid ? (double)g_memory.ullTotalPhys / (1024.0 * 1024.0) : 0.0;
    std::wstring ram;
    if (g_memoryValid) ram = L"RAM: " + Number(availMb, 0) + L"/" + Number(totalMb, 0) + L" MB | Commit " + Number(g_commitPercent, 0) + L"%";
    else ram = L"RAM: счётчики недоступны";
    SetWindowTextW(g_ramLabel, ram.c_str());

    std::wstring disk;
    if (g_diskLatencyMs >= 0 && g_diskQueue >= 0)
        disk = L"Диск: " + Number(g_diskLatencyMs, 1) + L" ms | очередь " + Number(g_diskQueue, 1);
    else disk = L"Диск: счётчики недоступны";
    SetWindowTextW(g_diskLabel, disk.c_str());

    std::wstring freq;
    if (g_frequencyValid && g_currentMHz && g_maxMHz)
        freq = L"CPU: " + Number(g_currentMHz, 0) + L"/" + Number(g_maxMHz, 0) + L" MHz";
    else freq = L"Частота CPU: недоступна";
    SetWindowTextW(g_freqLabel, freq.c_str());

    std::wstring coreText = L"Ядра: ";
    if (g_coreLoads.empty()) coreText += L"счётчики недоступны";
    else {
        for (size_t i = 0; i < g_coreLoads.size(); ++i) {
            if (i) coreText += L" | ";
            coreText += L"C" + Number((double)i, 0) + L" ";
            coreText += g_coreLoads[i] >= 0 ? Number(g_coreLoads[i], 0) + L"%" : L"--";
        }
    }
    SetWindowTextW(g_coreLabel, coreText.c_str());

    bool acpiValid = false, nvLoadValid = false, nvTempValid = false, nvAvailable = false;
    double acpiTemp = 0.0, nvLoad = 0.0, nvTemp = 0.0;
    unsigned acpiZones = 0;
    if (g_sensorLockInitialized) EnterCriticalSection(&g_sensorLock);
    acpiValid = g_acpiThermalValid; acpiTemp = g_acpiThermalC; acpiZones = g_acpiThermalZones;
    nvAvailable = g_nvApiAvailable; nvLoadValid = g_nvGpuLoadValid; nvLoad = g_nvGpuLoad;
    nvTempValid = g_nvGpuTempValid; nvTemp = g_nvGpuTempC;
    if (g_sensorLockInitialized) LeaveCriticalSection(&g_sensorLock);
    std::wstring gpu = L"GPU: " + g_gpuName + L" | load ";
    gpu += nvLoadValid ? Number(nvLoad, 0) + L"%" : L"--";
    gpu += L" | temp ";
    gpu += nvTempValid ? Number(nvTemp, 0) + L" C" : L"--";
    gpu += nvAvailable ? L" (NVAPI)" : L" (NVAPI недоступен)";
    gpu += L" | ACPI zone max ";
    gpu += acpiValid ? Number(acpiTemp, 1) + L" C (" + Number((double)acpiZones, 0) + L" зон)" : L"--";
    if (g_thermalLimitMHz) gpu += L" | thermal limit CPU: " + Number((double)g_thermalLimitMHz, 0) + L" MHz";
    gpu += L" | план питания: " + g_powerPlanName;
    SetWindowTextW(g_gpuLabel, gpu.c_str());
    std::wstring storage;
    if (g_smartLockInitialized) EnterCriticalSection(&g_smartLock);
    storage = g_smartSummary;
    if (!g_smartDisks.empty()) storage += L" | " + g_smartDisks[0].health;
    if (g_smartLockInitialized) LeaveCriticalSection(&g_smartLock);
    if (storage.size() > 300) storage = storage.substr(0, 297) + L"...";
    SetWindowTextW(g_storageLabel, storage.c_str());
    SetWindowTextW(g_diagLabel, g_diagnostic.c_str());
    (void)acpiValid; (void)acpiTemp; (void)acpiZones;

    std::wstring status = L"CPU* = % одного ядра; >100% = несколько ядер. | Режим: ";
    status += g_mode == MODE_MONITOR ? L"Мониторинг" : g_mode == MODE_BALANCED ? L"Balanced" : g_mode == MODE_GAME ? L"Игры" : L"Браузер";
    status += L" | Адаптивное управление: ";
    status += g_adaptiveEnabled ? L"включено" : L"выключено";
    status += L" | Зависшие окна: " + Number((double)g_hungWindows, 0);
    status += L" | CSV: %APPDATA%\\R530\\Logs\\system-log-v3.csv";
    SetWindowTextW(g_statusLabel, status.c_str());
}

static void RefreshAll() {
    g_cpuTotal = ReadSystemCpu();
    ReadMemory();
    ReadPerformanceCounters();
    ReadCpuFrequency();
    static DWORD powerPlanTick = 0;
    DWORD powerNow = GetTickCount();
    if (powerPlanTick == 0 || powerNow - powerPlanTick >= 15000) { ReadActivePowerPlan(); powerPlanTick = powerNow; }
    static DWORD hungTick = 0;
    DWORD now = GetTickCount();
    if (hungTick == 0 || now - hungTick >= 5000) { ReadHungWindows(); hungTick = now; }
    g_processes = ReadProcesses();
    ReadTopThreadsForProcess(GetModeTargetPid());
    RunAdaptiveEngine();
    UpdateDiagnostics();
    UpdateLabels();
    PopulateProcessList();
    WriteLog();
}

static HWND MakeControl(DWORD ex, const wchar_t* cls, const wchar_t* text, DWORD style, int id, HWND parent) {
    HWND h = CreateWindowExW(ex, cls, text, style, 0, 0, 10, 10, parent, (HMENU)(INT_PTR)id, GetModuleHandleW(NULL), NULL);
    if (h && g_font) SendMessageW(h, WM_SETFONT, (WPARAM)g_font, TRUE);
    return h;
}

static void LayoutControls(HWND hwnd, int width, int height) {
    const int margin = 14;
    int gap = 10;
    int cardW = (width - margin * 2 - gap * 3) / 4;
    int cardY = 44;
    int cardH = 54;
    MoveWindow(g_titleLabel, margin, 10, width - margin * 2, 28, TRUE);
    MoveWindow(g_cpuLabel, margin, cardY, cardW, cardH, TRUE);
    MoveWindow(g_ramLabel, margin + (cardW+gap), cardY, cardW, cardH, TRUE);
    MoveWindow(g_diskLabel, margin + 2*(cardW+gap), cardY, cardW, cardH, TRUE);
    MoveWindow(g_freqLabel, margin + 3*(cardW+gap), cardY, cardW, cardH, TRUE);
    MoveWindow(g_coreLabel, margin, 105, width - margin*2, 22, TRUE);
    MoveWindow(g_gpuLabel, margin, 128, width - margin*2, 22, TRUE);
    MoveWindow(g_storageLabel, margin, 150, width - margin*2, 22, TRUE);

    int y1 = 178;
    int x = margin;
    MoveWindow(g_modeCombo, x, y1, 150, 260, TRUE); x += 160;
    MoveWindow(g_adaptiveButton, x, y1, 170, 27, TRUE); x += 180;
    MoveWindow(GetDlgItem(hwnd, IDC_REFRESH), x, y1, 82, 27, TRUE); x += 90;
    MoveWindow(GetDlgItem(hwnd, IDC_PRIORITY_LOW), x, y1, 88, 27, TRUE); x += 96;
    MoveWindow(GetDlgItem(hwnd, IDC_PRIORITY_NORMAL), x, y1, 78, 27, TRUE); x += 86;
    MoveWindow(GetDlgItem(hwnd, IDC_PRIORITY_HIGH), x, y1, 68, 27, TRUE); x += 76;
    MoveWindow(GetDlgItem(hwnd, IDC_ALL_CORES), x, y1, 82, 27, TRUE); x += 90;
    MoveWindow(GetDlgItem(hwnd, IDC_RESTORE), x, y1, 82, 27, TRUE);

    int y2 = 211;
    MoveWindow(GetDlgItem(hwnd, IDC_POWER_BALANCED), margin, y2, 190, 27, TRUE);
    MoveWindow(GetDlgItem(hwnd, IDC_ETW_CAPTURE), margin + 200, y2, 200, 27, TRUE);
    MoveWindow(g_processList, margin, 246, width - margin*2, height - 246 - 160, TRUE);
    MoveWindow(g_diagLabel, margin, height - 150, width - margin*2, 92, TRUE);
    MoveWindow(g_statusLabel, margin, height - 50, width - margin*2 - 115, 36, TRUE);
    MoveWindow(GetDlgItem(hwnd, IDC_LOGS), width - margin - 105, height - 53, 105, 28, TRUE);
}

static void SetAdaptiveButtonText() {
    if (!g_adaptiveButton) return;
    SetWindowTextW(g_adaptiveButton, g_adaptiveEnabled ? L"Адаптивное управление: ВКЛ" : L"Адаптивное управление: ВЫКЛ");
}

static void ApplySelectedPriority(DWORD target) {
    DWORD pid = GetSelectedPid();
    if (!pid) {
        MessageBoxW(g_main, L"Сначала выбери процесс в таблице.", APP_NAME, MB_OK | MB_ICONINFORMATION);
        return;
    }
    for (size_t i = 0; i < g_processes.size(); ++i) {
        if (g_processes[i].pid == pid && IsProtectedProcessName(g_processes[i].name)) {
            MessageBoxW(g_main, L"Этот системный процесс исключён из ручного управления приоритетом.", APP_NAME, MB_OK | MB_ICONWARNING);
            return;
        }
    }
    if (ChangePriority(pid, target, false)) {
        g_priorityChanges[pid].automatic = false;
        if (g_autoBoostPid == pid) {
            g_autoBoostPid = 0;
            g_autoBoostOwnerPid = 0;
        }
        g_diagnostic = L"Приоритет изменён. Исходное значение сохранено для отката.";
    } else {
        MessageBoxW(g_main, L"Не удалось изменить приоритет. Возможно, нет прав или процесс защищён Windows.", APP_NAME, MB_OK | MB_ICONWARNING);
    }
    RefreshAll();
}

static void OnCommand(HWND hwnd, int id, int code) {
    if (id == IDC_MODE && code == CBN_SELCHANGE) {
        int sel = (int)SendMessageW(g_modeCombo, CB_GETCURSEL, 0, 0);
        if (sel < 0 || sel > 3) sel = 0;
        WorkMode nextMode = (WorkMode)sel;
        if (nextMode != g_mode) {
            // Never carry an automatic boost from Browser/Game/Balanced into another mode.
            RestoreAllPriorities(true);
        }
        g_mode = nextMode;
        g_highLoadSamples = 0;
        g_lowLoadSamples = 0;
        if (g_mode == MODE_MONITOR) {
            g_adaptiveEnabled = false;
            RestoreAllPriorities(true);
        }
        SetAdaptiveButtonText();
        SaveSettings();
        RefreshAll();
    } else if (id == IDC_ADAPTIVE) {
        g_adaptiveEnabled = !g_adaptiveEnabled;
        if (g_adaptiveEnabled && g_mode == MODE_MONITOR) {
            g_mode = MODE_BALANCED;
            SendMessageW(g_modeCombo, CB_SETCURSEL, MODE_BALANCED, 0);
        }
        if (!g_adaptiveEnabled) RestoreAllPriorities(true);
        SetAdaptiveButtonText();
        SaveSettings();
        RefreshAll();
    } else if (id == IDC_REFRESH) {
        RefreshAll();
    } else if (id == IDC_PRIORITY_LOW) {
        ApplySelectedPriority(BELOW_NORMAL_PRIORITY_CLASS);
    } else if (id == IDC_PRIORITY_NORMAL) {
        ApplySelectedPriority(NORMAL_PRIORITY_CLASS);
    } else if (id == IDC_PRIORITY_HIGH) {
        ApplySelectedPriority(ABOVE_NORMAL_PRIORITY_CLASS);
    } else if (id == IDC_ALL_CORES) {
        SetSelectedAllCores();
    } else if (id == IDC_RESTORE) {
        RestoreAllPriorities(false);
        RestoreAllAffinities();
        PersistRecoveryState();
        RecoverPreviousSession(); // Retry entries retained after a previous access-denied result.
        RestoreAllPriorities(false); // Synchronize in-memory state with anything recovered above.
        RestoreAllAffinities();
        RefreshAll();
        MessageBoxW(hwnd, L"Сохранённые приоритеты и маски CPU восстановлены, если процессы ещё запущены и значения не были изменены извне.", APP_NAME, MB_OK | MB_ICONINFORMATION);
    } else if (id == IDC_ETW_CAPTURE) {
        StartOrStopEtwCapture();
    } else if (id == IDC_POWER_BALANCED) {
        int answer = MessageBoxW(hwnd, L"Переключить Windows на стандартный сбалансированный план питания? Это не разгоняет CPU и обычно является безопасной отправной точкой. Изменение можно отменить в настройках электропитания Windows.", APP_NAME, MB_YESNO | MB_ICONQUESTION);
        if (answer == IDYES) {
            if (!SetBalancedPowerPlan()) MessageBoxW(hwnd, L"Windows не разрешила сменить план питания. Возможно, политика системы запрещает изменение.", APP_NAME, MB_OK | MB_ICONWARNING);
            RefreshAll();
        }
    } else if (id == IDC_LOGS) {
        ShellExecuteW(hwnd, L"open", g_logDir.c_str(), NULL, NULL, SW_SHOWNORMAL);
    }
}

static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_CREATE: {
        g_font = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
        g_titleFont = CreateFontW(21, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                                  CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
        g_titleLabel = MakeControl(0, L"STATIC", L"R530 System Intelligence 0.4.0-alpha  |  Windows 7 x86 Diagnostics", WS_CHILD | WS_VISIBLE, IDC_TITLE, hwnd);
        if (g_titleLabel && g_titleFont) SendMessageW(g_titleLabel, WM_SETFONT, (WPARAM)g_titleFont, TRUE);
        g_cpuLabel = MakeControl(WS_EX_CLIENTEDGE, L"STATIC", L"CPU: --", WS_CHILD | WS_VISIBLE | SS_CENTER | SS_CENTERIMAGE, IDC_CPU, hwnd);
        g_ramLabel = MakeControl(WS_EX_CLIENTEDGE, L"STATIC", L"RAM: --", WS_CHILD | WS_VISIBLE | SS_CENTER | SS_CENTERIMAGE, IDC_RAM, hwnd);
        g_diskLabel = MakeControl(WS_EX_CLIENTEDGE, L"STATIC", L"Диск: --", WS_CHILD | WS_VISIBLE | SS_CENTER | SS_CENTERIMAGE, IDC_DISK, hwnd);
        g_freqLabel = MakeControl(WS_EX_CLIENTEDGE, L"STATIC", L"Частота CPU: --", WS_CHILD | WS_VISIBLE | SS_CENTER | SS_CENTERIMAGE, IDC_FREQ, hwnd);
        g_coreLabel = MakeControl(0, L"STATIC", L"Ядра: --", WS_CHILD | WS_VISIBLE, IDC_CORES, hwnd);
        g_gpuLabel = MakeControl(0, L"STATIC", L"GPU: --", WS_CHILD | WS_VISIBLE, IDC_GPU, hwnd);
        g_storageLabel = MakeControl(0, L"STATIC", L"SMART: ожидание опроса", WS_CHILD | WS_VISIBLE, IDC_DIAG + 10, hwnd);
        MakeControl(0, L"BUTTON", L"Сбалансированный план", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON, IDC_POWER_BALANCED, hwnd);
        MakeControl(0, L"BUTTON", L"ETW DPC/ISR: записать 30 сек", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON, IDC_ETW_CAPTURE, hwnd);
        g_modeCombo = MakeControl(0, WC_COMBOBOXW, L"", WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | WS_TABSTOP, IDC_MODE, hwnd);
        SendMessageW(g_modeCombo, CB_ADDSTRING, 0, (LPARAM)L"Мониторинг (авто выкл.)");
        SendMessageW(g_modeCombo, CB_ADDSTRING, 0, (LPARAM)L"Balanced");
        SendMessageW(g_modeCombo, CB_ADDSTRING, 0, (LPARAM)L"Игры");
        SendMessageW(g_modeCombo, CB_ADDSTRING, 0, (LPARAM)L"Браузер");
        SendMessageW(g_modeCombo, CB_SETCURSEL, (WPARAM)g_mode, 0);
        g_adaptiveButton = MakeControl(0, L"BUTTON", L"Адаптивное управление: ВЫКЛ", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON, IDC_ADAPTIVE, hwnd);
        MakeControl(0, L"BUTTON", L"Обновить", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON, IDC_REFRESH, hwnd);
        MakeControl(0, L"BUTTON", L"Приоритет ниже", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON, IDC_PRIORITY_LOW, hwnd);
        MakeControl(0, L"BUTTON", L"Обычный", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON, IDC_PRIORITY_NORMAL, hwnd);
        MakeControl(0, L"BUTTON", L"Выше", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON, IDC_PRIORITY_HIGH, hwnd);
        MakeControl(0, L"BUTTON", L"Все ядра", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON, IDC_ALL_CORES, hwnd);
        MakeControl(0, L"BUTTON", L"Откатить", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON, IDC_RESTORE, hwnd);
        MakeControl(0, L"BUTTON", L"Папка логов", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON, IDC_LOGS, hwnd);
        g_processList = MakeControl(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"", WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | WS_TABSTOP, IDC_PROCESS_LIST, hwnd);
        ListView_SetExtendedListViewStyle(g_processList, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER);
        const wchar_t* headers[] = { L"Процесс", L"PID", L"CPU*", L"RAM MB", L"Private MB", L"Потоки", L"Приоритет", L"Ядра", L"Чтение MB/s", L"Запись MB/s" };
        int widths[] = { 185, 48, 58, 65, 75, 55, 75, 48, 78, 78 };
        for (int i = 0; i < 10; ++i) {
            LVCOLUMNW col;
            ZeroMemory(&col, sizeof(col));
            col.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
            col.pszText = (LPWSTR)headers[i]; col.cx = widths[i]; col.iSubItem = i;
            ListView_InsertColumn(g_processList, i, &col);
        }
        g_diagLabel = MakeControl(WS_EX_CLIENTEDGE, L"EDIT", L"Диагностика: --", WS_CHILD | WS_VISIBLE | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL, IDC_DIAG, hwnd);
        g_statusLabel = MakeControl(0, L"STATIC", L"Статус: запуск", WS_CHILD | WS_VISIBLE | SS_LEFT | SS_NOPREFIX, IDC_STATUS, hwnd);
        SetAdaptiveButtonText();
        RECT r; GetClientRect(hwnd, &r); LayoutControls(hwnd, r.right-r.left, r.bottom-r.top);
        SetTimer(hwnd, TIMER_ID, TIMER_INTERVAL_MS, NULL);
        RefreshAll();
        return 0;
    }
    case WM_SIZE:
        LayoutControls(hwnd, LOWORD(lParam), HIWORD(lParam));
        return 0;
    case WM_COMMAND:
        OnCommand(hwnd, LOWORD(wParam), HIWORD(wParam));
        return 0;
    case WM_TIMER:
        if (wParam == TIMER_ID) RefreshAll();
        return 0;
    case WM_R530_ETW_DONE:
        if (wParam == 2) {
            SetWindowTextW(GetDlgItem(hwnd, IDC_ETW_CAPTURE), L"Остановить ETW");
            SetWindowTextW(g_statusLabel, g_etwStatus);
            return 0;
        }
        if (g_etwThread && WaitForSingleObject(g_etwThread, INFINITE) == WAIT_OBJECT_0) {
            CloseHandle(g_etwThread);
            g_etwThread = NULL;
        }
        SetWindowTextW(GetDlgItem(hwnd, IDC_ETW_CAPTURE), L"ETW DPC/ISR: записать 30 сек");
        SetWindowTextW(g_statusLabel, g_etwStatus);
        return 0;
    case WM_GETMINMAXINFO: {
        MINMAXINFO* m = (MINMAXINFO*)lParam;
        m->ptMinTrackSize.x = 1080; m->ptMinTrackSize.y = 700;
        return 0;
    }
    case WM_DESTROY: {
        KillTimer(hwnd, TIMER_ID);
        RestoreAllPriorities(false);
        RestoreAllAffinities();
        PersistRecoveryState();
        SaveSettings();
        g_perf.Close();
        if (g_smartStopEvent) SetEvent(g_smartStopEvent);
        bool smartStopped = !g_smartThread || WaitForSingleObject(g_smartThread, 5000) == WAIT_OBJECT_0;
        if (smartStopped && g_smartThread) { CloseHandle(g_smartThread); g_smartThread = NULL; }
        if (smartStopped && g_smartStopEvent) { CloseHandle(g_smartStopEvent); g_smartStopEvent = NULL; }
        if (smartStopped && g_smartLockInitialized) { DeleteCriticalSection(&g_smartLock); g_smartLockInitialized = false; }
        if (g_sensorStopEvent) SetEvent(g_sensorStopEvent);
        bool sensorStopped = !g_sensorThread || WaitForSingleObject(g_sensorThread, 5000) == WAIT_OBJECT_0;
        if (sensorStopped && g_sensorThread) { CloseHandle(g_sensorThread); g_sensorThread = NULL; }
        if (sensorStopped && g_sensorStopEvent) { CloseHandle(g_sensorStopEvent); g_sensorStopEvent = NULL; }
        if (g_etwCancelEvent) SetEvent(g_etwCancelEvent);
        // Do not terminate the process while the system-wide NT Kernel Logger may still be active.
        // The worker is cancellation-aware and the capture is capped at 30 seconds.
        bool etwStopped = !g_etwThread || WaitForSingleObject(g_etwThread, INFINITE) == WAIT_OBJECT_0;
        if (etwStopped && g_etwThread) { CloseHandle(g_etwThread); g_etwThread = NULL; }
        if (etwStopped && g_etwCancelEvent) { CloseHandle(g_etwCancelEvent); g_etwCancelEvent = NULL; }
        if (g_sensorLockInitialized && sensorStopped) {
            DeleteCriticalSection(&g_sensorLock);
            g_sensorLockInitialized = false;
        }
        if (g_titleFont) DeleteObject(g_titleFont);
        PostQuitMessage(0);
        return 0;
    }
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int showCmd) {
    SetLastError(ERROR_SUCCESS);
    g_singleInstanceMutex = CreateMutexW(NULL, FALSE, L"Local\\R530.SystemIntelligence.Singleton");
    if (!g_singleInstanceMutex) return 3;
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        MessageBoxW(NULL, L"R530 System Intelligence уже запущен. Используй открытое окно программы.", APP_NAME, MB_OK | MB_ICONINFORMATION);
        CloseHandle(g_singleInstanceMutex);
        g_singleInstanceMutex = NULL;
        return 0;
    }
    INITCOMMONCONTROLSEX icc;
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&icc);
    GetSystemInfo(&g_sysInfo);
    if (g_sysInfo.dwNumberOfProcessors == 0) g_sysInfo.dwNumberOfProcessors = 1;
    DWORD_PTR ownMask = 0, systemMask = 0;
    if (GetProcessAffinityMask(GetCurrentProcess(), &ownMask, &systemMask)) g_systemAffinityMask = systemMask;
    InitPaths();
    RecoverPreviousSession();
    LoadSettings();
    InitGpuName();
    g_perf.Init(g_sysInfo.dwNumberOfProcessors);

    WNDCLASSEXW wc;
    ZeroMemory(&wc, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = WndProc;
    wc.hInstance = instance;
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hIcon = LoadIcon(NULL, IDI_APPLICATION);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = L"R530SystemIntelligenceWindow";
    if (!RegisterClassExW(&wc)) {
        if (g_singleInstanceMutex) CloseHandle(g_singleInstanceMutex);
        return 1;
    }

    g_main = CreateWindowExW(0, wc.lpszClassName, APP_NAME, WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 1120, 800, NULL, NULL, instance, NULL);
    if (!g_main) {
        if (g_singleInstanceMutex) CloseHandle(g_singleInstanceMutex);
        return 2;
    }
    StartSmartWorker();
    StartSensorWorker();
    ShowWindow(g_main, showCmd);
    UpdateWindow(g_main);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    int result = (int)msg.wParam;
    if (g_singleInstanceMutex) CloseHandle(g_singleInstanceMutex);
    g_singleInstanceMutex = NULL;
    return result;
}
