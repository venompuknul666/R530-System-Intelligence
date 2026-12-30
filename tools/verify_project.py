#!/usr/bin/env python3
"""Static source/package checks for R530 System Intelligence. Not a Windows runtime test."""
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]


def fail(message: str) -> None:
    print("FAIL:", message)
    raise SystemExit(1)


def balanced_delimiters(code: str, label: str) -> None:
    pairs = {"}": "{", ")": "(", "]": "["}
    stack = []
    state = "code"
    escaped = False
    i = 0
    line = 1
    while i < len(code):
        ch = code[i]
        nxt = code[i + 1] if i + 1 < len(code) else ""
        if ch == "\n":
            line += 1
        if state == "line_comment":
            if ch == "\n":
                state = "code"
        elif state == "block_comment":
            if ch == "*" and nxt == "/":
                state = "code"
                i += 1
        elif state in ("string", "char"):
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif (state == "string" and ch == '"') or (state == "char" and ch == "'"):
                state = "code"
        else:
            if ch == "/" and nxt == "/":
                state = "line_comment"
                i += 1
            elif ch == "/" and nxt == "*":
                state = "block_comment"
                i += 1
            elif ch == '"':
                state = "string"
            elif ch == "'":
                state = "char"
            elif ch in "{([":
                stack.append((ch, line))
            elif ch in ")]}":
                if not stack or stack[-1][0] != pairs[ch]:
                    fail(f"{label}: unmatched {ch!r} at line {line}")
                stack.pop()
        i += 1
    if state == "block_comment":
        fail(f"{label}: unterminated block comment")
    if state in ("string", "char"):
        fail(f"{label}: unterminated string/character literal")
    if stack:
        fail(f"{label}: unclosed delimiter {stack[-1][0]!r} opened at line {stack[-1][1]}")


required_files = [
    "README-RU.md", "ARCHITECTURE-RU.md", "ИНСТРУКЦИЯ-ПО-ДИАГНОСТИКЕ.md",
    "CHANGELOG.md", "BUILD-STATUS.txt", "TEST-STATUS.txt", "build-win7-x86.bat",
    ".github/workflows/build-win7-x86.yml", "src/main.cpp", "src/metrics_core.h",
    "src/diagnostics_core.h", "tests/test_metrics_core.cpp", "tests/test_diagnostics_core.cpp",
    "tools/verify_project.py", "app.manifest", "app.rc",
]
for rel in required_files:
    if not (ROOT / rel).is_file():
        fail(f"missing project file: {rel}")

source = (ROOT / "src/main.cpp").read_text(encoding="utf-8")
helper = (ROOT / "src/diagnostics_core.h").read_text(encoding="utf-8")
tests = (ROOT / "tests/test_diagnostics_core.cpp").read_text(encoding="utf-8")
for rel, code in (("src/main.cpp", source), ("src/diagnostics_core.h", helper),
                  ("tests/test_diagnostics_core.cpp", tests)):
    balanced_delimiters(code, rel)

try:
    manifest_root = ET.parse(ROOT / "app.manifest").getroot()
except ET.ParseError as exc:
    fail(f"invalid app.manifest XML: {exc}")
if "assembly" not in manifest_root.tag:
    fail("app.manifest root is not an assembly")
identity = next((child for child in manifest_root if child.tag.endswith("assemblyIdentity")), None)
if identity is None or identity.attrib.get("version") != "0.4.0.0" or identity.attrib.get("processorArchitecture") != "x86":
    fail("manifest identity version/architecture must match 0.4.0 x86")
if "R530 System Intelligence 0.4.0-alpha" not in source:
    fail("source title version does not match 0.4.0-alpha")

checks = {
    "Windows 7 API target": r"_WIN32_WINNT\s+0x0601",
    "system CPU sampling": r"GetSystemTimes\(",
    "per-core PDH sampling": r"PdhAddEnglishCounterW",
    "one-core CPU normalization": r"R530Metrics::ProcessCpuPercent\(delta, elapsed\)",
    "thread CPU sampling": r"GetThreadTimes\(",
    "thread snapshot": r"CreateToolhelp32Snapshot\(TH32CS_SNAPTHREAD",
    "thread log": r"thread-log-v1\.csv",
    "SMART ATA IOCTL": r"R530_SMART_RCV_DRIVE_DATA",
    "SMART attribute and threshold page query": r"R530_SMART_READ_THRESHOLDS",
    "SMART page checksum": r"SmartChecksumValid",
    "SMART threshold analysis": r"AnalyzeAtaSmartPages",
    "SMART attributes CSV": r"smart-attributes-v1\.csv",
    "all parsed attributes exported": r"d\.smartAttributes\.size\(\)",
    "SMART prediction IOCTL": r"IOCTL_STORAGE_PREDICT_FAILURE",
    "multi-drive scan": r"diskNumber < 16",
    "SMART background worker": r"SmartWorkerProc",
    "SMART result synchronization": r"EnterCriticalSection\(&g_smartLock\)",
    "ACPI WMI temperature source": r"MSAcpi_ThermalZoneTemperature",
    "ACPI source correctly labeled": r"ACPI zone max",
    "NVIDIA runtime DLL probe": r"LoadLibraryW\(L\"nvapi\.dll\"\)",
    "NVIDIA initialize and unload": r"0xD22BDD7Eu",
    "NVIDIA utilization API identifier": r"0x60DED2EDu",
    "NVIDIA thermal API identifier": r"0xE3640A56u",
    "sensor worker": r"SensorWorkerProc",
    "ETW kernel logger": r"NT Kernel Logger",
    "ETW DPC flag": r"EVENT_TRACE_FLAG_DPC",
    "ETW interrupt flag": r"EVENT_TRACE_FLAG_INTERRUPT",
    "ETW trace consumer": r"ProcessTrace\(&trace, 1",
    "ETW PerfInfo provider": r"R530_PERF_INFO_GUID",
    "ETW DPC/ISR payload parser": r"EtwPerfInfoRoutineAddress",
    "ETW callback uses tested payload parser": r"EtwPerfInfoRoutineAddress\(opcode,",
    "ETW driver module mapping": r"EnumDeviceDrivers",
    "ETW driver base name": r"GetDeviceDriverBaseNameW",
    "ETW 30 second bounded capture": r"WaitForSingleObject\(g_etwCancelEvent, 30000\)",
    "ETW stop before process exit": r"WaitForSingleObject\(g_etwThread, INFINITE\)",
    "ETW stop retries by session handle": r"ControlTraceW\(session, NULL, stopProperties, EVENT_TRACE_CONTROL_STOP\)",
    "ETW stop fallback by session name": r"ControlTraceW\(0, loggerName\.c_str\(\), stopProperties, EVENT_TRACE_CONTROL_STOP\)",
    "ETW stop accepts already-stopped status": r"ERROR_WMI_INSTANCE_NOT_FOUND",
    "ETW stop retries are bounded": r"attempt < 6",
    "NVAPI unload required before initialization": r"!initialize \|\| !unload \|\| !enumerate",
    "low priority SMART worker": r"SmartWorkerProc\(void\*\).*?THREAD_PRIORITY_BELOW_NORMAL",
    "low priority sensor worker": r"SensorWorkerProc\(void\*\).*?THREAD_PRIORITY_BELOW_NORMAL",
    "browser family tree": r"IsProcessDescendantOrSelf",
    "active power scheme query": r"PowerGetActiveScheme\(NULL, &active\)",
    "CPU power minimum query": r"PowerReadACValueIndex",
    "CPU power maximum query": r"R530_PROCESSOR_THROTTLE_MAXIMUM",
    "AC/DC power values": r"PowerReadDCValueIndex",
    "system cooling policy query": r"R530_SYSTEM_COOLING_POLICY",
    "read-only CPU power profile": r"План питания \(только чтение\)",
    "safe balanced power scheme control": r"PowerSetActiveScheme\(NULL, &R530_POWER_BALANCED\)",
    "crash recovery ledger": r"pending-recovery\.csv",
    "single-instance guard": r"CreateMutexW\(",
    "no Realtime auto boost target": r"ABOVE_NORMAL_PRIORITY_CLASS",
    "3-second low-impact polling": r"TIMER_INTERVAL_MS\s*=\s*3000",
    "CSV rotation": r"maxLogBytes = 8ULL \* 1024ULL \* 1024ULL",
    "system CSV schema version bumped": r"system-log-v3\.csv",
}
for label, pattern in checks.items():
    if not re.search(pattern, source, re.DOTALL):
        fail(f"missing source feature: {label}")

for label, pattern in {
    "SMART threshold logic": r"threshold != 0 && current < threshold",
    "SMART zero normalized current treated as below threshold": r"current < threshold",
    "SMART vendor raw caveat in code": r"vendor-specific",
    "DPC opcode set": r"opcode == 66 \|\| opcode == 68 \|\| opcode == 69",
    "ISR opcode": r"opcode == 67",
    "module address bounds": r"address - base < imageSize",
    "invalid threshold page is rejected before use": r"SmartChecksumValid\(thresholdPage, 512\)",
    "ETW x86 payload length is checked": r"payloadLength < 12",
}.items():
    if not re.search(pattern, helper):
        fail(f"missing diagnostics helper: {label}")

if re.search(r"p\.cpu\s*=\s*\(double\)delta\s*\*\s*100\.0\s*/\s*\(\(double\)elapsed\s*\*\s*10000\.0\s*\*", source):
    fail("process CPU still appears normalized by total logical processor count")
if re.search(r"\bPowerWrite(?:AC|DC)ValueIndex\s*\(", source):
    fail("CPU min/max or cooling power settings must remain read-only")
if "processor_min_ac_percent" not in source or "g_cpuMinPower.ac" not in source:
    fail("system CSV does not export read-only power settings")

expected_headers = {
    "SYSTEM_CSV_HEADER": 27,
    "PROCESS_CSV_HEADER": 11,
    "THREAD_CSV_HEADER": 5,
    "SMART_CSV_HEADER": 12,
    "SMART_ATTRIBUTES_CSV_HEADER": 11,
}
for name, expected in expected_headers.items():
    match = re.search(rf'{name}\s*=\s*"([^"]+)"', source)
    if not match or len(match.group(1).split(",")) != expected:
        fail(f"{name} must contain exactly {expected} columns")
if "system-log-v2.csv" in source:
    fail("system CSV schema changed but still uses the v2 filename")
for field in ("processor_min_ac_percent", "processor_max_ac_percent", "processor_min_dc_percent",
              "processor_max_dc_percent", "cooling_ac_policy", "cooling_dc_policy"):
    if field not in source:
        fail(f"system CSV missing power profile field: {field}")

for required_text in (
    "0.4.0-alpha", "smart-attributes-v1.csv", "smart-log-v1.csv",
    "ACPI", "NVAPI", "ETW", "Windows 7 SP1", "Run as administrator",
):
    docs = "\n".join((ROOT / name).read_text(encoding="utf-8") for name in (
        "README-RU.md", "ARCHITECTURE-RU.md", "ИНСТРУКЦИЯ-ПО-ДИАГНОСТИКЕ.md", "CHANGELOG.md"))
    if required_text.lower() not in docs.lower():
        fail(f"documentation missing required topic/version phrase: {required_text}")

build_script = (ROOT / "build-win7-x86.bat").read_text(encoding="utf-8")
for fragment in ("-D_WIN32_WINNT=0x0601", "-municode", "-mwindows", "-static", "build\\app-res.o",
                 "i686-w64-mingw32-windres", "i686-w64-mingw32-objdump", "architecture: i386",
                 "-lole32", "-loleaut32"):
    if fragment not in build_script:
        fail(f"local build script missing required flag/input: {fragment}")
workflow_text = (ROOT / ".github/workflows/build-win7-x86.yml").read_text(encoding="utf-8")
for fragment in ("-D_WIN32_WINNT=0x0601", "-municode", "-mwindows", "-static", "build/app-res.o",
                 "tests/test_metrics_core.cpp", "tests/test_diagnostics_core.cpp", "i686-w64-mingw32-windres",
                 "i686-w64-mingw32-objdump", "architecture: i386", "-lole32", "-loleaut32",
                 "R530-System-Intelligence-Win7-x86.zip"):
    if fragment not in workflow_text:
        fail(f"GitHub workflow missing required flag/input: {fragment}")

print("PASS: delimiters and literals are balanced")
print("PASS: required project files exist")
print("PASS: app.manifest XML parses and declares x86 0.4.0.0")
for label in checks:
    print("PASS:", label)
for label in expected_headers:
    print("PASS:", label, "column count")
for label, pattern in {
    "SMART test covers threshold-unavailable path": r"withoutThresholds",
    "SMART test covers corrupt threshold checksum": r"badThresholds",
    "ETW tests cover DPC variants and ISR": r"EtwPerfInfoRoutineAddress\(66.*?EtwPerfInfoRoutineAddress\(68.*?EtwPerfInfoRoutineAddress\(69.*?EtwPerfInfoRoutineAddress\(67",
    "SMART tests cover zero normalized current": r"SmartThresholdFailed\(0, 20\)",
}.items():
    if not re.search(pattern, tests, re.DOTALL):
        fail(f"missing diagnostics unit-test coverage: {label}")

print("PASS: diagnostics helper invariants")
print("PASS: SMART/ETW edge-case unit-test coverage")
print("PASS: documentation covers the new 0.4.0 modules and limitations")
print("PASS: local and GitHub builds target Win7 x86 and link COM")
print("NOTE: these are static checks and portable helper tests only; Windows PE build and Win7 runtime tests must run on Windows/CI.")
