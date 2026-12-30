# Архитектура R530 System Intelligence 0.4.0-alpha

## Потоки выполнения

1. Win32 UI timer запускает основной сбор каждые 3 секунды: CPU, PDH, память, процессы, потоки, foreground-профили и диагностика.
2. Системное CPU время считывается через `GetSystemTimes`, отдельные ядра — через PDH. Память — через `GlobalMemoryStatusEx`.
3. SMART worker с низким приоритетом опрашивает `PhysicalDrive0`–`PhysicalDrive15` примерно раз в 30 секунд. Он получает storage failure prediction и ATA SMART pages, разбирает их в локальный снимок, пишет SMART CSV и только затем коротко заменяет опубликованный результат под `CRITICAL_SECTION`.
4. Sensor worker с низким приоритетом примерно раз в 15 секунд опрашивает WMI ACPI thermal zones и, при наличии NVIDIA GPU/драйвера, динамический NVAPI. COM/WMI создаётся и освобождается в том же worker-потоке. Для NVAPI каждый успешный `NvAPI_Initialize` компенсируется `NvAPI_Unload`.
5. ETW worker запускается пользователем по кнопке, создаёт ограниченную 30-секундную сессию `NT Kernel Logger`, останавливает её и читает ETL через `OpenTraceW`/`ProcessTrace`. При завершении приложения worker получает отмену, а UI дожидается, чтобы kernel logger был остановлен до выхода.
6. Основной UI читает опубликованные SMART/sensor snapshots под короткой блокировкой. CSV системных/процессных/потоковых показателей пишутся раз в 5 секунд. Обычная ротация — 8 МБ с одним предыдущим `.1` сегментом.

## CPU и процессы

`CPU*` процесса/потока нормирован на один логический процессор. 100% означает полное использование одного логического CPU; двухъядерный многопоточный процесс может показывать до 200%. Системный CPU отдельно нормирован на все логические процессоры.

Процессы собираются через Toolhelp, `GetProcessTimes`, `GetProcessMemoryInfo`, `GetProcessIoCounters` и `GetProcessAffinityMask`. Для активного приложения Toolhelp snapshot потоков и `GetThreadTimes` измеряют до пяти самых загруженных потоков. PID/TID связываются с временем создания, чтобы не смешивать разные экземпляры после повторного использования идентификатора.

## SMART parsing

`SMART_RCV_DRIVE_DATA` запрашивает 512-байтовые ATA SMART data/threshold pages. `src/diagnostics_core.h` проверяет 8-битную checksum, разбирает 30 слотов атрибутов, normalised current/worst, flags, 48-bit raw и threshold page. Логика не использует vendor-specific raw values как физические единицы. Распространённые ID 05/197/198 показываются отдельно; 10/184/187 и прочие из осторожного списка дают общий raw warning.

SMART является возможностью драйвера/контроллера, а не обязательной функцией каждого storage stack. Недоступность ATA IOCTL явно отделяется от успешного чтения. `IOCTL_STORAGE_PREDICT_FAILURE` остаётся независимым источником.

## Температуры и NVIDIA

WMI `MSAcpi_ThermalZoneTemperature` возвращает ACPI thermal zone readings в десятых долях Кельвина. Проект преобразует их в °C, но метка остаётся `ACPI zone max`: sensor-zone mapping к CPU package не гарантирован.

NVAPI загружается динамически из `nvapi.dll`, функции разрешаются через `nvapi_QueryInterface`. Если драйвер предоставляет необходимые интерфейсы, опрашиваются GPU dynamic P-states и thermal settings. Отсутствие DLL/функции/поддержки приводит к `--`. Версионная поддержка NVAPI зависит от драйвера и поколения GPU; Win7/GeForce 310M обязательно проверять на целевой машине.

## ETW DPC/ISR

Kernel logger включается с `EVENT_TRACE_FLAG_DPC | EVENT_TRACE_FLAG_INTERRUPT`, файл ограничен 32 МБ и временем записи 30 секунд. Consumer фильтрует PerfInfo provider, классифицирует DPC Opcode 66/68/69 и ISR Opcode 67. x86 routine address извлекается helper-функцией с проверкой длины payload. `EnumDeviceDrivers` + чтение PE `SizeOfImage` строят диапазоны загруженных kernel modules; routine address сопоставляется с `.sys` image. Неизвестные/недоступные пути остаются `Unknown_0x...`.

Ограничение: отчёт суммирует количество событий, а не точную длительность выполнения, stack traces, DPC latency distribution или конкретное устройство. Для глубокой атрибуции нужен отдельный xperf/WPA workflow. Kernel logger может требовать elevation и может быть занят другой трассировкой; R530 не завершает стороннюю сессию.

## Browser Guard

Browser family определяется по имени EXE и цепочке `PID/Parent PID`. В профиль попадают известные дочерние процессы активного browser root с тем же image name; выбирается наиболее загруженный доступный renderer-like process для thread sampling/Adaptive Engine. Это эвристика, а не знание активной вкладки: процессы могут быть разделены по site/process model, иметь другой EXE или жить вне доступной цепочки.

## Adaptive Engine и восстановление

Adaptive Engine выключен по умолчанию. При включении он подтверждает нагрузку несколькими циклами, проверяет нагрузку целевого процесса, free RAM и protected-process list. Приоритет повышается максимум до Above Normal, affinity автоматически не меняется. При смене режима/foreground/снижении нагрузки/недостатке памяти программа снимает своё повышение. Recovery ledger хранит PID, creation time, original/applied values и не перезаписывает изменение, которое уже изменил другой инструмент.

## Управление ресурсами

R530 не устанавливает service/kernel driver. Основной polling — UI process с интервалом 3 секунды; тяжёлые optional sources вынесены в отдельные worker threads. SMART и sensor workers имеют `THREAD_PRIORITY_BELOW_NORMAL`, чтобы уменьшить влияние на старый двухъядерный CPU. При закрытии workers получают stop event; ETW остановка ожидается до завершения процесса, чтобы не оставить system-wide kernel logger активным.

## Power plan detail readout

Активный power scheme читается через `PowerGetActiveScheme`. Для него `PowerReadACValueIndex` и `PowerReadDCValueIndex` запрашивают GUID_PROCESSOR_THROTTLE_MINIMUM/MAXIMUM и GUID_SYSTEM_COOLING_POLICY в GUID_PROCESSOR_SETTINGS_SUBGROUP. Результаты для AC/DC отображаются в диагностике и шести дополнительных колонках системного CSV. Это read-only наблюдение: R530 не вызывает `PowerWrite*` и не переписывает CPU limits или cooling policy. Отсутствующие настройки показываются пустыми/`--`.

## Portable tests

`metrics_core.h` покрывает CPU normalization/adaptive safety gates. `diagnostics_core.h` покрывает ATA SMART checksum/attributes/thresholds и x86 ETW opcode/address parsing. Эти тесты не заменяют Win32 compile/runtime test: они запускаются обычным host C++11 compiler и в CI до cross-build.
