# Changelog

## 0.4.0-alpha — 2026-12-30
- Добавлено чтение CPU min/max AC/DC и System Cooling Policy из активного плана питания; значения только диагностируются, не изменяются.
- Системный CSV расширен с 21 до 27 столбцов и переименован в `system-log-v3.csv`, чтобы не смешивать новую схему со старыми логами v2.
- Усилена остановка ETW: ограниченные повторные попытки по session handle и имени, корректная обработка уже завершённой сессии.
- NVAPI инициализируется только при наличии соответствующего `NvAPI_Unload`, исключая несбалансированный lifecycle.
- SMART: добавлен разбор 512-байтовых ATA SMART attribute/threshold pages с checksum, порогами, normalized current/worst и полными raw 48-bit значениями.
- Добавлен отдельный `smart-attributes-v1.csv`; SMART summary теперь сканирует до 16 физических дисков вместе с `IOCTL_STORAGE_PREDICT_FAILURE`.
- SMART polling вынесен из UI в отдельный низкоприоритетный worker с 30-секундным циклом и синхронизированным snapshot.
- Добавлены чтение WMI ACPI thermal zones и условный NVIDIA NVAPI monitor для GPU utilization/temperature. Источники явно подписаны и показывают `--`, когда недоступны.
- Исправлен lifecycle NVAPI: успешная инициализация сбалансирована `NvAPI_Unload` перед выгрузкой `nvapi.dll`.
- Добавлен ограниченный 30-секундный ETW capture DPC/ISR через NT Kernel Logger, чтение ETL и CSV-сопоставление routine addresses с загруженными `.sys`-модулями.
- Закрытие приложения ожидает завершения ETW worker, чтобы не оставить kernel logger session активной.
- Browser Guard использует семейство процессов PID/Parent PID, а не глобально суммирует все процессы с одинаковым именем.
- Улучшены portable tests SMART parser/threshold fallback/invalid checksums и ETW opcode/address payload parser; ETW callback использует тестируемый helper.
- GitHub Actions/local build проверяют оба набора C++11 tests и линкуют COM; обновлены manifest, статические проверки и документация.
- В этой среде Win32/i686 build и Windows 7 hardware runtime не выполнены; релиз остаётся alpha.

## 0.3.1-alpha — 2026-12-30
- Добавлено чтение активного плана электропитания через `PowerGetActiveScheme`.
- Добавлено отображение распознанной штатной схемы: Экономия энергии, Сбалансированный, Высокая производительность; сторонние схемы показываются как пользовательские.
- Добавлена ручная кнопка установки штатного плана Balanced через `PowerSetActiveScheme`, только после подтверждения пользователя.
- Автоматическое изменение плана питания не выполняется; High Performance не включается автоматически.
- Обновлены версия manifest и статический проверяющий скрипт.
- Win32 build и runtime на Windows 7 по-прежнему требуют отдельной проверки.

## 0.3.0-alpha — 2026-12-30
- Добавлен периодический запрос `IOCTL_STORAGE_PREDICT_FAILURE` и явное различение прогноза отказа, отсутствия прогноза и недоступности контроллера.
- Ограничение: это ещё не полный SMART attribute table, не self-test и не гарантия здоровья диска.

## 0.2.3-alpha — 2026-12-30
- Автоматические повышения прежнего режима восстанавливаются при смене режима.
- Добавлено условие минимальной нагрузки foreground target для Adaptive Engine.
- Добавлен мониторинг top 5 потоков активного приложения через `GetThreadTimes` и `thread-log-v1.csv`.
- Добавлены переносимые C++11-тесты нормализации CPU и защитных условий.
- Обновлён GitHub Actions до проверки тестов перед Win32 cross-build.

## 0.2.2-alpha — 2026-12-30
- Browser Adaptive Engine выбирает наиболее загруженный renderer-like процесс активного браузера по имени EXE.
- Повышен порог свободной физической памяти для Adaptive Engine до 512 МБ.
- Исправлены process I/O CSV, recovery ledger и защита от PID reuse.

## 0.2.1-alpha — 2026-12-30
- Увеличен интервал сбора до 3 секунд; недоступные значения обозначаются `--`/пустыми CSV-полями.
- Добавлены UTF-8 BOM, ротация CSV до 8 МБ и Browser Guard.
- Усилена проверка Adaptive Engine и восстановление при нехватке памяти.

## 0.2.0 — 2026-12-30
- Исправлена нормализация CPU процессов; добавлены Private Commit и I/O rates.
- Добавлены system Commit, DPC/ISR PDH counters, event log и crash recovery ledger.
- Добавлены single-instance guard, статический checker и PE32 i386 validation в CI.

## 0.1.0-alpha
- Первая архитектура Win32-монитора и исходный прототип интерфейса.
