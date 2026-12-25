# Acciving Spoofer

User-mode HWID toolkit + диагностика для Windows 10/11: меняет идентификаторы, которые читают игры, античиты и лицензионные проверки, сохраняет оригиналы для отката, ведёт историю конфигурации и ищет аномалии.

## Быстрый старт

```powershell
.\acciving_spoofer.exe            # анимация загрузки -> меню
```

Один exe: без аргументов — интерактивное меню, с аргументами — CLI. При запуске из консоли сам запрашивает UAC. Перед меню проигрывается ASCII-анимация загрузки (~3.8 c, шаг прогресса 5%, только в цветном терминале): логотип собирается из глитч-символов, идут проверки «железо → SMBIOS → совместимость → PCI/USB → накопители → сеть → драйверы → EDID → аномалии → подготовка». Отключается в Tools → Anim (`anim` в config.json) или `ACCIVING_NO_ANIM=1`. Экран перед меню и при каждой перерисовке очищается вместе со scrollback (`ESC[3J`), поэтому остатков анимации не видно; шапка меню — компактный ASCII-логотип, меню двухколоночное и влезает в стандартное окно.

## Возможности

### Главное меню (запуск)

Всё в одном меню «What are we spoofing?»:

```
 1  EAC ban     5  Custom      9  Tools      13 SysInfo    17 CheckBase
 2  Steam       6  Verify     10  Profiles   14 Processes  18 ALL-IN
 3  HWID        7  History    11  Health     15 Network    19 Kernel
 4  Privacy     8  Devices    12  Card       16 Baseline    0  Exit
```

Пункты `1-5` выбирают пресет и открывают экран компонентов/действий; `6-17` — функции: Verify (отчёт), History (Ghost History/Diff/Baseline), Devices (DNA/генеалогия/аномалии/Health/ExportDNA/SysInfo/Processes/Network/Autostart/Dossier), Tools (Cleaner, DeepSweep, RestorePt, Export/Import backup, Persist, Storage extras, Update, Card, Matrix, Anim, Theme, Adapters, PANIC), Profiles (Save/Apply/List/NewID/Delete), Health, Card, SysInfo, Processes (детект запущенных античитов/игр), Network (адаптеры+IP), Baseline (закрепить снимок) и CheckBase (дифф текущего состояния с baseline). Проверка античит-процессов также автоматически предупреждает перед Spoof.

### Спуфинг (user-mode)

| Компонент | Что меняет |
|-----------|------------|
| `GUIDs` | `MachineGuid`, `MachineId`, `HwProfileGuid`, `ProductId`, `SusClientId`, `ComputerName` + `Hostname` |
| `MAC` | MAC-адреса физических адаптеров (`NetworkAddress` + перезапуск) |
| `Volume` | Серийники всех фиксированных томов (загрузочный сектор NTFS / FAT32 / FAT / exFAT) |
| `Disk` | GPT disk GUID (`diskpart uniqueid`) и MBR signature не-загрузочных дисков |
| `PCI/GPU` | `HardwareID` / `CompatibleIDs`: `SUBSYS` + `REV` у GPU, NIC, audio, USB + `PnPInstanceId` в `Control\Network` |
| `Monitor` | EDID в реестре: PNP ID, product code, серийник, дата, `0xFF`-дескриптор, чексуммы |
| `CPU` | `ProcessorNameString`, `Identifier` в `HKLM\HARDWARE` (переприменять после ребута) |

Пресеты: `EAC ban`, `Steam`, `HWID`, `Privacy`, `Custom`. Бэкап: `C:\ProgramData\hwid_spoofer_backup.json` (ACL SYSTEM/Administrators). Старый бэкап v2 автоматически дополняется разделами v3+.

### Ghost History / Identity Diff Engine / Anomaly Detector / Device Genealogy / DNA

- **Ghost History** — история снимков конфигурации в SQLite (`C:\ProgramData\Acciving\history.db`): снимки до/после спуфа, ручные, таймлайн с числом изменений, появление/исчезновение устройств. Снимок собирает WMI + реестр: SMBIOS/BIOS/плата, CPU, RAM, диски, GPU, монитор, сеть, PnP-устройства, драйверы (`Win32_PnPSignedDriver`), тома, TPM.
- **Identity Diff Engine** — сравнение любых двух снимков (`added` / `removed` / `changed`), история сравнений, экспорт в HTML (`reports\diff_*.html`) и JSON.
- **System Anomaly Detector** — локальный анализ без сети: изменения драйверов (с приоритетом для DiskDrive/Display/Net/USB/TPM), появившиеся/пропавшие устройства, несовпадение имени CPU (WMI vs HARDWARE), рассинхрон `Enum\PCI` и `Control\Network`, дубли MAC, пустые/дефолтные UUID и серийники BIOS, изменения MachineGuid.
- **Device Genealogy** — по всем снимкам: когда устройство впервые появилось, последний раз виделось, сколько снимков присутствовало, история статусов и версий драйверов.
- **Hardware DNA Visualizer** — интерактивная карта в cmd: `SYSTEM → CPU / MOTHERBOARD → BIOS / GPU / RAM / NIC / PCI / USB / STORAGE → VOLUME / MONITOR / TPM`; проблемные устройства подсвечиваются, по номеру узла — детали.

### Инструменты

- **Verify** — полный HWID-отчёт (`reports\verify_*.txt`).
- **Cleaner** — Prefetch, Temp, Recent, CrashDumps, WER, DNS-кэш, кэш Steam.
- **Steam clean** — `logs`, `appcache\httpcache`, `librarycache`, `config\htmlcache`.
- **Restore point** — `Checkpoint-Computer` через PowerShell.
- **Export / Import backup** — копия бэкапа в `Acciving\backups`, импорт из JSON.
- **Persistence** — задача `AccivingSpooferReapply` (ONSTART, SYSTEM) переприменяет профиль `last` (CPU / EDID / PCI / MAC / GUIDs), лог в `Acciving\reapply.log`.
- **Profiles** — сохранить текущую идентичность как профиль, применить, удалить. Spoof автоматически сохраняет профиль `last`.
- **Storage extras** — ротация `Enum\SCSI\Disk&Ven_...&Prod_...` и volume GUID для **незагрузочных** томов (загрузочный диск всегда пропускается), откат отдельной кнопкой.
- **Update** — проверка GitHub Releases и скачивание нового `acciving_spoofer.exe` в Downloads.
- **HWID Passport** — ASCII-карточка «паспорт железа» с кодовым именем, всеми ключевыми ID и barcode, сохраняется в `reports\passport_*.txt`.
- **Health Score** — оценка целостности 0–100 по результатам аномалий с прогресс-баром.
- **New ID** — новая идентичность с случайным кодовым именем (`PHANTOM-ZERO-7F3A`), сохраняется как профиль и становится активным для Persistence.
- **PANIC** — полный откат одной кнопкой: storage extras → restore backup → снять persistence → почистить следы.
- **Matrix FX** — матричный дождь в консоли (Tools → Matrix), **Anim** — вкл/выкл анимаций, **Theme** — 4 цветовые схемы (cyan / violet / green / amber).
- **Export DNA HTML** — карта Hardware DNA в HTML-файл.
- **Baseline / CheckBase** — закрепить доверенный снимок и проверить, не изменились ли критические ID (MachineGuid, UUID, серийники, MAC, тома) относительно него.
- **Processes** — аудит запущенных процессов (античиты: EAC/BattlEye/Vanguard/FACEIT/…; игры; Steam) с предупреждением перед Spoof.
- **SysInfo / Network / Autostart** — сводка по ПК (OS/CPU/RAM/GPU/uptime/Secure Boot/TPM), адаптеры и IPv4, аудит автозагрузки (Run/RunOnce + не-Microsoft задачи).
- **DeepSweep** — глубокая чистка: MRU реестра Explorer, корзина, ARP-кэш, журнал USN, temp/prefetch/Steam.
- **18 ALL-IN** — «спуфать всё»: грузит kernel pack, применяет все компоненты (GUIDs, MAC, volume, disk, PCI/GPU, EDID, CPU), storage extras (SCSI Enum + Volume GUID), освежает сеть (DNS/ARP/NetBIOS, hostname меняется в guids), чистит кэш Steam, сохраняет профиль `last` и снимки истории; на экране — крутая «командная буря» с кучей строк `acciving --...`.
- **19 Kernel** — kernel pack: Status (пинг драйвера, состояние хука/фильтров), Install (загрузка драйвера), Uninstall, TestSign (`bcdedit testsigning on`), Verify (живой SMBIOS через `GetSystemFirmwareTable` + `Win32_DiskDrive` serial).
- Boot-анимация идёт хаотичными шагами: `+3% → +7% → +4% → +9% → +12% → +5% → +8% → +6% → +11% → +4% → +13% → +7% → +3% → +8%` (сумма 100), ~3.7 с.

### CLI

```powershell
acciving_spoofer.exe                 # меню
acciving_spoofer.exe --restore
acciving_spoofer.exe --only guids,volume
acciving_spoofer.exe --dry-run
acciving_spoofer.exe --no-restart
acciving_spoofer.exe --verify
acciving_spoofer.exe --snapshot [label]
acciving_spoofer.exe --list-snapshots
acciving_spoofer.exe --clean
acciving_spoofer.exe --reapply
```

Требуются права администратора (кроме `--dry-run`, `--verify`, `--snapshot`, `--list-snapshots`).

## Acciving Injector (Windows x64)

Отдельное **GUI-приложение** `acciving_injector.exe` (исходник `injector/acciving_injector.cpp`, Win32 GUI, сборка MSVC в CI, smoke-тесты на реальной инъекции в `injector/`). Запуск без аргументов открывает окно в стиле классических инжекторов:

- `Process Name:` — поле процесса + кнопка **Select** (окно со списком запущенных процессов, Refresh, двойной клик / Select); можно вписать имя или PID вручную
- группа **Inject List** — кнопки **Add DLL** (мультивыбор файлов), **Enable/Disable**, **Remove**, **Clear** и таблица `DLL Name / State` (enabled/disabled)
- **Settings** — метод (`Classic (LoadLibraryW)` / `Manual map (stealth)` / `Module stomp + hijack`), stomp-модуль (по умолчанию `dbghelp.dll`), чекбоксы `Erase PE headers` и `Verbose log`; сохраняется в `%APPDATA%\Acciving\injector.ini`
- **About** — справка, большая кнопка **Inject** — инжектит все enabled DLL из списка в фоне; лог по каждой DLL пишется в `%APPDATA%\Acciving\injector.log`

CLI-режим для автоматизации (тот же exe, без окна):

```powershell
acciving_injector.exe --pid 1234 --dll C:\path\payload.dll --method manual [--erase-headers] [--verbose]
acciving_injector.exe --proc game.exe --dll C:\path\payload.dll --method stomp [--stomp-module dbghelp.dll]
```

- `classic` — `LoadLibraryW` в удалённом потоке.
- `manual` — ручной маппинг: секции в `VirtualAllocEx` (предпочтительный base, fallback любой + релокации), резолв импортов через экспорты удалённых модулей (включая forwarders `KERNEL32 -> KERNELBASE`), вызов TLS-колбэков, вход через `RtlCreateUserThread` + стаб, `--erase-headers`, посекционные права RX/RW/RO, нет записи в PEB module list.
- `stomp` — module stomping: payload (с релокациями/импортами) кладётся в память уже загруженного легитимного модуля цели (`--stomp-module`, по умолчанию `version.dll`; модуль должен быть не меньше `SizeOfImage` payload, при необходимости грузится), вызов entry через **хайджест существующего потока** (Suspend/GetContext/SetContext, стаб выравнивает стек, вызывает entry и возвращает поток на origRip) — без создания нового потока, чтобы загрузчик не дёргал старый entry перезаписанного модуля.
- `--verbose`, `--direct`, `--nullbase` — диагностика/тесты.

CI прогоняет: classic, manual (обычный, `--erase-headers`, no-CRT payload, non-preferred base, direct), stomp (empty и CRT payload) — маркер из DllMain подтверждает выполнение.

Оговорка: «не детектится античитами» на 100% не гарантируется — kernel-level AC умеют ловить unbacked-память, stomping (сравнение с образом на диске) и подозрительные потоки; для максимальной скрытности следующий шаг — kernel-assisted инъекция через наш драйвер.

## Linux (Arch Linux / CachyOS)

Начиная с v7.0.0 есть Linux-версия на том же движке TUI (минималистичный дизайн, крупный ASCII-логотип, градиенты, хаотичная boot-анимация).

Установка:

```bash
# 1) готовый бинарник из релиза
chmod +x acciving_spoofer_linux
sudo ./acciving_spoofer_linux

# 2) из AUR-подобного PKGBUILD (Arch / CachyOS)
cd packaging/arch && makepkg -si
# затем
sudo acciving-spoofer
```

CLI: `acciving-spoofer --only machineid,hostname,mac,dmi,cpu`, `--restore`, `--dry-run`, `--verify`, `--snapshot [label]`, `--list-snapshots`, `--clean`, `--panic`.

Что спуфится (нужен root / sudo):

| Компонент | Как |
|-----------|-----|
| `machineid` | `/etc/machine-id` + `/var/lib/dbus/machine-id` |
| `hostname` | `/etc/hostname`, live hostname (`hostnamectl`/`hostname`), запись `127.0.1.1` в `/etc/hosts` |
| `mac` | физические NIC: `ip link set address` + постоянные systemd `.link` файлы в `/etc/systemd/network/99-acciving-*.link` |
| `dmi` | `/sys/class/dmi/id/*` (product_uuid, serials, board/system/bios, sku, family): фейковые файлы + `mount --bind` поверх sysfs + systemd unit `acciving-dmi.service` для автоподнятия после ребута |
| `cpu` | подмена `model name` в `/proc/cpuinfo` через bind-mount (в том же unit) |

Данные: `/var/lib/acciving` (root) или `~/.local/share/acciving`: `backup.json`, `history.db` (SQLite), `reports/` (verify, diff HTML/JSON, DNA HTML, dossier, passport), `profiles/`.

Инструменты в меню: FULL (всё сразу), Restore, Verify, History (снимки, таймлайн, diff, экспорт, аномалии), Devices (DNA-карта, генеалогия, аномалии, health, экспорт DNA), Tools (Verify, Cleaner — истории shell + Steam-логи + DNS-кэш, HWID Card, Dossier HTML, Matrix FX, Anim), Profiles.

Чего нет на Linux: железные серийники дисков (NVMe/SATA/udev), `dmidecode` (читает raw DMI-таблицу мимо sysfs), TPM, GPU UUID — это уровень ядра/прошивки; тут только user-mode + bind-mount overrides.

## Чего пока нет (kernel pack — v6)

Kernel pack v6 (пункт меню **19 Kernel**, драйвер `driver/acciving_kernel.c`, собирается WDK в CI и вшивается в exe) умеет:

- **SMBIOS live** — inline-хук `ZwQuerySystemInformation(SystemFirmwareTableInformation)`: подменяет UUID, серийники/asset tag/part number системы, платы, корпуса, процессора, памяти и OEM strings в таблице, которую отдают `GetSystemFirmwareTable` / `RSMB`.
- **Серийники дисков** — динамический upper-фильтр на `\Device\HarddiskN\DRN`, переписывает serial в `STORAGE_DEVICE_DESCRIPTOR` на `IOCTL_STORAGE_QUERY_PROPERTY` (то, что читает `Win32_DiskDrive.SerialNumber`).

Загрузка: `Kernel → TestSign` (`bcdedit /set testsigning on`, Secure Boot выкл., перезагрузка) → `Kernel → Install` (или `18 ALL-IN` грузит драйвер сам). Драйвер не подписан; при включённом HVCI (Memory Integrity) SMBIOS-хук не ставится (драйвер сам это покажет в Status, reason 2), фильтр дисков работает. `Kernel → Verify` показывает живой `GetSystemFirmwareTable` UUID/серийники и `Win32_DiskDrive.SerialNumber`.

Пока не реализовано (нужны vendor-хуки D3DKMT/TPM-стека, не делалось):

- GPU UUID адаптера (D3DKMT) и TPM EK
- Номер физического диска `\\.\PhysicalDriveN`

## Сборка

```powershell
py -m pip install pyinstaller
py -m PyInstaller --onefile --console --icon acciving.ico --name acciving_spoofer --add-data "dist\acciving_kernel.sys;." acciving_spoofer.py
```

Один exe `dist\acciving_spoofer.exe`: меню и CLI (`--restore`, `--only`, `--dry-run`, `--verify`, `--snapshot`, `--reapply` и т.д.). В CI на тег `v*` он собирается и прикрепляется к GitHub Release.

Модули: `hwid_spoofer.py` (движок), `acciving_history.py` (история/дифф/аномалии/генеалогия/DNA), `acciving_ops.py` (профили, инструменты, storage extras), `hwid_tui.py` (меню + анимация), `acciving_spoofer.py` (единая точка входа), `acciving_logo.py` (ASCII-логотип).
