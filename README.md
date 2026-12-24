# Acciving Spoofer

User-mode HWID toolkit + диагностика для Windows 10/11: меняет идентификаторы, которые читают игры, античиты и лицензионные проверки, сохраняет оригиналы для отката, ведёт историю конфигурации и ищет аномалии.

## Быстрый старт

```powershell
.\acciving_spoofer.exe            # анимация загрузки -> меню
```

Один exe: без аргументов — интерактивное меню, с аргументами — CLI. При запуске из консоли сам запрашивает UAC. Перед меню проигрывается ASCII-анимация загрузки (~3.8 c, шаг прогресса 5%, только в цветном терминале): логотип собирается из глитч-символов, идут проверки «железо → SMBIOS → совместимость → PCI/USB → накопители → сеть → драйверы → EDID → аномалии → подготовка». Отключается в Tools → Anim (`anim` в config.json) или `ACCIVING_NO_ANIM=1`. Экран перед меню и при каждой перерисовке очищается вместе со scrollback (`ESC[3J`), поэтому остатков анимации не видно; шапка меню — компактный ASCII-логотип, меню двухколоночное и влезает в стандартное окно.

## Возможности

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
- **Matrix FX** — матричный дождь в консоли (Tools → Matrix), **Anim** — вкл/выкл анимаций.
- **Export DNA HTML** — карта Hardware DNA в HTML-файл.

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

## Чего пока нет (kernel pack)

Живой spoof требует драйвера ядра или EFI-модуля, в v4 не реализовано (в меню помечено `soon`: `B` / `U` / `T`):

- SMBIOS: UUID системы, серийники BIOS / платы / памяти, OEM strings
- GPU UUID адаптера (D3DKMT) и TPM EK
- Железные серийники дисков (NVMe / SSD / HDD) и номер `PhysicalDriveN`

## Сборка

```powershell
py -m pip install pyinstaller
py -m PyInstaller --onefile --console --name acciving_spoofer acciving_spoofer.py
```

Один exe `dist\acciving_spoofer.exe`: меню и CLI (`--restore`, `--only`, `--dry-run`, `--verify`, `--snapshot`, `--reapply` и т.д.). В CI на тег `v*` он собирается и прикрепляется к GitHub Release.

Модули: `hwid_spoofer.py` (движок), `acciving_history.py` (история/дифф/аномалии/генеалогия/DNA), `acciving_ops.py` (профили, инструменты, storage extras), `hwid_tui.py` (меню + анимация), `acciving_spoofer.py` (единая точка входа), `acciving_logo.py` (ASCII-логотип).
