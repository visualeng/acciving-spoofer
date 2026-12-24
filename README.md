# Acciving Spoofer

User-mode HWID toolkit для Windows 10/11: меняет идентификаторы, которые читают игры, античиты и лицензионные проверки, и сохраняет оригиналы для отката.

## Что умеет

| Компонент | Что меняет |
|-----------|------------|
| `GUIDs` | `MachineGuid`, `MachineId`, `HwProfileGuid`, `ProductId`, `SusClientId`, `ComputerName` + `Hostname` |
| `MAC` | MAC-адреса физических адаптеров (`NetworkAddress` + перезапуск адаптера) |
| `Volume` | Серийные номера всех фиксированных томов (правка загрузочного сектора NTFS / FAT32 / FAT / exFAT) |
| `Disk` | GPT disk GUID (через `diskpart uniqueid`) и MBR signature не-загрузочных дисков |
| `PCI/GPU` | `HardwareID` / `CompatibleIDs`: `SUBSYS_XXXXXXXX` + `REV_XX` у GPU, NIC, audio, USB + синхронизация `PnPInstanceId` в `Control\Network` |
| `Monitor` | EDID в реестре: PNP ID, product code, серийник, дата, `0xFF`-дескриптор, чексуммы (`Enum\DISPLAY` + кэши `GraphicsDrivers`) |
| `CPU` | `ProcessorNameString`, `Identifier` в `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\N` |

## Интерфейс (cmd)

```powershell
.\acciving_spoofer.exe            # меню: что спуферим -> действия
```

Или из исходника:

```powershell
py .\hwid_tui.py
```

Два экрана:

1. **What are we spoofing?** — выбор цели: `1` EAC ban, `2` Steam, `3` HWID, `4` Privacy, `5` Custom.
2. **Dashboard** — компоненты переключаются буквами `G M V D P E C` (цель становится `Custom`), и действия:

| # | Action | Что делает |
|---|--------|------------|
| 1 | Spoof | применить выбранные компоненты |
| 2 | Restore | откатить оригиналы из бэкапа |
| 3 | Status | показать текущие идентификаторы, диски, монитор, CPU, бэкап |
| 4 | Dry run | показать, что было бы изменено, без записи |
| 5 | Adapters | переключатель перезапуска сетевых адаптеров после спуфа |
| 6 | Target | вернуться к выбору цели |
| 0 | Exit | выход |

Пункты `B` (SMBIOS), `U` (GPU UUID), `T` (TPM) в меню помечены `soon` — это kernel pack, см. ниже.

Логотип в шапке — цветной ASCII-арт из `acciving_logo.py` (в цветном терминале символы окрашены в цвета исходной картинки, в plain — обычные символы).

## CLI

```powershell
py .\hwid_spoofer.py                        # сменить всё + бэкап
py .\hwid_spoofer.py --restore              # вернуть оригиналы
py .\hwid_spoofer.py --only guids,volume    # только выбранные компоненты
py .\hwid_spoofer.py --dry-run              # предпросмотр без записи
py .\hwid_spoofer.py --no-restart           # не перезапускать адаптеры
```

Доступные компоненты: `guids, mac, volume, disk, pci, monitor, cpu`.
Требуются права администратора (кроме `--dry-run` и просмотра статуса).

Бэкап оригиналов: `C:\ProgramData\hwid_spoofer_backup.json`. После сохранения файлу выставляется ACL только для `SYSTEM` и `Administrators`. После полного `--restore` бэкап удаляется. Старый бэкап от v2 автоматически дополняется новыми разделами при первом запуске v3.

Часть изменений вступает в силу после перезапуска `winmgmt`/системы: `ComputerName`, `Disk`, `EDID`, `PCI`. `CPU`-строки живут в вольной ветке `HARDWARE` и сбрасываются после перезагрузки — запусти Spoof ещё раз после ребута.

## Что остаётся kernel pack (в user-mode недоступно)

Живой spoof этих идентификаторов требует драйвера ядра или EFI-модуля, поэтому в v3 они не реализованы:

- SMBIOS: UUID системы, серийники BIOS / платы / памяти, OEM strings (WMI и `GetSystemFirmwareTable` читают таблицу из ядра/прошивки)
- GPU UUID адаптера (D3DKMT) и TPM EK / endorsement key
- Серийники дисков на уровне железа (NVMe / SSD / HDD) и номер физического диска `\\.\PhysicalDriveN`

В интерфейсе они помечены `soon` (`B` / `U` / `T`).

## Сборка

```powershell
py -m pip install pyinstaller

py -m PyInstaller --onefile --console --name hwid_spoofer hwid_spoofer.py
py -m PyInstaller --onefile --console --name acciving_spoofer hwid_tui.py
```

Готовые файлы: `dist\hwid_spoofer.exe` и `dist\acciving_spoofer.exe`. В CI на тег `v*` оба файла собираются и прикрепляются к GitHub Release.
