# Acciving Spoofer

User-mode HWID toolkit для Windows 10/11: меняет идентификаторы, которые читают игры, античиты и лицензионные проверки, и сохраняет оригиналы для отката.

## Что умеет

- `GUIDs` — `MachineGuid`, `MachineId`, `HwProfileGuid`, `ProductId`
- `MAC` — MAC-адреса физических адаптеров (`NetworkAddress` + перезапуск адаптера)
- `Volume` — серийные номера всех фиксированных томов (`C:`, `D:`, ...)

## Интерфейс (cmd)

```powershell
.\acciving_spoofer.exe            # меню: что спуферим -> действия
```

Или из исходника:

```powershell
py .\hwid_tui.py
```

Два экрана:

1. **What are we spoofing?** — выбор цели: `EAC ban`, `Steam`, `HWID`, `Privacy`, `Custom`.
2. **Dashboard** — компоненты (`G` / `M` / `V` переключают вручную, цель становится `Custom`) и действия:

| # | Action | Что делает |
|---|--------|------------|
| 1 | Spoof | применить выбранные компоненты |
| 2 | Restore | откатить оригиналы из бэкапа |
| 3 | Status | показать текущие идентификаторы и состояние бэкапа |
| 4 | Dry run | показать, что было бы изменено, без записи |
| 5 | Adapters | переключатель перезапуска сетевых адаптеров после спуфа |
| 6 | Target | вернуться к выбору цели |
| 0 | Exit | выход |

Логотип в шапке — ANSI-арт из `logo` (файл `acciving_logo.py`), собирается из картинки-логотипа.

## CLI

```powershell
py .\hwid_spoofer.py                        # сменить всё + бэкап
py .\hwid_spoofer.py --restore              # вернуть оригиналы
py .\hwid_spoofer.py --only guids,volume    # только выбранные компоненты
py .\hwid_spoofer.py --dry-run              # предпросмотр без записи
py .\hwid_spoofer.py --no-restart           # не перезапускать адаптеры
```

Требуются права администратора (кроме `--dry-run` и просмотра статуса).

Бэкап оригиналов: `C:\ProgramData\hwid_spoofer_backup.json`. После сохранения файлу выставляется ACL только для `SYSTEM` и `Administrators`. После полного `--restore` бэкап удаляется.

## Чего пока не умеет (kernel pack — план v2.1)

Это уровень драйвера / EFI, в юзерспейсе не достать:

- SMBIOS: UUID системы, серийники BIOS / платы / памяти, OEM strings
- серийники дисков (NVMe / SSD / HDD), disk signature, GPT disk GUID
- GPU UUID / PNPDeviceID, монитор (EDID)
- TPM EK / endorsement key

В интерфейсе эти пункты помечены `soon` (`B` / `D` / `U` / `T`).

## Сборка

```powershell
py -m pip install pyinstaller

py -m PyInstaller --onefile --console --name hwid_spoofer hwid_spoofer.py
py -m PyInstaller --onefile --console --name acciving_spoofer hwid_tui.py
```

Готовые файлы: `dist\hwid_spoofer.exe` и `dist\acciving_spoofer.exe`. В CI на тег `v*` оба файла собираются и прикрепляются к GitHub Release.
