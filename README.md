# hwid_spoofer

User-mode HWID spoofer для Windows 10/11. Меняет всё, что можно достать без драйвера, и сохраняет оригиналы для отката.

## Что меняет

- `MachineGuid` — `HKLM\SOFTWARE\Microsoft\Cryptography`
- `MachineId` — `HKLM\SOFTWARE\Microsoft\SQMClient`
- `HwProfileGuid` — `HKLM\SYSTEM\CurrentControlSet\Control\IDConfigDB\Hardware Profiles\0001`
- `ProductId` — `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`
- MAC-адреса физических адаптеров (`NetworkAddress` + перезапуск адаптера)
- Серийный номер тома `C:` (`IOCTL_DISK_SET_VOLUME_INFORMATION`)

## Запуск

Скачай `hwid_spoofer.exe` из [Releases](../../releases/latest) и запусти от имени администратора:

```powershell
.\hwid_spoofer.exe            # сменить + сохранить бэкап
.\hwid_spoofer.exe --restore  # вернуть оригиналы
```

Бэкап оригиналов: `C:\ProgramData\hwid_spoofer_backup.json`.

Или из исходника:

```powershell
py .\hwid_spoofer.py
py .\hwid_spoofer.py --restore
```

## Чего не делает

Это юзерспейс-часть. Следующее живёт на уровне драйвера / EFI и сюда не входит:

- SMBIOS UUID (`Win32_ComputerSystemProduct.UUID`)
- серийники BIOS и платы (`Win32_BIOS.SerialNumber`, `Win32_BaseBoard.SerialNumber`)
- серийник физического диска (`Win32_DiskDrive.SerialNumber`)
- GPU и монитор (`Win32_VideoController.PNPDeviceID`, `WmiMonitorID`)

## Сборка

```powershell
py -m pip install pyinstaller
py -m PyInstaller --onefile --console --name hwid_spoofer hwid_spoofer.py
```

Готовый файл: `dist\hwid_spoofer.exe`. В CI то же самое собирается на тег `v*`.
