#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""
HWID spoofer (user-mode часть) для Windows 10/11.

Компоненты:
  guids   - MachineGuid, MachineId, HwProfileGuid, ProductId
  mac     - MAC-адреса физических адаптеров (NetworkAddress + перезапуск)
  volume  - серийные номера всех фиксированных томов (C:, D:, ...)

Запуск от администратора:
  py hwid_spoofer.py                        # сменить всё + сохранить бэкап
  py hwid_spoofer.py --restore              # вернуть оригиналы из бэкапа
  py hwid_spoofer.py --only guids,volume    # только выбранные компоненты
  py hwid_spoofer.py --dry-run              # показать, что было бы изменено
  py hwid_spoofer.py --no-restart           # не перезапускать сетевые адаптеры
"""

import argparse
import ctypes
import json
import os
import secrets
import subprocess
import sys
import uuid
import winreg
from ctypes import wintypes
from datetime import datetime

BACKUP_PATH = r"C:\ProgramData\hwid_spoofer_backup.json"
BACKUP_VERSION = 2
HKLM = winreg.HKEY_LOCAL_MACHINE
WOW = winreg.KEY_WOW64_64KEY
NET_CLASS = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}"

REG_ITEMS = [
    (r"SOFTWARE\Microsoft\Cryptography", "MachineGuid"),
    (r"SOFTWARE\Microsoft\SQMClient", "MachineId"),
    (r"SYSTEM\CurrentControlSet\Control\IDConfigDB\Hardware Profiles\0001", "HwProfileGuid"),
    (r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "ProductId"),
]

COMPONENTS = {
    "guids": "Registry identifiers (MachineGuid, MachineId, HwProfileGuid, ProductId)",
    "mac": "MAC addresses of physical network adapters",
    "volume": "Serial numbers of fixed volumes (C:, D:, ...)",
}

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_READ = 0x1
FILE_SHARE_WRITE = 0x2
OPEN_EXISTING = 3
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
IOCTL_DISK_SET_VOLUME_INFORMATION = 0x0007005C
DRIVE_FIXED = 3

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.CreateFileW.argtypes = [
    wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
    wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
]
k32.CreateFileW.restype = wintypes.HANDLE
k32.DeviceIoControl.argtypes = [
    wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD,
    wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID,
]
k32.DeviceIoControl.restype = wintypes.BOOL
k32.CloseHandle.argtypes = [wintypes.HANDLE]
k32.CloseHandle.restype = wintypes.BOOL
k32.GetVolumeInformationW.argtypes = [
    wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
    ctypes.POINTER(wintypes.DWORD), wintypes.LPWSTR, wintypes.DWORD,
]
k32.GetVolumeInformationW.restype = wintypes.BOOL
k32.GetLogicalDrives.argtypes = []
k32.GetLogicalDrives.restype = wintypes.DWORD
k32.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
k32.GetDriveTypeW.restype = wintypes.UINT


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


# ---------------------------------------------------------------- реестр

def reg_get(path, name):
    try:
        with winreg.OpenKey(HKLM, path, 0, winreg.KEY_READ | WOW) as key:
            return winreg.QueryValueEx(key, name)[0]
    except FileNotFoundError:
        return None


def reg_set(path, name, value, typ=winreg.REG_SZ):
    with winreg.OpenKey(HKLM, path, 0, winreg.KEY_SET_VALUE | WOW) as key:
        winreg.SetValueEx(key, name, 0, typ, value)


def reg_delete(path, name):
    try:
        with winreg.OpenKey(HKLM, path, 0, winreg.KEY_SET_VALUE | WOW) as key:
            winreg.DeleteValue(key, name)
    except FileNotFoundError:
        pass


# ---------------------------------------------------------------- генераторы

def new_machine_guid():
    return str(uuid.uuid4()).upper()


def new_braced_guid():
    return "{" + str(uuid.uuid4()).upper() + "}"


def new_product_id():
    part = lambda: "".join(secrets.choice("0123456789") for _ in range(5))
    return f"{part()}-{part()}-{part()}-{part()}"


def new_mac():
    b = [secrets.randbelow(256) for _ in range(6)]
    b[0] = (b[0] | 0x02) & 0xFE  # locally administered + unicast
    return "".join(f"{x:02X}" for x in b)


def generate_reg_values():
    values = {}
    for path, name in REG_ITEMS:
        if name == "MachineGuid":
            values[(path, name)] = new_machine_guid()
        elif name in ("MachineId", "HwProfileGuid"):
            values[(path, name)] = new_braced_guid()
        elif name == "ProductId":
            values[(path, name)] = new_product_id()
    return values


# ---------------------------------------------------------------- сеть

def _physical_adapter_guids():
    """GUID физических адаптеров через PowerShell; None, если узнать не вышло."""
    ps = "Get-NetAdapter -Physical -ErrorAction SilentlyContinue | ForEach-Object { $_.InterfaceGuid }"
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps],
            capture_output=True, text=True, timeout=30,
        )
    except Exception:
        return None
    if r.returncode != 0:
        return None
    guids = {line.strip().strip("{}").lower() for line in r.stdout.splitlines() if line.strip()}
    return guids or None


def list_net_adapters(physical_only=True):
    physical = _physical_adapter_guids() if physical_only else None
    out = []
    try:
        with winreg.OpenKey(HKLM, NET_CLASS, 0, winreg.KEY_READ | WOW) as root:
            i = 0
            while True:
                try:
                    sub = winreg.EnumKey(root, i)
                except OSError:
                    break
                i += 1
                if not (len(sub) == 4 and sub.isdigit()):
                    continue
                path = NET_CLASS + "\\" + sub
                desc = reg_get(path, "DriverDesc")
                if not desc:
                    continue
                if physical is not None:
                    instance = (reg_get(path, "NetCfgInstanceId") or "").strip("{}").lower()
                    if instance not in physical:
                        continue
                out.append((path, desc, reg_get(path, "NetworkAddress")))
    except FileNotFoundError:
        pass
    return out


def set_mac(adapter_path, mac):
    with winreg.OpenKey(HKLM, adapter_path, 0, winreg.KEY_SET_VALUE | WOW) as key:
        winreg.SetValueEx(key, "NetworkAddress", 0, winreg.REG_SZ, mac)


def clear_mac(adapter_path):
    try:
        with winreg.OpenKey(HKLM, adapter_path, 0, winreg.KEY_SET_VALUE | WOW) as key:
            winreg.DeleteValue(key, "NetworkAddress")
    except FileNotFoundError:
        pass


def restart_adapters():
    ps = (
        "Get-NetAdapter -Physical -ErrorAction SilentlyContinue | "
        "Restart-NetAdapter -Confirm:$false -ErrorAction SilentlyContinue"
    )
    try:
        subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps],
            capture_output=True, text=True, timeout=60,
        )
    except Exception:
        pass


# ---------------------------------------------------------------- тома

def list_fixed_drives():
    mask = k32.GetLogicalDrives()
    drives = []
    for i in range(26):
        if mask & (1 << i):
            letter = chr(65 + i)
            try:
                if k32.GetDriveTypeW(f"{letter}:\\") == DRIVE_FIXED:
                    drives.append(letter)
            except OSError:
                pass
    return drives


def get_volume_serial(drive="C"):
    serial = wintypes.DWORD()
    maxlen = wintypes.DWORD()
    flags = wintypes.DWORD()
    ok = k32.GetVolumeInformationW(
        f"{drive}:\\", None, 0, ctypes.byref(serial),
        ctypes.byref(maxlen), ctypes.byref(flags), None, 0,
    )
    return serial.value if ok else None


def set_volume_serial(serial, drive="C"):
    h = k32.CreateFileW(
        f"\\\\.\\{drive}:", GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE, None, OPEN_EXISTING, 0, None,
    )
    if not h or h == INVALID_HANDLE_VALUE:
        return False, ctypes.get_last_error()
    try:
        buf = ctypes.c_ulong(serial & 0xFFFFFFFF)
        returned = wintypes.DWORD(0)
        ok = k32.DeviceIoControl(
            h, IOCTL_DISK_SET_VOLUME_INFORMATION,
            ctypes.byref(buf), ctypes.sizeof(buf),
            None, 0, ctypes.byref(returned), None,
        )
        return bool(ok), (0 if ok else ctypes.get_last_error())
    finally:
        k32.CloseHandle(h)


# ---------------------------------------------------------------- бэкап

def load_backup():
    if not os.path.exists(BACKUP_PATH):
        return None
    try:
        with open(BACKUP_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    if "volumes" not in data:
        data["volumes"] = {}
        if data.get("volume_serial") is not None:
            data["volumes"]["C"] = data["volume_serial"]
        data.pop("volume_serial", None)
    data.setdefault("registry", {})
    data.setdefault("mac", {})
    data.setdefault("created_at", None)
    data["version"] = BACKUP_VERSION
    return data


def _lock_backup_acl():
    try:
        subprocess.run(
            ["icacls", BACKUP_PATH, "/inheritance:r",
             "/grant:r", "*S-1-5-18:F", "*S-1-5-32-544:F"],
            capture_output=True, text=True, timeout=15,
        )
    except Exception:
        pass


def save_backup(data):
    os.makedirs(os.path.dirname(BACKUP_PATH), exist_ok=True)
    with open(BACKUP_PATH, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    _lock_backup_acl()


def snapshot():
    snap = {
        "version": BACKUP_VERSION,
        "created_at": datetime.now().isoformat(timespec="seconds"),
        "registry": {},
        "mac": {},
        "volumes": {},
    }
    for path, name in REG_ITEMS:
        snap["registry"][f"{path}|{name}"] = reg_get(path, name)
    for path, desc, old in list_net_adapters():
        snap["mac"][path] = {"desc": desc, "NetworkAddress": old}
    for drive in list_fixed_drives():
        snap["volumes"][drive] = get_volume_serial(drive)
    return snap


# ---------------------------------------------------------------- действия

def _normalize_components(components):
    if components is None:
        return list(COMPONENTS)
    return [c for c in components if c in COMPONENTS]


def spoof(components=None, restart=True, dry_run=False, log=print):
    comps = _normalize_components(components)
    if not comps:
        log("[!] ни один компонент не выбран")
        return False
    if not dry_run and not is_admin():
        log("[!] нужны права администратора: запусти терминал от имени администратора.")
        return False

    if not dry_run:
        backup = load_backup()
        if backup is None:
            backup = snapshot()
            save_backup(backup)
            log(f"[+] бэкап сохранён: {BACKUP_PATH}")
        else:
            log(f"[i] бэкап уже есть, оригиналы не перезаписываю: {BACKUP_PATH}")
    else:
        log("[i] dry-run: бэкап не создаётся, ничего не записывается")

    ok_all = True

    if "guids" in comps:
        for (path, name), value in generate_reg_values().items():
            if dry_run:
                log(f"[~] {name} -> {value}")
                continue
            try:
                reg_set(path, name, value)
                log(f"[+] {name} = {value}")
            except OSError as e:
                log(f"[!] {name} не записался: {e}")
                ok_all = False

    if "mac" in comps:
        adapters = list_net_adapters()
        if not adapters:
            log("[!] физических сетевых адаптеров не найдено")
            ok_all = False
        for path, desc, _old in adapters:
            mac = new_mac()
            if dry_run:
                log(f"[~] MAC {desc[:42]} -> {mac}")
                continue
            try:
                set_mac(path, mac)
                log(f"[+] MAC {desc[:42]} -> {mac}")
            except OSError as e:
                log(f"[!] MAC {desc[:42]}: {e}")
                ok_all = False

    if "volume" in comps:
        drives = list_fixed_drives()
        if not drives:
            log("[!] фиксированных томов не найдено")
            ok_all = False
        for drive in drives:
            vol = secrets.randbits(32) or 0x1234ABCD
            if dry_run:
                log(f"[~] Volume {drive}: -> {vol:08X}")
                continue
            ok, err = set_volume_serial(vol, drive)
            if ok:
                log(f"[+] Volume {drive}: -> {vol:08X}")
            else:
                log(f"[!] Volume {drive}: не сменился (WinError {err})")
                ok_all = False

    if dry_run:
        log("[i] dry-run завершён.")
        return True

    if "mac" in comps and restart:
        restart_adapters()
        log("[i] адаптеры перезапущены; часть изменений применится после перезагрузки.")
    else:
        log("[i] готово. Часть изменений применится после перезагрузки.")

    if not ok_all:
        log("[!] завершено с ошибками — бэкап оригиналов сохранён.")
    return ok_all


def restore(components=None, restart=True, log=print):
    comps = _normalize_components(components)
    if not comps:
        log("[!] ни один компонент не выбран")
        return False
    if not is_admin():
        log("[!] нужны права администратора: запусти терминал от имени администратора.")
        return False

    backup = load_backup()
    if not backup:
        log("[!] бэкапа нет — восстанавливать нечего.")
        return False

    ok_all = True

    if "guids" in comps:
        for key, value in backup.get("registry", {}).items():
            path, name = key.split("|", 1)
            try:
                if value is None:
                    reg_delete(path, name)
                else:
                    reg_set(path, name, value)
                log(f"[+] {name} восстановлен")
            except OSError as e:
                log(f"[!] {name}: {e}")
                ok_all = False

    if "mac" in comps:
        for path, info in backup.get("mac", {}).items():
            old = info.get("NetworkAddress")
            label = info.get("desc", "")[:42]
            try:
                if old:
                    set_mac(path, old)
                else:
                    clear_mac(path)
                log(f"[+] MAC {label} восстановлен")
            except OSError as e:
                log(f"[!] MAC {label}: {e}")
                ok_all = False

    if "volume" in comps:
        for drive, vol in backup.get("volumes", {}).items():
            if vol is None:
                continue
            ok, err = set_volume_serial(vol, drive)
            if ok:
                log(f"[+] Volume {drive}: восстановлен")
            else:
                log(f"[!] Volume {drive}: WinError {err}")
                ok_all = False

    if "mac" in comps and restart:
        restart_adapters()

    if ok_all and set(comps) == set(COMPONENTS):
        try:
            os.remove(BACKUP_PATH)
            log("[i] бэкап удалён.")
        except OSError:
            pass

    if ok_all:
        log("[i] оригиналы возвращены.")
    else:
        log("[!] восстановление завершено с ошибками — бэкап сохранён.")
    return ok_all


def status_lines():
    lines = []
    lines.append(f"[i] admin: {'yes' if is_admin() else 'no'}")
    backup = load_backup()
    if backup:
        lines.append(f"[i] backup: {backup.get('created_at') or 'unknown time'} -> {BACKUP_PATH}")
    else:
        lines.append(f"[i] backup: none ({BACKUP_PATH})")
    lines.append("[i] registry:")
    for path, name in REG_ITEMS:
        value = reg_get(path, name)
        lines.append(f"    {name} = {value if value is not None else '(missing)'}")
    adapters = list_net_adapters()
    lines.append(f"[i] physical adapters: {len(adapters)}")
    for _path, desc, current in adapters:
        lines.append(f"    {desc[:42]}  NetworkAddress = {current if current else '(default)'}")
    for drive in list_fixed_drives():
        serial = get_volume_serial(drive)
        shown = f"{serial:08X}" if serial is not None else "unknown"
        lines.append(f"    Volume {drive}: serial = {shown}")
    return lines


def main():
    parser = argparse.ArgumentParser(description="User-mode HWID spoofer for Windows")
    parser.add_argument("--restore", action="store_true", help="вернуть оригинальные значения из бэкапа")
    parser.add_argument("--only", default="", help="компоненты через запятую: guids,mac,volume")
    parser.add_argument("--dry-run", action="store_true", help="показать изменения без записи")
    parser.add_argument("--no-restart", action="store_true", help="не перезапускать сетевые адаптеры")
    args = parser.parse_args()

    if sys.platform != "win32":
        print("[!] Только Windows.")
        sys.exit(1)

    comps = None
    if args.only.strip():
        comps = [c.strip().lower() for c in args.only.split(",") if c.strip()]
        unknown = [c for c in comps if c not in COMPONENTS]
        if unknown:
            print(f"[!] Неизвестные компоненты: {', '.join(unknown)}. Доступно: {', '.join(COMPONENTS)}")
            sys.exit(2)

    if args.restore:
        ok = restore(comps, restart=not args.no_restart)
    else:
        ok = spoof(comps, restart=not args.no_restart, dry_run=args.dry_run)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
