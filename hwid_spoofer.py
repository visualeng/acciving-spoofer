#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""
HWID spoofer (user-mode часть) для Windows 10/11.

Меняет:
  - MachineGuid          (HKLM\SOFTWARE\Microsoft\Cryptography)
  - MachineId            (HKLM\SOFTWARE\Microsoft\SQMClient)
  - HwProfileGuid        (HKLM\SYSTEM\CurrentControlSet\Control\IDConfigDB\Hardware Profiles\0001)
  - ProductId            (HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion)
  - MAC-адреса адаптеров (NetworkAddress в реестре + перезапуск адаптера)
  - Серийный номер тома (IOCTL_DISK_SET_VOLUME_INFORMATION)

Запуск от администратора:
  py hwid_spoofer.py            # сменить + сохранить бэкап
  py hwid_spoofer.py --restore  # вернуть оригиналы из бэкапа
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

BACKUP_PATH = r"C:\ProgramData\hwid_spoofer_backup.json"
HKLM = winreg.HKEY_LOCAL_MACHINE
WOW = winreg.KEY_WOW64_64KEY
NET_CLASS = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}"

REG_ITEMS = [
    (r"SOFTWARE\Microsoft\Cryptography", "MachineGuid"),
    (r"SOFTWARE\Microsoft\SQMClient", "MachineId"),
    (r"SYSTEM\CurrentControlSet\Control\IDConfigDB\Hardware Profiles\0001", "HwProfileGuid"),
    (r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "ProductId"),
]

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_READ = 0x1
FILE_SHARE_WRITE = 0x2
OPEN_EXISTING = 3
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
IOCTL_DISK_SET_VOLUME_INFORMATION = 0x0007005C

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


# ---------------------------------------------------------------- сеть

def list_net_adapters():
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
    subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps],
        capture_output=True, text=True,
    )


# ---------------------------------------------------------------- том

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
    if os.path.exists(BACKUP_PATH):
        with open(BACKUP_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    return None


def save_backup(data):
    os.makedirs(os.path.dirname(BACKUP_PATH), exist_ok=True)
    with open(BACKUP_PATH, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


def snapshot():
    snap = {
        "registry": {},
        "mac": {},
        "volume_serial": get_volume_serial("C"),
    }
    for path, name in REG_ITEMS:
        snap["registry"][f"{path}|{name}"] = reg_get(path, name)
    for path, desc, old in list_net_adapters():
        snap["mac"][path] = {"desc": desc, "NetworkAddress": old}
    return snap


# ---------------------------------------------------------------- действия

def spoof():
    backup = load_backup()
    if backup is None:
        backup = snapshot()
        save_backup(backup)
        print(f"[+] Бэкап сохранён: {BACKUP_PATH}")
    else:
        print(f"[i] Бэкап уже есть, оригиналы не перезаписываю: {BACKUP_PATH}")

    new_values = {}
    for path, name in REG_ITEMS:
        if name == "MachineGuid":
            new_values[(path, name)] = new_machine_guid()
        elif name in ("MachineId", "HwProfileGuid"):
            new_values[(path, name)] = new_braced_guid()
        elif name == "ProductId":
            new_values[(path, name)] = new_product_id()

    for (path, name), value in new_values.items():
        try:
            reg_set(path, name, value)
            print(f"[+] {name} = {value}")
        except OSError as e:
            print(f"[!] {name} не записался: {e}")

    for path, desc, _old in list_net_adapters():
        mac = new_mac()
        try:
            set_mac(path, mac)
            print(f"[+] MAC {desc[:42]} -> {mac}")
        except OSError as e:
            print(f"[!] MAC {desc[:42]}: {e}")

    vol = secrets.randbits(32) or 0x1234ABCD
    ok, err = set_volume_serial(vol, "C")
    if ok:
        print(f"[+] Volume serial C: -> {vol:08X}")
    else:
        print(f"[!] Volume serial не сменился (WinError {err})")

    restart_adapters()
    print("[i] Готово. Адаптеры перезапущены; часть изменений применится после перезагрузки.")


def restore():
    backup = load_backup()
    if not backup:
        print("[!] Бэкапа нет — восстанавливать нечего.")
        return

    for key, value in backup.get("registry", {}).items():
        path, name = key.split("|", 1)
        try:
            if value is None:
                reg_delete(path, name)
            else:
                reg_set(path, name, value)
            print(f"[+] {name} восстановлен")
        except OSError as e:
            print(f"[!] {name}: {e}")

    for path, info in backup.get("mac", {}).items():
        old = info.get("NetworkAddress")
        if old:
            set_mac(path, old)
        else:
            clear_mac(path)
        print(f"[+] MAC {info.get('desc', '')[:42]} восстановлен")

    vol = backup.get("volume_serial")
    if vol is not None:
        ok, err = set_volume_serial(vol, "C")
        print("[+] Volume serial восстановлен" if ok else f"[!] Volume serial: WinError {err}")

    restart_adapters()
    print("[i] Оригиналы возвращены.")


def main():
    parser = argparse.ArgumentParser(description="User-mode HWID spoofer for Windows")
    parser.add_argument("--restore", action="store_true", help="вернуть оригинальные значения из бэкапа")
    args = parser.parse_args()

    if sys.platform != "win32":
        print("[!] Только Windows.")
        sys.exit(1)

    if not ctypes.windll.shell32.IsUserAnAdmin():
        print("[!] Нужны права администратора: запусти терминал от имени администратора.")
        sys.exit(1)

    if args.restore:
        restore()
    else:
        spoof()


if __name__ == "__main__":
    main()
