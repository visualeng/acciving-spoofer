#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""
HWID spoofer (user-mode часть) для Windows 10/11.

Компоненты:
  guids   - MachineGuid, MachineId, HwProfileGuid, ProductId, SusClientId,
            ComputerName / Hostname
  mac     - MAC-адреса физических адаптеров (NetworkAddress + перезапуск)
  volume  - серийные номера фиксированных томов (правка загрузочного сектора)
  disk    - GPT disk GUID и MBR signature не-загрузочных дисков (diskpart)
  pci     - HardwareID / CompatibleIDs (SUBSYS + REV) для GPU / NIC / audio / USB
  monitor - EDID в реестре: серийник, PNP ID, product code, дата, 0xFF-дескриптор
  cpu     - ProcessorNameString / Identifier в HKLM\HARDWARE

Запуск от администратора:
  py hwid_spoofer.py                        # сменить всё + сохранить бэкап
  py hwid_spoofer.py --restore              # вернуть оригиналы из бэкапа
  py hwid_spoofer.py --only guids,volume    # только выбранные компоненты
  py hwid_spoofer.py --dry-run              # показать, что было бы изменено
  py hwid_spoofer.py --no-restart           # не перезапускать сетевые адаптеры
"""

import argparse
import base64
import ctypes
import json
import os
import re
import acciving_rng as secrets
import subprocess
import sys
import uuid
import winreg
from ctypes import wintypes
from datetime import datetime

BACKUP_PATH = r"C:\ProgramData\hwid_spoofer_backup.json"
BACKUP_VERSION = 3
HKLM = winreg.HKEY_LOCAL_MACHINE
WOW = winreg.KEY_WOW64_64KEY
NET_CLASS = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}"
NET_CONN_CLASS = r"SYSTEM\CurrentControlSet\Control\Network\{4d36e972-e325-11ce-bfc1-08002be10318}"
PCI_ROOT = r"SYSTEM\CurrentControlSet\Enum\PCI"
DISPLAY_ROOT = r"SYSTEM\CurrentControlSet\Enum\DISPLAY"
CPU_ROOT = r"HARDWARE\DESCRIPTION\System\CentralProcessor"
GRAPHICS_ROOTS = [
    r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers\Configuration",
    r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers\Connectivity",
]

REG_ITEMS = [
    (r"SOFTWARE\Microsoft\Cryptography", "MachineGuid"),
    (r"SOFTWARE\Microsoft\SQMClient", "MachineId"),
    (r"SYSTEM\CurrentControlSet\Control\IDConfigDB\Hardware Profiles\0001", "HwProfileGuid"),
    (r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "ProductId"),
    (r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate", "SusClientId"),
    (r"SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName", "ComputerName"),
    (r"SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName", "ComputerName"),
    (r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters", "Hostname"),
]

COMPONENTS = {
    "guids": "Windows ids: MachineGuid, MachineId, HwProfileGuid, ProductId, SusClientId, computer name",
    "mac": "MAC addresses of physical network adapters",
    "volume": "Volume serial numbers of fixed volumes (boot sector)",
    "disk": "GPT disk GUIDs and non-boot MBR disk signatures",
    "pci": "PCI HardwareID SUBSYS/REV (GPU, NIC, audio, USB) + network PnP cache",
    "monitor": "Monitor EDID data in registry (serial, PNP id, product, date)",
    "cpu": "CPU name and identifier strings in HARDWARE hive",
}

PCI_WHITELIST = {
    "{4d36e968-e325-11ce-bfc1-08002be10318}": "GPU",
    "{4d36e96c-e325-11ce-bfc1-08002be10318}": "Audio",
    "{4d36e972-e325-11ce-bfc1-08002be10318}": "NIC",
    "{36fc9e60-c465-11cf-8056-444553540000}": "USB",
    "{ca3e7ab9-b4c3-4ae6-8251-579ef933890f}": "Camera",
}

CPU_NAMES = {
    "intel": [
        "Intel(R) Core(TM) i5-10400 CPU @ 2.90GHz",
        "Intel(R) Core(TM) i7-10700K CPU @ 3.80GHz",
        "Intel(R) Core(TM) i9-10900F CPU @ 2.80GHz",
        "Intel(R) Core(TM) i5-11400F CPU @ 2.60GHz",
        "Intel(R) Core(TM) i7-11700 CPU @ 2.50GHz",
    ],
    "amd": [
        "AMD Ryzen 5 5600X 6-Core Processor",
        "AMD Ryzen 7 5800X 8-Core Processor",
        "AMD Ryzen 5 3600 6-Core Processor",
        "AMD Ryzen 7 3700X 8-Core Processor",
    ],
}

EDID_MAGIC = b"\x00\xff\xff\xff\xff\xff\xff\x00"
EDID_SERIAL_CHARS = "0123456789ABCDEFGHJKLMNPQRSTUVWXYZ"

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_READ = 0x1
FILE_SHARE_WRITE = 0x2
OPEN_EXISTING = 3
FILE_BEGIN = 0
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
IOCTL_DISK_SET_VOLUME_INFORMATION = 0x0007005C
FSCTL_LOCK_VOLUME = 0x00090018
FSCTL_UNLOCK_VOLUME = 0x0009001C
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
k32.ReadFile.argtypes = [
    wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID,
]
k32.ReadFile.restype = wintypes.BOOL
k32.WriteFile.argtypes = [
    wintypes.HANDLE, wintypes.LPCVOID, wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID,
]
k32.WriteFile.restype = wintypes.BOOL
k32.SetFilePointer.argtypes = [
    wintypes.HANDLE, wintypes.LONG, ctypes.POINTER(wintypes.LONG), wintypes.DWORD,
]
k32.SetFilePointer.restype = wintypes.DWORD
k32.FlushFileBuffers.argtypes = [wintypes.HANDLE]
k32.FlushFileBuffers.restype = wintypes.BOOL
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


def _run_ps(ps, timeout=30):
    try:
        return subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout,
        )
    except Exception:
        return None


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


def reg_enum_subkeys(path):
    names = []
    try:
        with winreg.OpenKey(HKLM, path, 0, winreg.KEY_READ | WOW) as key:
            i = 0
            while True:
                try:
                    names.append(winreg.EnumKey(key, i))
                    i += 1
                except OSError:
                    break
    except OSError:
        pass
    return names


def reg_enum_values(path):
    out = []
    try:
        with winreg.OpenKey(HKLM, path, 0, winreg.KEY_READ | WOW) as key:
            i = 0
            while True:
                try:
                    name, value, typ = winreg.EnumValue(key, i)
                    i += 1
                except OSError:
                    break
                out.append((name, value, typ))
    except OSError:
        pass
    return out


def _walk_reg_values(root):
    stack = [root]
    while stack:
        path = stack.pop()
        for name, value, typ in reg_enum_values(path):
            yield path, name, value, typ
        for sub in reg_enum_subkeys(path):
            stack.append(path + "\\" + sub)


def _grant_reg_write(subkey):
    p = subkey.replace("'", "''")
    ps = (
        "$p='" + p + "'; "
        "try { "
        "$k=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($p,"
        "[Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,"
        "[System.Security.AccessControl.RegistryRights]::TakeOwnership); "
        "$a=$k.GetAccessControl(); "
        "$a.SetOwner([System.Security.Principal.NTAccount]'BUILTIN\\Administrators'); "
        "$k.SetAccessControl($a); $k.Close(); "
        "$k=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($p,"
        "[Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,"
        "[System.Security.AccessControl.RegistryRights]::ChangePermissions); "
        "$a=$k.GetAccessControl(); "
        "$r=New-Object System.Security.AccessControl.RegistryAccessRule("
        "[System.Security.Principal.NTAccount]'BUILTIN\\Administrators','FullControl','Allow'); "
        "$a.SetAccessRule($r); $k.SetAccessControl($a); $k.Close(); "
        "} catch {}"
    )
    _run_ps(ps, timeout=20)


def reg_set_auto(path, name, value, typ=winreg.REG_SZ):
    try:
        reg_set(path, name, value, typ)
    except PermissionError:
        _grant_reg_write(path)
        reg_set(path, name, value, typ)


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
    computer = "DESKTOP-" + "".join(
        secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") for _ in range(7)
    )
    out = []
    for path, name in REG_ITEMS:
        if name == "MachineGuid":
            value = new_machine_guid()
        elif name in ("MachineId", "HwProfileGuid", "SusClientId"):
            value = new_braced_guid()
        elif name == "ProductId":
            value = new_product_id()
        elif name in ("ComputerName", "Hostname"):
            value = computer
        else:
            value = new_machine_guid()
        out.append((path, name, value))
    return out


# ---------------------------------------------------------------- сеть

def _physical_adapter_guids():
    ps = "Get-NetAdapter -Physical -ErrorAction SilentlyContinue | ForEach-Object { $_.InterfaceGuid }"
    r = _run_ps(ps)
    if r is None or r.returncode != 0:
        return None
    guids = {line.strip().strip("{}").lower() for line in r.stdout.splitlines() if line.strip()}
    return guids or None


def list_net_adapters(physical_only=True):
    physical = _physical_adapter_guids() if physical_only else None
    out = []
    for sub in reg_enum_subkeys(NET_CLASS):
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
    _run_ps(ps, timeout=60)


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


def get_volume_fs(drive="C"):
    fsbuf = ctypes.create_unicode_buffer(261)
    serial = wintypes.DWORD()
    maxlen = wintypes.DWORD()
    flags = wintypes.DWORD()
    ok = k32.GetVolumeInformationW(
        f"{drive}:\\", None, 0, ctypes.byref(serial),
        ctypes.byref(maxlen), ctypes.byref(flags), fsbuf, 261,
    )
    return fsbuf.value if ok else None


def _open_volume(drive, write=False):
    access = GENERIC_READ | (GENERIC_WRITE if write else 0)
    h = k32.CreateFileW(
        f"\\\\.\\{drive}:", access, FILE_SHARE_READ | FILE_SHARE_WRITE,
        None, OPEN_EXISTING, 0, None,
    )
    if not h or h == INVALID_HANDLE_VALUE:
        raise ctypes.WinError(ctypes.get_last_error())
    return h


def _read_boot_sector(h):
    k32.SetFilePointer(h, 0, None, FILE_BEGIN)
    buf = ctypes.create_string_buffer(512)
    read = wintypes.DWORD(0)
    if not k32.ReadFile(h, buf, 512, ctypes.byref(read), None):
        raise ctypes.WinError(ctypes.get_last_error())
    return bytearray(buf.raw[:read.value])


def _boot_fs_info(bs):
    """-> (fs_name, serial_offset, serial_size) по загрузочному сектору тома."""
    if len(bs) < 512:
        return None
    if bs[3:7] == b"NTFS":
        return ("NTFS", 0x48, 8)
    if bs[3:8] == b"EXFAT":
        return ("exFAT", 0x64, 4)
    if bs[0x52:0x57] == b"FAT32":
        return ("FAT32", 0x43, 4)
    if bs[0x36:0x39] == b"FAT":
        return ("FAT", 0x27, 4)
    return None


def read_volume_serial(drive):
    """-> {"fs", "offset", "size", "value"} или None (нужен админ)."""
    h = _open_volume(drive, write=False)
    try:
        bs = _read_boot_sector(h)
    finally:
        k32.CloseHandle(h)
    info = _boot_fs_info(bs)
    if not info:
        return None
    fs, off, size = info
    return {
        "fs": fs,
        "offset": off,
        "size": size,
        "value": int.from_bytes(bs[off:off + size], "little"),
    }


def write_volume_serial(drive, value):
    """Правит поле серийника прямо в загрузочном секторе тома. -> (ok, fs_name)."""
    h = _open_volume(drive, write=True)
    locked = False
    try:
        ret = wintypes.DWORD(0)
        if k32.DeviceIoControl(
            h, FSCTL_LOCK_VOLUME, None, 0, None, 0, ctypes.byref(ret), None
        ):
            locked = True
        bs = _read_boot_sector(h)
        info = _boot_fs_info(bs)
        if not info:
            raise OSError("неизвестная файловая система в загрузочном секторе")
        fs, off, size = info
        mask = (1 << (size * 8)) - 1
        bs[off:off + size] = (int(value) & mask).to_bytes(size, "little")
        k32.SetFilePointer(h, 0, None, FILE_BEGIN)
        data = bytes(bs)
        written = wintypes.DWORD(0)
        if not k32.WriteFile(h, data, len(data), ctypes.byref(written), None):
            raise ctypes.WinError(ctypes.get_last_error())
        k32.FlushFileBuffers(h)
        return True, fs
    finally:
        if locked:
            ret = wintypes.DWORD(0)
            k32.DeviceIoControl(
                h, FSCTL_UNLOCK_VOLUME, None, 0, None, 0, ctypes.byref(ret), None
            )
        k32.CloseHandle(h)


def _volume_snapshot(drive):
    try:
        info = read_volume_serial(drive)
        if info:
            return info
    except OSError:
        pass
    low = get_volume_serial(drive)
    return {"fs": "?", "offset": 0, "size": 4, "value": low if low is not None else 0}


# ---------------------------------------------------------------- диски

def _run_diskpart(lines):
    tmp = os.path.join(os.environ.get("TEMP", r"C:\Windows\Temp"), f"acciving_dp_{os.getpid()}.txt")
    try:
        with open(tmp, "w", encoding="ascii") as f:
            f.write("\r\n".join(lines) + "\r\n")
        r = subprocess.run(["diskpart", "/s", tmp], capture_output=True, timeout=90)
        return r.returncode
    except Exception:
        return -1
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass


def _get_disks():
    ps = (
        "Get-Disk -ErrorAction SilentlyContinue | "
        "Select-Object Number,PartitionStyle,Signature,Guid,IsBoot,IsSystem,BusType,FriendlyName | "
        "ConvertTo-Json -Compress"
    )
    r = _run_ps(ps, timeout=30)
    if r is None or r.returncode != 0 or not r.stdout.strip():
        return []
    try:
        data = json.loads(r.stdout)
    except ValueError:
        return []
    if isinstance(data, dict):
        data = [data]
    return data


def _disk_by_number(num):
    for d in _get_disks():
        try:
            if int(d.get("Number")) == int(num):
                return d
        except (TypeError, ValueError):
            continue
    return None


def _disk_guid(d):
    return (d.get("Guid") or "").strip("{}").strip().lower()


def _disk_sig(d):
    try:
        return f"{int(d.get('Signature') or 0):08X}"
    except (TypeError, ValueError):
        return ""


def _snapshot_disk():
    out = {"gpt": {}, "mbr": {}}
    for d in _get_disks():
        try:
            num = str(int(d.get("Number")))
        except (TypeError, ValueError):
            continue
        style = (d.get("PartitionStyle") or "").upper()
        if style == "GPT":
            guid = _disk_guid(d)
            if guid:
                out["gpt"][num] = guid
        elif style == "MBR":
            sig = _disk_sig(d)
            if sig:
                out["mbr"][num] = sig
    return out


# ---------------------------------------------------------------- PCI / PNP

def _reg_get_multi(path, name):
    try:
        with winreg.OpenKey(HKLM, path, 0, winreg.KEY_READ | WOW) as key:
            value, _typ = winreg.QueryValueEx(key, name)
    except FileNotFoundError:
        return None
    if isinstance(value, str):
        return [value]
    return list(value)


def _iter_pci_devices():
    for vendev in reg_enum_subkeys(PCI_ROOT):
        if not re.match(r"^VEN_[0-9A-Fa-f]{4}&DEV_[0-9A-Fa-f]{4}", vendev):
            continue
        vpath = PCI_ROOT + "\\" + vendev
        for inst in reg_enum_subkeys(vpath):
            yield vendev, inst, vpath + "\\" + inst


def _iter_network_connections():
    for cg in reg_enum_subkeys(NET_CONN_CLASS):
        cpath = NET_CONN_CLASS + "\\" + cg + "\\Connection"
        pnp = reg_get(cpath, "PnPInstanceId")
        if pnp:
            yield cpath, pnp


def _rewrite_pnp_id(text, subsys, rev):
    text = re.sub(r"SUBSYS_[0-9A-Fa-f]{8}", "SUBSYS_" + subsys, text)
    text = re.sub(r"REV_[0-9A-Fa-f]{2}", "REV_" + rev, text)
    return text


def _snapshot_pci():
    out = {}
    for _vendev, _inst, path in _iter_pci_devices():
        cg = (reg_get(path, "ClassGUID") or "").lower()
        if cg not in PCI_WHITELIST:
            continue
        hwid = _reg_get_multi(path, "HardwareID")
        compat = _reg_get_multi(path, "CompatibleIDs")
        if not hwid or len(hwid) < 2:
            continue
        if not any("SUBSYS_" in s or "REV_" in s for s in hwid + (compat or [])):
            continue
        out[path] = {"HardwareID": hwid, "CompatibleIDs": compat}
    return out


def _snapshot_network_pnp():
    return {cpath: pnp for cpath, pnp in _iter_network_connections()}


# ---------------------------------------------------------------- EDID

def _edid_set_text(blk, off, text):
    raw = text.encode("ascii", "replace")[:13]
    if len(raw) < 13:
        raw = raw + b"\x0a" + b" " * (12 - len(raw))
    blk[off + 5:off + 18] = raw


def _patch_edid_block(src):
    if len(src) < 128 or src[:8] != EDID_MAGIC:
        return None
    blk = bytearray(src[:128])
    a, b, c = (secrets.randbelow(26) + 1 for _ in range(3))
    mfg = (a << 10) | (b << 5) | c
    blk[8] = (mfg >> 8) & 0xFF
    blk[9] = mfg & 0xFF
    product = secrets.randbelow(0xFFFE) + 1
    blk[10] = product & 0xFF
    blk[11] = (product >> 8) & 0xFF
    serial = secrets.randbelow(0xFFFFFFFE) + 1
    blk[12:16] = serial.to_bytes(4, "little")
    blk[16] = secrets.randbelow(52) + 1
    blk[17] = secrets.randbelow(8) + 28  # 2018..2025
    for off in (54, 72, 90, 108):
        if blk[off:off + 4] == b"\x00\x00\x00\xff":
            text = "".join(secrets.choice(EDID_SERIAL_CHARS) for _ in range(12))
            _edid_set_text(blk, off, text)
    blk[127] = (-sum(blk[:127])) & 0xFF
    return bytes(blk)


def _patch_edid_blob(blob, mapping):
    data = bytearray(blob)
    pos = 0
    changed = False
    while True:
        idx = data.find(EDID_MAGIC, pos)
        if idx < 0 or idx + 128 > len(data):
            break
        orig = bytes(data[idx:idx + 128])
        new = mapping.get(orig)
        if new is None:
            new = _patch_edid_block(orig)
            if new is None:
                pos = idx + 8
                continue
            mapping[orig] = new
        data[idx:idx + 128] = new
        changed = True
        pos = idx + 128
    return bytes(data), changed


def _iter_edid_values():
    for path, name, value, _typ in _walk_reg_values(DISPLAY_ROOT):
        if name.upper() in ("EDID", "BADEDID") and isinstance(value, (bytes, bytearray)):
            if bytes(value[:8]) == EDID_MAGIC:
                yield path, name, bytes(value)


def _iter_graphics_cache_values():
    for root in GRAPHICS_ROOTS:
        for path, name, value, _typ in _walk_reg_values(root):
            if isinstance(value, (bytes, bytearray)) and EDID_MAGIC in bytes(value):
                yield path, name, bytes(value)


def _snapshot_edid():
    out = {}
    for path, name, blob in _iter_edid_values():
        out[f"{path}|{name}"] = base64.b64encode(blob).decode("ascii")
    for path, name, blob in _iter_graphics_cache_values():
        out[f"{path}|{name}"] = base64.b64encode(blob).decode("ascii")
    return out


def _edid_summary(blob):
    if len(blob) < 128:
        return None
    product = int.from_bytes(blob[10:12], "little")
    serial = int.from_bytes(blob[12:16], "little")
    ascii_serial = ""
    for off in (54, 72, 90, 108):
        if blob[off:off + 4] == b"\x00\x00\x00\xff":
            raw = blob[off + 5:off + 18].split(b"\x0a")[0].split(b"\x00")[0].strip()
            ascii_serial = raw.decode("ascii", "replace")
    return f"serial={serial:08X} ascii={ascii_serial or '-'} product={product:04X}"


# ---------------------------------------------------------------- CPU

def _cpu_instances():
    for sub in reg_enum_subkeys(CPU_ROOT):
        if sub.isdigit():
            yield CPU_ROOT + "\\" + sub


def _cpu_new_values(vendor):
    if "AMD" in (vendor or "").upper():
        name = secrets.choice(CPU_NAMES["amd"])
        ident = f"AMD64 Family 25 Model {secrets.randbelow(0x60) + 1} Stepping {secrets.randbelow(9) + 1}"
    else:
        name = secrets.choice(CPU_NAMES["intel"])
        ident = f"Intel64 Family 6 Model {secrets.randbelow(0xC0) + 0x20} Stepping {secrets.randbelow(9) + 1}"
    return {"ProcessorNameString": name, "Identifier": ident}


def _snapshot_cpu():
    out = {}
    for path in _cpu_instances():
        for name in ("ProcessorNameString", "Identifier"):
            value = reg_get(path, name)
            if value is not None:
                out[f"{path}|{name}"] = value
    return out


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
    for key in ("registry", "mac", "volumes", "disk", "pci", "network_pnp", "edid", "cpu"):
        if not isinstance(data.get(key), dict):
            data[key] = {}
    data.setdefault("created_at", None)
    if not isinstance(data.get("version"), int):
        data["version"] = 1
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


def _upgrade_backup(backup):
    """Дополняет старый бэкап (v1/v2) новыми разделами, не трогая оригиналы."""
    if backup.get("version", 0) >= BACKUP_VERSION:
        return False
    fresh = snapshot()
    for key in ("disk", "pci", "network_pnp", "edid", "cpu"):
        if not backup.get(key):
            backup[key] = fresh.get(key, {})
    for drive, info in list((backup.get("volumes") or {}).items()):
        if isinstance(info, int):
            try:
                cur = read_volume_serial(drive)
                if cur and cur["size"] == 8:
                    full = (cur["value"] & ~0xFFFFFFFF) | (info & 0xFFFFFFFF)
                    backup["volumes"][drive] = {
                        "fs": cur["fs"], "offset": cur["offset"], "size": 8, "value": full,
                    }
            except OSError:
                pass
    if not backup.get("created_at"):
        backup["created_at"] = fresh.get("created_at")
    backup["version"] = BACKUP_VERSION
    return True


def snapshot():
    snap = {
        "version": BACKUP_VERSION,
        "created_at": datetime.now().isoformat(timespec="seconds"),
        "registry": {},
        "mac": {},
        "volumes": {},
        "disk": {},
        "pci": {},
        "network_pnp": {},
        "edid": {},
        "cpu": {},
    }
    for path, name in REG_ITEMS:
        snap["registry"][f"{path}|{name}"] = reg_get(path, name)
    for path, desc, old in list_net_adapters():
        snap["mac"][path] = {"desc": desc, "NetworkAddress": old}
    for drive in list_fixed_drives():
        snap["volumes"][drive] = _volume_snapshot(drive)
    snap["disk"] = _snapshot_disk()
    snap["pci"] = _snapshot_pci()
    snap["network_pnp"] = _snapshot_network_pnp()
    snap["edid"] = _snapshot_edid()
    snap["cpu"] = _snapshot_cpu()
    return snap


# ---------------------------------------------------------------- применение

def _normalize_components(components):
    if components is None:
        return list(COMPONENTS)
    return [c for c in components if c in COMPONENTS]


def _short_path(path):
    parts = path.split("\\")
    return "\\".join(parts[-2:]) if len(parts) >= 2 else path


def _spoof_guids(dry_run, log):
    ok = True
    for path, name, value in generate_reg_values():
        if dry_run:
            log(f"[~] {name} -> {value}")
            continue
        try:
            reg_set_auto(path, name, value, winreg.REG_SZ)
            log(f"[+] {name} = {value}")
        except OSError as e:
            log(f"[!] {name} не записался: {e}")
            ok = False
    return ok


def _spoof_mac(dry_run, log, restart):
    ok = True
    adapters = list_net_adapters()
    if not adapters:
        log("[!] физических сетевых адаптеров не найдено")
        return False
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
            ok = False
    if not dry_run and restart:
        restart_adapters()
        log("[i] адаптеры перезапущены")
    return ok


def _spoof_volumes(dry_run, log):
    drives = list_fixed_drives()
    if not drives:
        log("[!] фиксированных томов не найдено")
        return False
    ok = True
    for drive in drives:
        try:
            info = read_volume_serial(drive)
        except OSError as e:
            if dry_run:
                info = None
            else:
                log(f"[!] Volume {drive}: {e}")
                ok = False
                continue
        size = info["size"] if info else 8
        new = secrets.randbits(size * 8) or 0x1234ABCD
        if dry_run:
            log(f"[~] Volume {drive}: -> {new:0{size * 2}X}")
            continue
        try:
            _ok, fs = write_volume_serial(drive, new)
            check = read_volume_serial(drive)
            got = check["value"] if check else None
            if got is not None and (got & ((1 << (size * 8)) - 1)) == (new & ((1 << (size * 8)) - 1)):
                log(f"[+] Volume {drive}: ({fs}) -> {new:0{size * 2}X}")
            else:
                log(f"[!] Volume {drive}: записалось, но чтение вернуло другое значение")
                ok = False
        except OSError as e:
            log(f"[!] Volume {drive}: {e}")
            ok = False
    return ok


def _spoof_disk(dry_run, log):
    disks = _get_disks()
    if not disks:
        log("[!] не удалось получить список дисков (Get-Disk)")
        return False
    ok = True
    for d in disks:
        try:
            num = int(d.get("Number"))
        except (TypeError, ValueError):
            continue
        style = (d.get("PartitionStyle") or "").upper()
        if style == "GPT":
            new = str(uuid.uuid4())
            if dry_run:
                log(f"[~] Disk {num} GPT GUID -> {new}")
                continue
            rc = _run_diskpart([f"select disk {num}", f"uniqueid disk id={new}"])
            cur = _disk_by_number(num)
            if rc == 0 and cur and _disk_guid(cur) == new.lower():
                log(f"[+] Disk {num} GPT GUID -> {new}")
            else:
                log(f"[!] Disk {num} GPT GUID не сменился (rc={rc})")
                ok = False
        elif style == "MBR":
            if d.get("IsBoot") or d.get("IsSystem"):
                log(f"[i] Disk {num} MBR: загрузочный диск — пропуск (смена signature ломает загрузку)")
                continue
            new = f"{secrets.randbits(32) or 0x1234ABCD:08x}"
            if dry_run:
                log(f"[~] Disk {num} MBR signature -> {new}")
                continue
            rc = _run_diskpart([f"select disk {num}", f"uniqueid disk id={new}"])
            cur = _disk_by_number(num)
            if rc == 0 and cur and _disk_sig(cur) == new.upper():
                log(f"[+] Disk {num} MBR signature -> {new.upper()}")
            else:
                log(f"[!] Disk {num} MBR signature не сменился (rc={rc})")
                ok = False
        else:
            log(f"[i] Disk {num}: {style or 'unknown'} — пропуск")
    return ok


def _spoof_pci(dry_run, log):
    ok = True
    pnp_map = {}
    touched = 0
    for vendev, inst, path in _iter_pci_devices():
        cg = (reg_get(path, "ClassGUID") or "").lower()
        label = PCI_WHITELIST.get(cg)
        if not label:
            continue
        hwid = _reg_get_multi(path, "HardwareID")
        compat = _reg_get_multi(path, "CompatibleIDs")
        if not hwid or len(hwid) < 2:
            continue
        strings = list(hwid) + list(compat or [])
        if not any("SUBSYS_" in s or "REV_" in s for s in strings):
            continue
        touched += 1
        subsys = secrets.token_hex(4).upper()
        rev = secrets.token_hex(1).upper()
        new_hwid = [_rewrite_pnp_id(s, subsys, rev) for s in hwid]
        new_compat = [_rewrite_pnp_id(s, subsys, rev) for s in (compat or [])] if compat else None
        pnp_map[(vendev.upper(), inst.upper())] = (subsys, rev)
        if dry_run:
            log(f"[~] PCI {label} {vendev} [{inst[:14]}] -> SUBSYS_{subsys} REV_{rev}")
            continue
        try:
            reg_set_auto(path, "HardwareID", new_hwid, winreg.REG_MULTI_SZ)
            if new_compat is not None:
                reg_set_auto(path, "CompatibleIDs", new_compat, winreg.REG_MULTI_SZ)
            log(f"[+] PCI {label} {vendev} [{inst[:14]}] -> SUBSYS_{subsys} REV_{rev}")
        except OSError as e:
            log(f"[!] PCI {label} {vendev} [{inst[:14]}]: {e}")
            ok = False
    if touched == 0:
        log("[!] подходящих PCI-устройств не найдено")
        return False

    for cpath, pnp in _iter_network_connections():
        parts = pnp.split("\\")
        if len(parts) < 3 or parts[0].upper() != "PCI":
            continue
        vendev = parts[1].upper()
        inst = parts[2].upper()
        pair = pnp_map.get((vendev, inst))
        if not pair:
            continue
        subsys, rev = pair
        new_parts = list(parts)
        new_parts[1] = _rewrite_pnp_id(parts[1], subsys, rev)
        new_pnp = "\\".join(new_parts)
        if new_pnp == pnp:
            continue
        if dry_run:
            log(f"[~] Net PnP cache {vendev[:17]} -> SUBSYS_{subsys} REV_{rev}")
            continue
        try:
            reg_set_auto(cpath, "PnPInstanceId", new_pnp, winreg.REG_SZ)
            log(f"[+] Net PnP cache {_short_path(cpath)} обновлён")
        except OSError as e:
            log(f"[!] Net PnP cache {_short_path(cpath)}: {e}")
            ok = False
    return ok


def _spoof_monitor(dry_run, log):
    mapping = {}
    targets = {}
    for path, name, blob in _iter_edid_values():
        new_blob, changed = _patch_edid_blob(blob, mapping)
        if changed:
            targets[(path, name)] = new_blob
    for path, name, blob in _iter_graphics_cache_values():
        new_blob, changed = _patch_edid_blob(blob, mapping)
        if changed:
            targets[(path, name)] = new_blob
    if not targets:
        log("[!] EDID в реестре не найден (монитор не определён?)")
        return False
    ok = True
    for (path, name), new_blob in targets.items():
        tag = f"{_short_path(path)}\\{name}"
        if dry_run:
            log(f"[~] EDID {tag}: {len(new_blob)} байт -> серийник / PNP ID / product обновлены")
            continue
        try:
            reg_set_auto(path, name, new_blob, winreg.REG_BINARY)
            log(f"[+] EDID {tag} обновлён")
        except OSError as e:
            log(f"[!] EDID {tag}: {e}")
            ok = False
    return ok


def _spoof_cpu(dry_run, log):
    paths = list(_cpu_instances())
    if not paths:
        log("[!] ключи CentralProcessor не найдены")
        return False
    values = _cpu_new_values(reg_get(paths[0], "VendorIdentifier"))
    ok = True
    for path in paths:
        for name, value in values.items():
            if dry_run:
                log(f"[~] CPU {name} -> {value}")
                continue
            try:
                reg_set_auto(path, name, value, winreg.REG_SZ)
                log(f"[+] CPU {name} = {value}")
            except OSError as e:
                log(f"[!] CPU {name}: {e}")
                ok = False
    return ok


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
        elif _upgrade_backup(backup):
            save_backup(backup)
            log(f"[i] старый бэкап дополнен новыми разделами: {BACKUP_PATH}")
        else:
            log(f"[i] бэкап уже есть, оригиналы не перезаписываю: {BACKUP_PATH}")
    else:
        log("[i] dry-run: бэкап не создаётся, ничего не записывается")

    ok_all = True
    if "guids" in comps:
        res = _spoof_guids(dry_run, log)
        ok_all = ok_all and res
    if "mac" in comps:
        res = _spoof_mac(dry_run, log, restart)
        ok_all = ok_all and res
    if "volume" in comps:
        res = _spoof_volumes(dry_run, log)
        ok_all = ok_all and res
    if "disk" in comps:
        res = _spoof_disk(dry_run, log)
        ok_all = ok_all and res
    if "pci" in comps:
        res = _spoof_pci(dry_run, log)
        ok_all = ok_all and res
    if "monitor" in comps:
        res = _spoof_monitor(dry_run, log)
        ok_all = ok_all and res
    if "cpu" in comps:
        res = _spoof_cpu(dry_run, log)
        ok_all = ok_all and res

    if dry_run:
        log("[i] dry-run завершён.")
        return True
    log("[i] готово. Часть изменений (computer name, disk, EDID, PCI) применится после перезапуска winmgmt/системы.")
    if not ok_all:
        log("[!] завершено с ошибками — бэкап оригиналов сохранён.")
    return ok_all


# ---------------------------------------------------------------- откат

def _restore_registry_blobs(items, log, label):
    ok = True
    for key, b64 in (items or {}).items():
        path, name = key.rsplit("|", 1)
        tag = f"{_short_path(path)}\\{name}"
        try:
            reg_set_auto(path, name, base64.b64decode(b64), winreg.REG_BINARY)
            log(f"[+] {label} {tag} восстановлен")
        except OSError as e:
            log(f"[!] {label} {tag}: {e}")
            ok = False
    return ok


def _restore_strings(items, log, label, typ=winreg.REG_SZ):
    ok = True
    for key, value in (items or {}).items():
        path, name = key.rsplit("|", 1)
        try:
            reg_set_auto(path, name, value, typ)
            log(f"[+] {label} {name} восстановлен")
        except OSError as e:
            log(f"[!] {label} {name}: {e}")
            ok = False
    return ok


def _restore_volumes(backup, log):
    ok = True
    for drive, info in (backup.get("volumes") or {}).items():
        if isinstance(info, dict):
            value = info.get("value")
        else:
            value = info
        if value is None:
            continue
        try:
            _ok, _fs = write_volume_serial(drive, int(value))
            log(f"[+] Volume {drive}: восстановлен")
        except OSError as e:
            log(f"[!] Volume {drive}: {e}")
            ok = False
    return ok


def _restore_disk(backup, log):
    ok = True
    info = backup.get("disk") or {}
    for num, guid in (info.get("gpt") or {}).items():
        if not guid:
            continue
        rc = _run_diskpart([f"select disk {num}", f"uniqueid disk id={guid.strip('{}')}"])
        if rc == 0:
            log(f"[+] Disk {num} GPT GUID восстановлен")
        else:
            log(f"[!] Disk {num} GPT GUID: diskpart rc={rc}")
            ok = False
    for num, sig in (info.get("mbr") or {}).items():
        if not sig:
            continue
        rc = _run_diskpart([f"select disk {num}", f"uniqueid disk id={sig}"])
        if rc == 0:
            log(f"[+] Disk {num} MBR signature восстановлен")
        else:
            log(f"[!] Disk {num} MBR signature: diskpart rc={rc}")
            ok = False
    return ok


def _restore_pci(backup, log):
    ok = True
    for path, entry in (backup.get("pci") or {}).items():
        tag = _short_path(path)
        try:
            if entry.get("HardwareID"):
                reg_set_auto(path, "HardwareID", entry["HardwareID"], winreg.REG_MULTI_SZ)
            if entry.get("CompatibleIDs"):
                reg_set_auto(path, "CompatibleIDs", entry["CompatibleIDs"], winreg.REG_MULTI_SZ)
            log(f"[+] PCI {tag} восстановлен")
        except OSError as e:
            log(f"[!] PCI {tag}: {e}")
            ok = False
    for cpath, pnp in (backup.get("network_pnp") or {}).items():
        try:
            reg_set_auto(cpath, "PnPInstanceId", pnp, winreg.REG_SZ)
        except OSError as e:
            log(f"[!] Net PnP cache {_short_path(cpath)}: {e}")
            ok = False
    return ok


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
                    reg_set_auto(path, name, value, winreg.REG_SZ)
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
        res = _restore_volumes(backup, log)
        ok_all = ok_all and res
    if "disk" in comps:
        res = _restore_disk(backup, log)
        ok_all = ok_all and res
    if "pci" in comps:
        res = _restore_pci(backup, log)
        ok_all = ok_all and res
    if "monitor" in comps:
        res = _restore_registry_blobs(backup.get("edid"), log, "EDID")
        ok_all = ok_all and res
    if "cpu" in comps:
        res = _restore_strings(backup.get("cpu"), log, "CPU")
        ok_all = ok_all and res

    if "mac" in comps and restart and ok_all:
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


# ---------------------------------------------------------------- статус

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
        try:
            info = read_volume_serial(drive)
            if info:
                lines.append(f"    Volume {drive}: {info['fs']} serial = {info['value']:0{info['size'] * 2}X}")
            else:
                lines.append(f"    Volume {drive}: serial = unknown fs")
        except OSError:
            serial = get_volume_serial(drive)
            shown = f"{serial:08X}" if serial is not None else "unknown"
            lines.append(f"    Volume {drive}: serial = {shown}")
    disks = _get_disks()
    if disks:
        lines.append("[i] disks:")
        for d in disks:
            style = (d.get("PartitionStyle") or "?").upper()
            if style == "GPT":
                ident = (d.get("Guid") or "?")
            elif style == "MBR":
                ident = f"signature {_disk_sig(d) or '?'}"
            else:
                ident = "?"
            lines.append(
                f"    disk {d.get('Number')}: {style} {ident} boot={bool(d.get('IsBoot'))} "
                f"{str(d.get('FriendlyName') or '')[:32]}"
            )
    for _path, _name, blob in _iter_edid_values():
        summary = _edid_summary(blob)
        if summary:
            lines.append(f"[i] monitor: {summary}")
            break
    for path in _cpu_instances():
        name = reg_get(path, "ProcessorNameString")
        if name:
            lines.append(f"[i] cpu: {name}")
            break
    return lines


def main():
    parser = argparse.ArgumentParser(description="User-mode HWID spoofer for Windows")
    parser.add_argument("--restore", action="store_true", help="вернуть оригинальные значения из бэкапа")
    parser.add_argument("--only", default="", help="компоненты через запятую: " + ",".join(COMPONENTS))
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

    if not args.dry_run and not is_admin() and sys.stdout.isatty() and not os.environ.get("ACCIVING_NO_ELEVATE"):
        try:
            import acciving_ops as ops
            if ops.relaunch_as_admin():
                sys.exit(0)
        except Exception:
            pass

    if args.restore:
        ok = restore(comps, restart=not args.no_restart)
    else:
        ok = spoof(comps, restart=not args.no_restart, dry_run=args.dry_run)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
