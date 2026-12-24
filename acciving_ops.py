#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Acciving Ops: profiles, persistence, cleaner, verify, restore points, updates, storage extras."""

import base64
import ctypes
import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
import time
import uuid
import winreg
from datetime import datetime

import hwid_spoofer as hw

APP_NAME = "Acciving"
VERSION = "7.1.2"
REPO = "visualeng/acciving-spoofer"
TASK_NAME = "AccivingSpooferReapply"
HKLM = winreg.HKEY_LOCAL_MACHINE
WOW = winreg.KEY_WOW64_64KEY


def _base_dir():
    first = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), APP_NAME)
    try:
        os.makedirs(first, exist_ok=True)
        probe = os.path.join(first, ".write_test")
        with open(probe, "a"):
            pass
        os.remove(probe)
        return first
    except OSError:
        second = os.path.join(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")), APP_NAME)
        os.makedirs(second, exist_ok=True)
        return second


DATA_DIR = _base_dir()
REPORTS_DIR = os.path.join(DATA_DIR, "reports")
PROFILES_DIR = os.path.join(DATA_DIR, "profiles")
BACKUPS_DIR = os.path.join(DATA_DIR, "backups")
CONFIG_PATH = os.path.join(DATA_DIR, "config.json")
STORAGE_BACKUP = os.path.join(DATA_DIR, "storage_backup.json")


def _ensure_dirs():
    for d in (REPORTS_DIR, PROFILES_DIR, BACKUPS_DIR):
        try:
            os.makedirs(d, exist_ok=True)
        except OSError:
            pass


def _ps(ps_cmd, timeout=90):
    try:
        return subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command",
             "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; " + ps_cmd],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout,
        )
    except Exception:
        return None


def _ps_json(ps_cmd, timeout=90):
    r = _ps(ps_cmd, timeout=timeout)
    if r is None or r.returncode != 0 or not r.stdout or not r.stdout.strip():
        return None
    try:
        return json.loads(r.stdout)
    except ValueError:
        return None


# ---------------------------------------------------------------- config

def load_config():
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_config(data):
    _ensure_dirs()
    try:
        with open(CONFIG_PATH, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
    except OSError:
        pass


# ---------------------------------------------------------------- elevation

def relaunch_as_admin(extra_args=None):
    if os.name != "nt":
        return False
    if getattr(sys, "frozen", False):
        exe = sys.executable
        params = sys.argv[1:] + list(extra_args or [])
    else:
        exe = sys.executable
        params = [os.path.abspath(sys.argv[0])] + sys.argv[1:] + list(extra_args or [])
    try:
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, subprocess.list2cmdline(params), None, 1)
        return int(rc) > 32
    except Exception:
        return False


# ---------------------------------------------------------------- profiles

def _profile_path(name):
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", name.strip())
    if not safe:
        safe = "profile"
    return os.path.join(PROFILES_DIR, safe + ".json")


def capture_identity(components=None):
    """Считывает текущие значения из реестра — сырьё для профиля идентичности."""
    _ensure_dirs()
    comps = list(components or hw.COMPONENTS.keys())
    values = {"registry": {}, "mac": {}, "pci": {}, "network_pnp": {}, "edid": {}, "cpu": {}}
    for path, name in hw.REG_ITEMS:
        value = hw.reg_get(path, name)
        if value is not None:
            values["registry"][f"{path}|{name}"] = value
    try:
        for path, _desc, cur in hw.list_net_adapters():
            if cur:
                values["mac"][path] = cur
    except Exception:
        pass
    for _v, _i, path in hw._iter_pci_devices():
        cg = (hw.reg_get(path, "ClassGUID") or "").lower()
        if cg not in hw.PCI_WHITELIST:
            continue
        hwid = hw._reg_get_multi(path, "HardwareID")
        if not hwid:
            continue
        compat = hw._reg_get_multi(path, "CompatibleIDs")
        values["pci"][path] = {"HardwareID": hwid, "CompatibleIDs": compat}
    for cpath, pnp in hw._iter_network_connections():
        values["network_pnp"][cpath] = pnp
    for path, name, blob in hw._iter_edid_values():
        values["edid"][f"{path}|{name}"] = base64.b64encode(blob).decode("ascii")
    for path, name, blob in hw._iter_graphics_cache_values():
        values["edid"][f"{path}|{name}"] = base64.b64encode(blob).decode("ascii")
    for path in hw._cpu_instances():
        for name in ("ProcessorNameString", "Identifier"):
            value = hw.reg_get(path, name)
            if value is not None:
                values["cpu"][f"{path}|{name}"] = value
    return values


def save_profile(name, components=None, log=print):
    _ensure_dirs()
    data = {
        "name": name,
        "created_at": datetime.now().isoformat(timespec="seconds"),
        "components": list(components or hw.COMPONENTS.keys()),
        "values": capture_identity(components),
    }
    try:
        with open(_profile_path(name), "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
    except OSError as e:
        log(f"[!] профиль не сохранён: {e}")
        return False
    log(f"[+] профиль сохранён: {name} ({_profile_path(name)})")
    cfg = load_config()
    cfg["last_profile"] = name
    save_config(cfg)
    return True


def list_profiles():
    _ensure_dirs()
    out = []
    try:
        for fn in sorted(os.listdir(PROFILES_DIR)):
            if not fn.endswith(".json"):
                continue
            path = os.path.join(PROFILES_DIR, fn)
            try:
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                out.append({
                    "name": data.get("name") or fn[:-5],
                    "created_at": data.get("created_at") or "?",
                    "components": data.get("components") or [],
                })
            except (OSError, ValueError):
                continue
    except OSError:
        pass
    return out


def load_profile(name):
    try:
        with open(_profile_path(name), "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def delete_profile(name, log=print):
    path = _profile_path(name)
    try:
        os.remove(path)
        log(f"[+] профиль удалён: {name}")
        return True
    except OSError as e:
        log(f"[!] профиль не удалён: {e}")
        return False


def apply_profile(name, log=print):
    if not hw.is_admin():
        log("[!] нужны права администратора")
        return False
    data = load_profile(name)
    if not data:
        log(f"[!] профиль не найден: {name}")
        return False
    values = data.get("values") or {}
    ok = True
    for key, value in (values.get("registry") or {}).items():
        path, nm = key.split("|", 1)
        try:
            hw.reg_set_auto(path, nm, value, winreg.REG_SZ)
        except OSError as e:
            log(f"[!] registry {nm}: {e}")
            ok = False
    for path, mac in (values.get("mac") or {}).items():
        try:
            hw.set_mac(path, mac)
        except OSError as e:
            log(f"[!] mac {path[-4:]}: {e}")
            ok = False
    for path, entry in (values.get("pci") or {}).items():
        try:
            if entry.get("HardwareID"):
                hw.reg_set_auto(path, "HardwareID", entry["HardwareID"], winreg.REG_MULTI_SZ)
            if entry.get("CompatibleIDs"):
                hw.reg_set_auto(path, "CompatibleIDs", entry["CompatibleIDs"], winreg.REG_MULTI_SZ)
        except OSError as e:
            log(f"[!] pci {path[-24:]}: {e}")
            ok = False
    for cpath, pnp in (values.get("network_pnp") or {}).items():
        try:
            hw.reg_set_auto(cpath, "PnPInstanceId", pnp, winreg.REG_SZ)
        except OSError as e:
            log(f"[!] net cache: {e}")
            ok = False
    for key, b64 in (values.get("edid") or {}).items():
        path, nm = key.rsplit("|", 1)
        try:
            hw.reg_set_auto(path, nm, base64.b64decode(b64), winreg.REG_BINARY)
        except OSError as e:
            log(f"[!] edid {nm}: {e}")
            ok = False
    for key, value in (values.get("cpu") or {}).items():
        path, nm = key.rsplit("|", 1)
        try:
            hw.reg_set_auto(path, nm, value, winreg.REG_SZ)
        except OSError as e:
            log(f"[!] cpu {nm}: {e}")
            ok = False
    if ok:
        log(f"[+] профиль применён: {data.get('name') or name}")
    else:
        log("[!] профиль применён с ошибками")
    return ok


def reapply():
    lines = []
    cfg = load_config()
    name = cfg.get("last_profile") or "last"
    ok = apply_profile(name, log=lines.append)
    try:
        with open(os.path.join(DATA_DIR, "reapply.log"), "a", encoding="utf-8") as f:
            f.write(f"\n=== {datetime.now().isoformat(timespec='seconds')} reapply[{name}] ok={ok} ===\n")
            f.write("\n".join(lines) + "\n")
    except OSError:
        pass
    return 0 if ok else 1


# ---------------------------------------------------------------- persistence

def persistence_command():
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}" --reapply'
    entry = os.path.join(os.path.dirname(os.path.abspath(__file__)), "acciving_spoofer.py")
    return f'"{sys.executable}" "{entry}" --reapply'


def persistence_status():
    try:
        r = subprocess.run(["schtasks", "/Query", "/TN", TASK_NAME], capture_output=True, text=True, timeout=20)
        return r.returncode == 0, (r.stdout or r.stderr or "").strip()
    except Exception:
        return False, "schtasks failed"


def install_persistence(log=print):
    if not hw.is_admin():
        log("[!] нужны права администратора")
        return False
    prof = load_config().get("last_profile") or "last"
    if not load_profile(prof):
        log("[!] нет профиля last — сначала сделай Spoof (он сохраняет текущую идентичность)")
        return False
    cmd = persistence_command()
    r = subprocess.run(
        ["schtasks", "/Create", "/TN", TASK_NAME, "/TR", cmd, "/SC", "ONSTART",
         "/RU", "SYSTEM", "/RL", "HIGHEST", "/F"],
        capture_output=True, text=True, timeout=30,
    )
    if r.returncode == 0:
        log(f"[+] задача автоповтора создана: {TASK_NAME} (ONSTART, SYSTEM)")
        log(f"[i] команда: {cmd}")
        cfg = load_config()
        cfg["persistence"] = True
        save_config(cfg)
        return True
    log(f"[!] задача не создана: {(r.stderr or r.stdout or '').strip()}")
    return False


def remove_persistence(log=print):
    if not hw.is_admin():
        log("[!] нужны права администратора")
        return False
    r = subprocess.run(["schtasks", "/Delete", "/TN", TASK_NAME, "/F"], capture_output=True, text=True, timeout=20)
    if r.returncode == 0:
        log(f"[+] задача удалена: {TASK_NAME}")
    else:
        log(f"[!] задача не удалена: {(r.stderr or r.stdout or '').strip()}")
    cfg = load_config()
    cfg["persistence"] = False
    save_config(cfg)
    return r.returncode == 0


# ---------------------------------------------------------------- verify

def run_verify(log=print):
    import acciving_history as hist
    lines = []
    try:
        snap = hist.collect_snapshot()
    except Exception as e:
        log(f"[!] не удалось собрать конфигурацию: {e}")
        return False
    reg = snap.get("registry") or {}
    bios = snap.get("bios") or {}
    system = snap.get("system") or {}
    board = snap.get("baseboard") or {}
    cpu = (snap.get("cpu") or [{}])[0]
    hw_cpu = snap.get("hardware_cpu") or {}
    lines.append(f"[i] host: {reg.get('ComputerName')}")
    lines.append(f"[i] MachineGuid: {reg.get('MachineGuid')}")
    lines.append(f"[i] ProductId: {reg.get('ProductId')}")
    lines.append(f"[i] SMBIOS UUID: {system.get('UUID')}")
    lines.append(f"[i] system: {system.get('Vendor')} / {system.get('Name')}")
    lines.append(f"[i] bios: {bios.get('Manufacturer')} / {bios.get('SMBIOSBIOSVersion')} serial={bios.get('SerialNumber')}")
    lines.append(f"[i] baseboard: {board.get('Manufacturer')} / {board.get('Product')} serial={board.get('SerialNumber')}")
    lines.append(f"[i] cpu (WMI): {cpu.get('Name')} | (HARDWARE): {hw_cpu.get('ProcessorNameString')}")
    for mem in (snap.get("memory") or []):
        lines.append(f"[i] ram {mem.get('DeviceLocator')}: {mem.get('PartNumber')} serial={mem.get('SerialNumber')}")
    for disk in (snap.get("disks") or []):
        lines.append(f"[i] disk {disk.get('Index')}: {disk.get('Model')} serial={disk.get('SerialNumber')} pnp={disk.get('PNPDeviceID')}")
    for g in (snap.get("gpu") or []):
        lines.append(f"[i] gpu: {g.get('Name')} pnp={g.get('PNPDeviceID')} drv={g.get('DriverVersion')}")
    for mon in (snap.get("monitors") or []):
        lines.append(f"[i] monitor: {mon}")
    for vol, info in (snap.get("volumes") or {}).items():
        lines.append(f"[i] volume {vol}: serial={info.get('serial')} fs={info.get('fs')}")
    for a in (snap.get("network") or []):
        lines.append(f"[i] nic: {a.get('Name')} mac={a.get('MacAddress')} desc={a.get('InterfaceDescription')}")
    tpm = snap.get("tpm")
    if isinstance(tpm, dict):
        lines.append(f"[i] tpm: present={tpm.get('TpmPresent')} ready={tpm.get('TpmReady')}")
    _ensure_dirs()
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(REPORTS_DIR, f"verify_{stamp}.txt")
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        lines.append(f"[+] отчёт сохранён: {path}")
    except OSError as e:
        lines.append(f"[!] отчёт не сохранён: {e}")
    for line in lines:
        log(line)
    return True


# ---------------------------------------------------------------- cleaner

def _clear_dir(path, patterns=None, recursive=False):
    files = 0
    freed = 0
    if not path or not os.path.isdir(path):
        return 0, 0
    try:
        entries = list(os.scandir(path))
    except OSError:
        return 0, 0
    for entry in entries:
        try:
            if entry.is_file(follow_symlinks=False):
                if patterns and not any(fnmatch.fnmatch(entry.name.lower(), p) for p in patterns):
                    continue
                size = entry.stat().st_size
                os.remove(entry.path)
                files += 1
                freed += size
            elif recursive and entry.is_dir(follow_symlinks=False):
                for root, _dirs, names in os.walk(entry.path):
                    for nm in names:
                        try:
                            freed += os.path.getsize(os.path.join(root, nm))
                        except OSError:
                            pass
                shutil.rmtree(entry.path, ignore_errors=True)
                files += 1
        except OSError:
            pass
    return files, freed


def _steam_path():
    for root, path, name in (
        (winreg.HKEY_CURRENT_USER, r"Software\Valve\Steam", "SteamPath"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Valve\Steam", "InstallPath"),
    ):
        try:
            with winreg.OpenKey(root, path) as k:
                value = winreg.QueryValueEx(k, name)[0]
            if value and os.path.isdir(value):
                return value
        except OSError:
            pass
    return None


def clean_steam(log=print):
    steam = _steam_path()
    if not steam:
        log("[i] Steam не найден — чистить нечего")
        return False
    total_files = 0
    total_bytes = 0
    for rel, patterns, rec in (
        ("logs", None, False),
        ("appcache\\httpcache", None, True),
        ("appcache\\librarycache", None, False),
        ("config\\htmlcache", None, True),
    ):
        f, b = _clear_dir(os.path.join(steam, rel), patterns, rec)
        total_files += f
        total_bytes += b
        log(f"[+] steam {rel}: удалено {f} / {b // 1024} KB")
    log(f"[i] Steam очищен: {total_files} объектов, {total_bytes // 1024} KB")
    return True


def clean_traces(log=print, steam=True):
    targets = []
    windir = os.environ.get("WINDIR", r"C:\Windows")
    local = os.environ.get("LOCALAPPDATA", "")
    roaming = os.environ.get("APPDATA", "")
    targets.append(("prefetch", os.path.join(windir, "Prefetch"), ["*.pf"], False))
    targets.append(("windows_temp", os.path.join(windir, "Temp"), None, True))
    targets.append(("user_temp", os.environ.get("TEMP", ""), None, True))
    targets.append(("recent", os.path.join(roaming, "Microsoft", "Windows", "Recent"), ["*.lnk"], False))
    targets.append(("crashdumps", os.path.join(local, "CrashDumps"), None, False))
    targets.append(("wer_queue", os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "Microsoft", "Windows", "WER", "ReportQueue"), None, True))
    targets.append(("wer_archive", os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "Microsoft", "Windows", "WER", "ReportArchive"), None, True))
    total_files = 0
    total_bytes = 0
    for label, path, patterns, rec in targets:
        f, b = _clear_dir(path, patterns, rec)
        if f:
            log(f"[+] {label}: удалено {f} / {b // 1024} KB")
        total_files += f
        total_bytes += b
    try:
        subprocess.run(["ipconfig", "/flushdns"], capture_output=True, timeout=20)
        log("[+] dns cache сброшен")
    except Exception:
        pass
    if steam:
        clean_steam(log)
    log(f"[i] очистка завершена: {total_files} объектов, {total_bytes // 1024} KB")
    return True


# ---------------------------------------------------------------- restore point

def create_restore_point(log=print):
    if not hw.is_admin():
        log("[!] нужны права администратора")
        return False
    ps = (
        "try { "
        "Enable-ComputerRestore -Drive \"$env:SystemDrive\\\" -ErrorAction SilentlyContinue; "
        "Checkpoint-Computer -Description 'Acciving Spoofer' -RestorePointType MODIFY_SETTINGS -ErrorAction Stop; "
        "Write-Output 'OK' "
        "} catch { Write-Output ('ERR: ' + $_.Exception.Message) }"
    )
    r = _ps(ps, timeout=180)
    out = (r.stdout if r else "") + (r.stderr if r else "")
    if "OK" in out:
        log("[+] точка восстановления создана")
        return True
    log(f"[!] точка восстановления не создана: {out.strip()[:200]}")
    return False


# ---------------------------------------------------------------- backup export/import

def export_backup(log=print):
    if not os.path.exists(hw.BACKUP_PATH):
        log("[!] бэкапа нет — экспортировать нечего")
        return False
    _ensure_dirs()
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    dst = os.path.join(BACKUPS_DIR, f"hwid_backup_{stamp}.json")
    try:
        shutil.copy2(hw.BACKUP_PATH, dst)
        log(f"[+] бэкап экспортирован: {dst}")
        return dst
    except OSError as e:
        log(f"[!] экспорт не удался: {e}")
        return False


def import_backup(path, log=print):
    if not hw.is_admin():
        log("[!] нужны права администратора")
        return False
    path = (path or "").strip().strip('"')
    if not path or not os.path.isfile(path):
        log(f"[!] файл не найден: {path}")
        return False
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict) or "registry" not in data:
            raise ValueError("not an acciving backup")
    except (OSError, ValueError) as e:
        log(f"[!] плохой файл бэкапа: {e}")
        return False
    try:
        hw.save_backup(data)
        hw.load_backup()
        log(f"[+] бэкап импортирован: {hw.BACKUP_PATH}")
        return True
    except OSError as e:
        log(f"[!] импорт не удался: {e}")
        return False


# ---------------------------------------------------------------- update

def check_update(log=print):
    ps = (
        "$ProgressPreference='SilentlyContinue'; "
        "try { "
        "$r = Invoke-RestMethod -Uri 'https://api.github.com/repos/" + REPO + "/releases/latest' "
        "-Headers @{ 'User-Agent'='acciving-spoofer'; 'Accept'='application/vnd.github+json' } -TimeoutSec 15; "
        "$a = @(); if ($r.assets) { foreach ($x in $r.assets) { $a += @{ name = $x.name; url = $x.browser_download_url } } }; "
        "@{ tag = $r.tag_name; url = $r.html_url; assets = $a } | ConvertTo-Json -Depth 4 -Compress "
        "} catch { Write-Output ('ERR: ' + $_.Exception.Message) }"
    )
    r = _ps(ps, timeout=40)
    out = (r.stdout or "").strip() if r else ""
    if not out or out.startswith("ERR:"):
        log(f"[!] не удалось проверить обновления: {out[:120] if out else 'no response'}")
        return None
    try:
        data = json.loads(out.splitlines()[-1])
    except ValueError as e:
        log(f"[!] не удалось проверить обновления: {e}")
        return None
    tag = (data.get("tag") or "").lstrip("v")
    log(f"[i] текущая версия: {VERSION}  ·  последний релиз: {data.get('tag') or '?'}")

    def parse(v):
        return tuple(int(x) for x in re.findall(r"\d+", v)[:4])

    if not tag or parse(tag) <= parse(VERSION):
        log("[i] обновлений нет")
        return {}
    assets = {}
    for a in (data.get("assets") or []):
        assets[a.get("name")] = a.get("url")
    info = {"tag": data.get("tag"), "url": data.get("url"), "assets": assets}
    log(f"[+] доступно обновление: {info['tag']} -> {info['url']}")
    return info


def download_update(info, log=print):
    url = (info.get("assets") or {}).get("acciving_spoofer.exe")
    if not url:
        log("[!] в релизе нет acciving_spoofer.exe")
        return False
    dst = os.path.join(os.path.expanduser("~"), "Downloads", f"acciving_spoofer_{info.get('tag', 'new')}.exe")
    try:
        os.makedirs(os.path.dirname(dst), exist_ok=True)
    except OSError:
        pass
    ps = (
        "$ProgressPreference='SilentlyContinue'; try { "
        "Invoke-WebRequest -Uri '" + str(url).replace("'", "''") + "' -OutFile '" + dst.replace("'", "''") + "' "
        "-Headers @{ 'User-Agent'='acciving-spoofer' } -UseBasicParsing -TimeoutSec 120; Write-Output 'OK' "
        "} catch { Write-Output ('ERR: ' + $_.Exception.Message) }"
    )
    r = _ps(ps, timeout=180)
    out = (r.stdout or "").strip() if r else ""
    if "OK" in out and os.path.exists(dst):
        log(f"[+] скачано: {dst}")
        return dst
    log(f"[!] скачивание не удалось: {out[:140]}")
    return False


# ---------------------------------------------------------------- storage extras (SCSI / volume GUID)

def _reg_export_tree(path):
    tree = {"values": [], "subkeys": {}}
    try:
        with winreg.OpenKey(HKLM, path, 0, winreg.KEY_READ | WOW) as key:
            i = 0
            while True:
                try:
                    name, value, typ = winreg.EnumValue(key, i)
                    i += 1
                except OSError:
                    break
                tree["values"].append((name, value, typ))
            i = 0
            while True:
                try:
                    sub = winreg.EnumKey(key, i)
                    i += 1
                except OSError:
                    break
                child = _reg_export_tree(path + "\\" + sub)
                if child is not None:
                    tree["subkeys"][sub] = child
    except OSError:
        return None
    return tree


def _reg_import_tree(path, tree):
    with winreg.CreateKeyEx(HKLM, path, 0, winreg.KEY_SET_VALUE | winreg.KEY_CREATE_SUB_KEY | WOW) as key:
        for name, value, typ in tree["values"]:
            if name == "":
                winreg.SetValueEx(key, "", 0, typ, value)
            else:
                winreg.SetValueEx(key, name, 0, typ, value)
    for sub, child in tree["subkeys"].items():
        _reg_import_tree(path + "\\" + sub, child)


def _reg_delete_tree(path):
    try:
        with winreg.OpenKey(HKLM, path, 0, winreg.KEY_READ | WOW) as key:
            i = 0
            subs = []
            while True:
                try:
                    subs.append(winreg.EnumKey(key, i))
                    i += 1
                except OSError:
                    break
        for sub in subs:
            _reg_delete_tree(path + "\\" + sub)
        winreg.DeleteKey(HKLM, path)
    except OSError:
        pass


def _reg_copy_tree(src, dst):
    tree = _reg_export_tree(src)
    if tree is None:
        return False
    _reg_import_tree(dst, tree)
    return True


def _load_storage_backup():
    try:
        with open(STORAGE_BACKUP, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_storage_backup(data):
    _ensure_dirs()
    try:
        with open(STORAGE_BACKUP, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
    except OSError:
        pass


def _boot_scsi_base():
    data = _ps_json(
        "Get-Disk -ErrorAction SilentlyContinue | Select-Object Number,IsBoot,Path | ConvertTo-Json -Compress"
    )
    if not data:
        return None
    if isinstance(data, dict):
        data = [data]
    for d in data:
        if d.get("IsBoot"):
            m = re.search(r"disk&ven_([^&]+)&prod_([^&#]+)", str(d.get("Path") or ""), re.I)
            if m:
                return f"Disk&Ven_{m.group(1)}&Prod_{m.group(2)}".upper()
    return None


def _spoof_scsi_enum(log):
    root = r"SYSTEM\CurrentControlSet\Enum\SCSI"
    boot_base = _boot_scsi_base()
    if not boot_base:
        log("[!] не удалось определить SCSI-ключ загрузочного диска — пропуск (безопасность)")
        return False
    subs = hw.reg_enum_subkeys(root)
    disk_keys = [s for s in subs if re.match(r"^Disk&Ven_(.+?)&Prod_(.+)$", s, re.I)]
    targets = [s for s in disk_keys if s.upper() != boot_base]
    if not targets:
        log("[i] нет незагрузочных Enum\\SCSI дисков — пропуск")
        return True
    backup = _load_storage_backup()
    scsi_b = backup.setdefault("scsi", [])
    vendors = ["SAMSUNG", "WDC", "KINGSTON", "CRUCIAL", "SEAGATE", "TOSHIBA", "INTEL"]
    ok = True
    for old in targets:
        new = f"Disk&Ven_{secrets_choice(vendors)}&Prod_{secrets_token(6)}"
        if new.upper() == old.upper() or new.upper() == boot_base:
            continue
        try:
            if not _reg_copy_tree(root + "\\" + old, root + "\\" + new):
                raise OSError("copy failed")
            _reg_delete_tree(root + "\\" + old)
            scsi_b.append({"old": old, "new": new})
            log(f"[+] SCSI {old} -> {new}")
        except Exception as e:
            log(f"[!] SCSI {old}: {e}")
            ok = False
    _save_storage_backup(backup)
    return ok


def secrets_choice(seq):
    import acciving_rng as _s
    return _s.choice(seq)


def secrets_token(n):
    import acciving_rng as _s
    return _s.token_hex((n + 1) // 2)[:n].upper()


def _spoof_volume_guids(log):
    drives = hw.list_fixed_drives()
    boot = (os.environ.get("SystemDrive", "C:") or "C:")[0].upper()
    targets = [d for d in drives if d.upper() != boot]
    if not targets:
        log("[i] нет незагрузочных фиксированных томов — volume GUID пропуск")
        return True
    mounted_path = r"SYSTEM\MountedDevices"
    enum_root = r"SYSTEM\CurrentControlSet\Enum\STORAGE\Volume"
    backup = _load_storage_backup()
    vol_b = backup.setdefault("volume_guid", [])
    ok = True
    for drive in targets:
        try:
            with winreg.OpenKey(HKLM, mounted_path, 0, winreg.KEY_READ | WOW) as key:
                dos_name = f"\\DosDevices\\{drive}:"
                try:
                    dos_data = winreg.QueryValueEx(key, dos_name)[0]
                except FileNotFoundError:
                    log(f"[i] {drive}: нет \\DosDevices записи — пропуск")
                    continue
                i = 0
                old_vol = None
                while True:
                    try:
                        name = winreg.EnumValue(key, i)[0]
                        i += 1
                    except OSError:
                        break
                    if name.startswith("\\??\\Volume{") and winreg.QueryValueEx(key, name)[0] == dos_data:
                        old_vol = name
                        break
            if not old_vol:
                log(f"[i] {drive}: не найден \\??\\Volume{{...}} — пропуск")
                continue
            old_guid = old_vol[len("\\??\\Volume"):]
            new_guid = "{" + str(uuid.uuid4()).upper() + "}"
            new_vol = "\\??\\Volume" + new_guid
            enum_renames = []
            for sub in hw.reg_enum_subkeys(enum_root):
                if sub.upper().startswith(old_guid.upper()):
                    new_sub = new_guid + sub[len(old_guid):]
                    if _reg_copy_tree(enum_root + "\\" + sub, enum_root + "\\" + new_sub):
                        _reg_delete_tree(enum_root + "\\" + sub)
                        enum_renames.append({"old": sub, "new": new_sub})
            with winreg.OpenKey(HKLM, mounted_path, 0, winreg.KEY_SET_VALUE | WOW) as key:
                winreg.SetValueEx(key, new_vol, 0, winreg.REG_BINARY, dos_data)
                try:
                    winreg.DeleteValue(key, old_vol)
                except OSError:
                    pass
            vol_b.append({
                "drive": drive, "old": old_vol, "new": new_vol,
                "data_b64": base64.b64encode(dos_data).decode("ascii"), "enum": enum_renames,
            })
            log(f"[+] Volume {drive}: {old_vol} -> {new_vol}")
        except Exception as e:
            log(f"[!] Volume {drive}: {e}")
            ok = False
    _save_storage_backup(backup)
    return ok


def spoof_storage_extras(log=print):
    if not hw.is_admin():
        log("[!] нужны права администратора")
        return False
    ok1 = _spoof_scsi_enum(log)
    ok2 = _spoof_volume_guids(log)
    log("[i] изменения Storage extras применятся после перезагрузки.")
    return bool(ok1 and ok2)


def restore_storage_extras(log=print):
    if not hw.is_admin():
        log("[!] нужны права администратора")
        return False
    backup = _load_storage_backup()
    root = r"SYSTEM\CurrentControlSet\Enum\SCSI"
    ok = True
    for pair in reversed(backup.get("scsi") or []):
        old, new = pair.get("old"), pair.get("new")
        if not old or not new:
            continue
        try:
            if _reg_copy_tree(root + "\\" + new, root + "\\" + old):
                _reg_delete_tree(root + "\\" + new)
                log(f"[+] SCSI {new} -> {old}")
            else:
                log(f"[!] SCSI {new}: не найден")
                ok = False
        except Exception as e:
            log(f"[!] SCSI {old}: {e}")
            ok = False
    backup["scsi"] = []
    mounted_path = r"SYSTEM\MountedDevices"
    enum_root = r"SYSTEM\CurrentControlSet\Enum\STORAGE\Volume"
    for item in reversed(backup.get("volume_guid") or []):
        old_vol, new_vol = item.get("old"), item.get("new")
        try:
            data = base64.b64decode(item.get("data_b64") or "")
            with winreg.OpenKey(HKLM, mounted_path, 0, winreg.KEY_SET_VALUE | WOW) as key:
                if old_vol:
                    winreg.SetValueEx(key, old_vol, 0, winreg.REG_BINARY, data)
                try:
                    winreg.DeleteValue(key, new_vol)
                except OSError:
                    pass
            for pair in reversed(item.get("enum") or []):
                if _reg_copy_tree(enum_root + "\\" + pair["new"], enum_root + "\\" + pair["old"]):
                    _reg_delete_tree(enum_root + "\\" + pair["new"])
            log(f"[+] Volume {item.get('drive')}: восстановлен")
        except Exception as e:
            log(f"[!] Volume {item.get('drive')}: {e}")
            ok = False
    backup["volume_guid"] = []
    _save_storage_backup(backup)
    return ok


# ---------------------------------------------------------------- kernel pack (user-mode side)

DRIVER_NAME = "AccivingKernel"
DRIVER_SYS_DST = r"C:\Windows\System32\drivers\acciving_kernel.sys"
ACC_PING_IOCTL = 0x00222000


def _driver_sys_path():
    cands = []
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        cands.append(os.path.join(meipass, "acciving_kernel.sys"))
    here = os.path.dirname(os.path.abspath(__file__))
    cands.append(os.path.join(here, "acciving_kernel.sys"))
    cands.append(os.path.join(here, "dist", "acciving_kernel.sys"))
    cands.append(os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), "acciving_kernel.sys"))
    for c in cands:
        if os.path.isfile(c):
            return c
    return None


def kernel_status():
    import struct
    from ctypes import wintypes
    try:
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
        h = k32.CreateFileW(r"\\.\AccivingKernel", 0xC0000000, 3, None, 3, 0, None)
        if not h or h == ctypes.c_void_p(-1).value:
            return None
        try:
            buf = ctypes.create_string_buffer(24)
            ret = wintypes.DWORD(0)
            ok = k32.DeviceIoControl(h, ACC_PING_IOCTL, None, 0, buf, 24, ctypes.byref(ret), None)
            if not ok or ret.value < 24:
                return None
            magic, version, hooked, reason, disks, seed = struct.unpack("<6I", buf.raw[:24])
            if magic != 0x41434356:
                return None
            return {"version": version, "smbios": bool(hooked), "hook_reason": reason, "disks": disks, "seed": seed}
        finally:
            k32.CloseHandle(h)
    except Exception:
        return None


def install_kernel_driver(log=print, quiet=False):
    if not hw.is_admin():
        log("[!] нужны права администратора")
        return False
    st = kernel_status()
    if st:
        log(f"[i] kernel driver already loaded: smbios={'on' if st['smbios'] else 'off'} disks={st['disks']}")
        return True
    src = _driver_sys_path()
    if not src:
        log("[!] acciving_kernel.sys не найден (рядом с exe / в сборке)")
        return False
    try:
        os.makedirs(os.path.dirname(DRIVER_SYS_DST), exist_ok=True)
        shutil.copyfile(src, DRIVER_SYS_DST)
    except OSError as e:
        log(f"[!] не удалось скопировать драйвер: {e}")
        return False
    for args in (["sc.exe", "stop", DRIVER_NAME], ["sc.exe", "delete", DRIVER_NAME]):
        try:
            subprocess.run(args, capture_output=True, timeout=20)
        except Exception:
            pass
    r = subprocess.run(
        ["sc.exe", "create", DRIVER_NAME, "type=", "kernel", "start=", "demand",
         "binPath=", DRIVER_SYS_DST, "DisplayName=", "Acciving Kernel Pack"],
        capture_output=True, text=True, encoding="mbcs", errors="replace", timeout=20,
    )
    if r.returncode != 0:
        log(f"[!] sc create: {((r.stdout or '') + (r.stderr or '')).strip()[:200]}")
        return False
    r = subprocess.run(
        ["sc.exe", "start", DRIVER_NAME], capture_output=True, text=True,
        encoding="mbcs", errors="replace", timeout=40,
    )
    if r.returncode != 0:
        out = ((r.stdout or "") + (r.stderr or "")).strip()
        log(f"[!] драйвер не запустился: {out[:220]}")
        log("[i] код 577 = нет подписи: Kernel -> TestSign (bcdedit testsigning on) + перезагрузка (Secure Boot выкл.)")
        return False
    st = kernel_status()
    if not st:
        log("[!] драйвер не отвечает на ping (sc query AccivingKernel)")
        return False
    reasons = {
        0: "ok", 1: "export not found", 2: "HVCI / memory integrity is on - hook skipped",
        3: "unsupported prologue", 4: "pool alloc failed",
    }
    log(f"[+] kernel pack loaded: smbiosHook={'ON' if st['smbios'] else 'OFF'} ({reasons.get(st['hook_reason'], st['hook_reason'])})  diskFilters={st['disks']}")
    return True


def uninstall_kernel_driver(log=print):
    if not hw.is_admin():
        log("[!] нужны права администратора")
        return False
    for args in (["sc.exe", "stop", DRIVER_NAME], ["sc.exe", "delete", DRIVER_NAME]):
        try:
            subprocess.run(args, capture_output=True, timeout=30)
        except Exception:
            pass
    try:
        os.remove(DRIVER_SYS_DST)
    except OSError:
        pass
    log("[+] kernel driver stopped and removed")
    return True


def enable_test_signing(log=print):
    if not hw.is_admin():
        log("[!] нужны права администратора")
        return False
    r = subprocess.run(
        ["bcdedit", "/set", "testsigning", "on"], capture_output=True, text=True,
        encoding="mbcs", errors="replace", timeout=20,
    )
    out = ((r.stdout or "") + (r.stderr or "")).strip()
    if r.returncode == 0:
        log("[+] testsigning ON — перезагрузи Windows (Secure Boot в BIOS/UEFI должен быть выключен)")
        return True
    log(f"[!] bcdedit: {out[:200]}")
    return False


def read_smbios_raw():
    from ctypes import wintypes
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.GetSystemFirmwareTable.argtypes = [wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD]
        k32.GetSystemFirmwareTable.restype = wintypes.UINT
        sig = 0x52534D42
        size = k32.GetSystemFirmwareTable(sig, 0, None, 0)
        if not size:
            return None
        buf = ctypes.create_string_buffer(size)
        n = k32.GetSystemFirmwareTable(sig, 0, buf, size)
        return buf.raw[:n] if n else None
    except Exception:
        return None


def _smbios_summary(raw):
    out = {}
    if not raw or len(raw) < 8:
        return out
    total = int.from_bytes(raw[4:8], "little")
    table = raw[8:8 + total]
    off = 0

    def get_str(st, length, idx):
        if not idx:
            return ""
        p = off + length
        cur = 1
        while p < len(table):
            if table[p] == 0:
                break
            s = p
            while p < len(table) and table[p] != 0:
                p += 1
            if cur == idx:
                return table[s:p].decode("latin1", "replace")
            cur += 1
            p += 1
        return ""

    while off + 4 <= len(table):
        typ = table[off]
        ln = table[off + 1]
        if ln < 4 or off + ln > len(table):
            break
        st = table[off:off + ln]
        if typ == 1 and ln >= 8:
            u = st[8:24]
            if len(u) == 16:
                out["uuid"] = (
                    f"{int.from_bytes(u[0:4],'little'):08X}-{int.from_bytes(u[4:6],'little'):04X}-"
                    f"{int.from_bytes(u[6:8],'little'):04X}-{u[8]:02X}{u[9]:02X}-{u[10:16].hex().upper()}"
                )
            out["system_serial"] = get_str(st, ln, st[7])
            out["system_product"] = get_str(st, ln, st[5])
        elif typ == 2 and ln >= 8:
            out["board_serial"] = get_str(st, ln, st[7])
        elif typ == 17 and ln >= 0x1B:
            out.setdefault("memory_serials", []).append(get_str(st, ln, st[0x18]))
        p = off + ln
        while p + 1 < len(table) and not (table[p] == 0 and table[p + 1] == 0):
            p += 1
        p += 2
        if p <= off or p > len(table):
            break
        off = p
    return out


def kernel_status_lines():
    lines = []
    st = kernel_status()
    if st:
        reasons = {0: "ok", 1: "export not found", 2: "HVCI on", 3: "prologue unsupported", 4: "pool fail"}
        lines.append(
            f"[+] kernel driver: v{st['version']} · SMBIOS hook={'ON' if st['smbios'] else 'OFF'} "
            f"({reasons.get(st['hook_reason'], st['hook_reason'])}) · disk filters={st['disks']} · seed={st['seed']:08X}"
        )
    else:
        lines.append("[i] kernel driver: not loaded (Kernel -> Install; нужна подпись/тест-режим)")
    try:
        r = subprocess.run(["sc.exe", "query", DRIVER_NAME], capture_output=True, text=True,
                           encoding="mbcs", errors="replace", timeout=15)
        if r.returncode == 0:
            for ln in (r.stdout or "").splitlines():
                if "STATE" in ln.upper() or "СОСТОЯНИЕ" in ln.upper():
                    lines.append(f"[i] service: {ln.strip()}")
    except Exception:
        pass
    return lines


def kernel_verify_lines():
    lines = kernel_status_lines()
    raw = read_smbios_raw()
    summ = _smbios_summary(raw) if raw else {}
    if summ:
        lines.append(f"[i] GetSystemFirmwareTable RSMB -> UUID: {summ.get('uuid')}")
        lines.append(f"[i] RSMB -> system product: {summ.get('system_product')} / serial: {summ.get('system_serial')}")
        lines.append(f"[i] RSMB -> board serial: {summ.get('board_serial')}")
        mem = summ.get("memory_serials") or []
        if mem:
            lines.append(f"[i] RSMB -> memory serials: {', '.join(mem[:4])}")
    else:
        lines.append("[!] не удалось прочитать SMBIOS через GetSystemFirmwareTable")
    try:
        data = _ps_json(
            "@{disk=(Get-CimInstance Win32_DiskDrive | Select-Object -First 1 -ExpandProperty SerialNumber); "
            "model=(Get-CimInstance Win32_DiskDrive | Select-Object -First 1 -ExpandProperty Model); "
            "uuid=(Get-CimInstance Win32_ComputerSystemProduct).UUID; "
            "bios=(Get-CimInstance Win32_BIOS).SerialNumber} | ConvertTo-Json -Compress"
        )
        if isinstance(data, dict):
            lines.append(f"[i] Win32_DiskDrive: {data.get('model')} serial={data.get('disk')}")
            lines.append(f"[i] WMI SMBIOS UUID: {data.get('uuid')}  bios serial={data.get('bios')}")
    except Exception:
        pass
    return lines


# ---------------------------------------------------------------- process guard / info / sweep

AC_KEYWORDS = [
    "easyanticheat", "eac_", "easyanti", "beservice", "battleye", "beclient",
    "vgc", "vgk", "vanguard", "faceit", "esea", "xigncode", "gameguard",
    "pnkbstr", "mhyprot", "ace-guard", "anticheat", "gameguardian",
]
GAME_KEYWORDS = [
    "valorant", "cs2", "r5apex", "apex", "fortnite", "rust", "fivem",
    "gta5", "gtav", "warzone", "cod", "pubg", "destiny", "rainbow", "r6",
]


def _running_processes():
    import csv
    import io
    try:
        r = subprocess.run(
            ["tasklist", "/FO", "CSV", "/NH"], capture_output=True, text=True,
            encoding="mbcs", errors="replace", timeout=20,
        )
    except Exception:
        return []
    out = []
    for row in csv.reader(io.StringIO(r.stdout or "")):
        if len(row) >= 2:
            out.append((row[0], row[1]))
    return out


def anticheat_running():
    hits = []
    for name, pid in _running_processes():
        low = name.lower()
        if any(k in low for k in AC_KEYWORDS):
            hits.append(f"{name} ({pid})")
    return hits


def process_audit(log=print):
    procs = _running_processes()
    ac, game, steam = [], [], []
    for name, pid in procs:
        low = name.lower()
        if any(k in low for k in AC_KEYWORDS):
            ac.append((name, pid))
        elif any(k in low for k in GAME_KEYWORDS):
            game.append((name, pid))
        elif "steam" in low:
            steam.append((name, pid))
    lines = [f"[i] processes scanned: {len(procs)}"]
    if ac:
        lines.append(f"[!] anti-cheat processes ({len(ac)}): " + ", ".join(f"{n} ({p})" for n, p in ac[:10]))
    else:
        lines.append("[+] anti-cheat processes: none")
    if game:
        lines.append(f"[!] game processes ({len(game)}): " + ", ".join(f"{n} ({p})" for n, p in game[:10]))
    else:
        lines.append("[+] game processes: none")
    if steam:
        lines.append("[i] steam: " + ", ".join(n for n, _ in steam[:4]))
    for line in lines:
        log(line)
    return lines


def system_info_lines():
    import acciving_history as hist
    snap = hist.collect_snapshot()
    osd = snap.get("os") or {}
    cpu = (snap.get("cpu") or [{}])[0]
    ram = sum(int(m.get("Capacity") or 0) for m in (snap.get("memory") or []))
    gpus = ", ".join(str(g.get("Name")) for g in (snap.get("gpu") or [])[:2])
    disks = ", ".join(f"{d.get('Model')} ({int(d.get('Size') or 0) // (1024 ** 3)} GB)" for d in (snap.get("disks") or []))
    bios = snap.get("bios") or {}
    board = snap.get("baseboard") or {}
    system = snap.get("system") or {}
    reg = snap.get("registry") or {}
    lines = [
        f"[i] os: {osd.get('Caption')}  build {osd.get('BuildNumber')}",
        f"[i] host: {reg.get('ComputerName')}  user: {os.environ.get('USERNAME', '?')}",
        f"[i] cpu: {cpu.get('Name')}  ({cpu.get('NumberOfCores')}c / {cpu.get('NumberOfLogicalProcessors')}t)",
        f"[i] ram: {ram // (1024 ** 3)} GB  ({len(snap.get('memory') or [])} modules)",
        f"[i] gpu: {gpus or '-'}",
        f"[i] board: {board.get('Manufacturer')} {board.get('Product')}  bios: {bios.get('SMBIOSBIOSVersion')}",
        f"[i] uuid: {system.get('UUID')}",
        f"[i] disks: {disks or '-'}",
        f"[i] volumes: " + ", ".join(f"{k}: {v.get('serial')}" for k, v in (snap.get("volumes") or {}).items()),
    ]
    ps = _ps(
        "$os=Get-CimInstance Win32_OperatingSystem; $up=(Get-Date)-$os.LastBootUpTime; "
        "$sb='unknown'; try { $sb=[string](Confirm-SecureBootUEFI) } catch { $sb='n/a (legacy/cmd)' }; "
        "$tpm='?'; try { $t=(Get-Tpm); $tpm='present=' + $t.TpmPresent + ' ready=' + $t.TpmReady } catch { $tpm='n/a' }; "
        "Write-Output ('UPTIME|' + [int]$up.TotalMinutes); "
        "Write-Output ('SECUREBOOT|' + $sb); Write-Output ('TPM|' + $tpm); "
        "Write-Output ('INSTALL|' + $os.InstallDate)"
    )
    if ps:
        for ln in (ps.stdout or "").splitlines():
            if ln.startswith("UPTIME|"):
                mins = ln.split("|", 1)[1]
                try:
                    m = int(mins)
                    lines.append(f"[i] uptime: {m // 60}h {m % 60}m")
                except ValueError:
                    pass
            elif ln.startswith("SECUREBOOT|"):
                lines.append(f"[i] secure boot: {ln.split('|', 1)[1]}")
            elif ln.startswith("TPM|"):
                lines.append(f"[i] tpm: {ln.split('|', 1)[1]}")
            elif ln.startswith("INSTALL|"):
                lines.append(f"[i] windows install: {ln.split('|', 1)[1]}")
    for line in lines:
        if line:
            pass
    return lines


def network_info_lines():
    adapters = _ps_json(
        "Get-NetAdapter -ErrorAction SilentlyContinue | Select-Object Name,Status,MacAddress,LinkSpeed,InterfaceDescription,PnpDeviceID | ConvertTo-Json -Compress"
    )
    ips = _ps_json(
        "Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object InterfaceAlias,IPAddress,PrefixLength | ConvertTo-Json -Compress"
    )
    def lst(x):
        if x is None:
            return []
        return x if isinstance(x, list) else [x]
    lines = []
    for a in lst(adapters):
        lines.append(
            f"[i] {a.get('Name')} [{a.get('Status')}] mac={a.get('MacAddress') or '-'} "
            f"speed={a.get('LinkSpeed')}  {str(a.get('InterfaceDescription') or '')[:40]}"
        )
    for ip in lst(ips):
        if ip.get("IPAddress") not in ("127.0.0.1",):
            lines.append(f"[i] ip {ip.get('InterfaceAlias')}: {ip.get('IPAddress')}/{ip.get('PrefixLength')}")
    if not lines:
        lines = ["[i] no network adapters found"]
    return lines


def autostart_lines():
    ps = r"""
$run=@()
foreach($k in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce')){
  if(Test-Path $k){
    $p=Get-ItemProperty $k
    foreach($n in $p.PSObject.Properties){
      if($n.Name -notlike 'PS*'){ $run += [pscustomobject]@{source=$k; name=$n.Name; value=[string]$n.Value} }
    }
  }
}
$tasks=@(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } | Select-Object TaskName,TaskPath,State)
@{run=$run; tasks=$tasks} | ConvertTo-Json -Depth 4 -Compress
"""
    data = _ps_json(ps)
    lines = []
    if not isinstance(data, dict):
        return ["[!] autostart audit failed"]
    runs = data.get("run") or []
    if isinstance(runs, dict):
        runs = [runs]
    lines.append(f"[i] Run / RunOnce entries: {len(runs)}")
    for r in runs[:25]:
        val = str(r.get("value") or "")
        src = str(r.get("source") or "")
        tag = "HKLM" if "HKLM" in src else "HKCU"
        lines.append(f"    [{tag}] {r.get('name')}: {val[:58]}")
    tasks = data.get("tasks") or []
    if isinstance(tasks, dict):
        tasks = [tasks]
    lines.append(f"[i] non-Microsoft scheduled tasks: {len(tasks)}")
    for t in tasks[:25]:
        lines.append(f"    {t.get('TaskPath')}{t.get('TaskName')} [{t.get('State')}]")
    return lines


def deep_clean(log=print):
    """Глубокая чистка: MRU реестра, корзина, ARP, USN journal, temp/prefetch/steam."""
    if not hw.is_admin():
        log("[!] нужны права администратора")
        return False
    removed = 0
    keys = [
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU",
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths",
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs",
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU",
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU",
    ]
    keep = {"mrulist", "mrulistex", "cidesktop"}
    for k in keys:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, k, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE) as key:
                i = 0
                names = []
                while True:
                    try:
                        names.append(winreg.EnumValue(key, i)[0])
                        i += 1
                    except OSError:
                        break
                for n in names:
                    if n.lower() in keep:
                        continue
                    try:
                        winreg.DeleteValue(key, n)
                        removed += 1
                    except OSError:
                        pass
        except OSError:
            pass
    log(f"[+] MRU values removed: {removed}")
    _ps("try { Clear-RecycleBin -DriveLetter $env:SystemDrive.TrimEnd(':') -Force -ErrorAction SilentlyContinue; Write-Output 'RB_OK' } catch {}", timeout=60)
    log("[+] recycle bin cleared")
    try:
        subprocess.run(["netsh", "interface", "ip", "delete", "arpcache"], capture_output=True, timeout=20)
        log("[+] arp cache cleared")
    except Exception:
        pass
    try:
        r = subprocess.run(["fsutil", "usn", "deletejournal", "/D", "C:"], capture_output=True, timeout=60)
        log("[+] usn journal deleted" if r.returncode == 0 else "[i] usn journal: not deleted")
    except Exception:
        pass
    clean_traces(log=log, steam=True)
    log("[i] deep sweep complete")
    return True


def network_refresh(log=print):
    """Освежает сетевые идентификаторы: DNS/ARP/NetBIOS кэши (hostname меняет компонент guids)."""
    out = []
    for cmd, label in (
        (["ipconfig", "/flushdns"], "dns cache"),
        (["netsh", "interface", "ip", "delete", "arpcache"], "arp cache"),
        (["nbtstat", "-R"], "netbios cache"),
    ):
        try:
            r = subprocess.run(cmd, capture_output=True, timeout=20)
            msg = f"[+] {label}: flushed" if r.returncode == 0 else f"[i] {label}: rc={r.returncode}"
        except Exception as e:
            msg = f"[i] {label}: {e}"
        out.append(msg)
    for line in out:
        log(line)
    return out


# ---------------------------------------------------------------- fun / extra tools

_CODENAME_A = ["GHOST", "PHANTOM", "VIPER", "CIPHER", "NOMAD", "ONYX", "RAVEN", "ECHO", "TITAN", "KRAKEN", "SHADE", "FLUX"]
_CODENAME_B = ["ZERO", "VOID", "PULSE", "CORE", "WOLF", "HAWK", "DRIFT", "NOVA", "STORM", "FANG"]


def codename():
    import acciving_rng as _s
    return f"{_s.choice(_CODENAME_A)}-{_s.choice(_CODENAME_B)}-{_s.token_hex(2).upper()}"


def _card_line(label, value, width=50):
    s = str(value) if value not in (None, "") else "-"
    if len(s) > width:
        s = s[:width - 3] + "..."
    return f"{label:<12}{s}"


def hwid_card(log=print):
    """Стилизованный HWID-паспорт: ASCII-карта + barcode, сохраняется в reports."""
    try:
        import acciving_history as hist
        snap = hist.collect_snapshot()
    except Exception as e:
        log(f"[!] не удалось собрать данные: {e}")
        return []
    reg = snap.get("registry") or {}
    system = snap.get("system") or {}
    bios = snap.get("bios") or {}
    board = snap.get("baseboard") or {}
    cpu = (snap.get("cpu") or [{}])[0]
    gpu = (snap.get("gpu") or [{}])[0]
    disk = (snap.get("disks") or [{}])[0]
    net = [a for a in (snap.get("network") or []) if a.get("MacAddress")]
    mon = (snap.get("monitors") or [{}])[0]
    vol = (snap.get("volumes") or {}).get("C") or {}
    code = codename()
    inner = 70
    seed = str(reg.get("MachineGuid") or "") + str(system.get("UUID") or "") + code
    bars = "".join("#" if (ord(ch) + i * 7) % 3 else " " for i, ch in enumerate(seed[:36]))
    content = [
        ("ACCIVING SPOOFER  ·  HARDWARE PASSPORT", True),
        (f"codename: {code:<22} issued: {datetime.now().strftime('%d.%m.%Y %H:%M')}", False),
        ("", False),
        (_card_line("HOST", reg.get("ComputerName")), False),
        (_card_line("MachineGuid", reg.get("MachineGuid")), False),
        (_card_line("ProductId", reg.get("ProductId")), False),
        (_card_line("SMBIOS UUID", system.get("UUID")), False),
        (_card_line("SYSTEM", f"{system.get('Vendor')} / {system.get('Name')}"), False),
        (_card_line("BIOS", f"{bios.get('Manufacturer')} {bios.get('SMBIOSBIOSVersion')} / {bios.get('SerialNumber')}"), False),
        (_card_line("BASEBOARD", f"{board.get('Manufacturer')} {board.get('Product')} / {board.get('SerialNumber')}"), False),
        (_card_line("CPU", cpu.get("Name")), False),
        (_card_line("GPU", f"{gpu.get('Name')} / {(gpu.get('PNPDeviceID') or '')[:28]}"), False),
        (_card_line("DISK 0", f"{disk.get('Model')} / {disk.get('SerialNumber')}"), False),
        (_card_line("MONITOR", mon.get("summary")), False),
        (_card_line("NIC", f"{net[0].get('MacAddress')} / {net[0].get('Name')}" if net else "-"), False),
        (_card_line("VOLUME C:", vol.get("serial")), False),
        (_card_line("TPM", "present" if isinstance(snap.get("tpm"), dict) and snap["tpm"].get("TpmPresent") else "-"), False),
        ("", False),
        (f"///  {bars}  ///", False),
    ]
    top = "+" + "-" * inner + "+"
    lines = [top]
    for text, bold in content:
        lines.append("| " + text.ljust(inner - 2) + " |")
    lines.append(top)
    _ensure_dirs()
    path = os.path.join(REPORTS_DIR, f"passport_{code}.txt")
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        lines.append(f"[+] сохранено: {path}")
    except OSError as e:
        lines.append(f"[!] не сохранено: {e}")
    for line in lines:
        log(line)
    return lines


def new_identity(components, restart=True, profile_name=None, log=print):
    """Новая идентичность с кодовым именем: spoof + сохранение профиля под codename."""
    comps = list(components or [])
    if not comps:
        log("[!] no components selected")
        return False, None
    if not hw.is_admin():
        log("[!] нужны права администратора")
        return False, None
    code = profile_name or codename()
    log(f"[i] new identity: {code}")
    ok = hw.spoof(comps, restart=restart, log=log)
    if ok:
        save_profile(code, comps, log=log)
    return ok, code


def panic(log=print):
    """Полный откат: storage extras -> backup restore -> persistence off -> cleaner."""
    if not hw.is_admin():
        log("[!] нужны права администратора")
        return False
    ok = True
    log("[i] PANIC: restoring storage extras...")
    try:
        restore_storage_extras(log=log)
    except Exception as e:
        log(f"[!] storage restore: {e}")
        ok = False
    log("[i] PANIC: restoring backup...")
    try:
        res = hw.restore(list(hw.COMPONENTS), restart=True, log=log)
        ok = ok and res
    except Exception as e:
        log(f"[!] restore: {e}")
        ok = False
    log("[i] PANIC: removing persistence...")
    try:
        remove_persistence(log=log)
    except Exception as e:
        log(f"[!] persistence: {e}")
    log("[i] PANIC: cleaning traces...")
    try:
        clean_traces(log=log, steam=True)
    except Exception as e:
        log(f"[!] cleaner: {e}")
    log("[i] PANIC complete." if ok else "[!] PANIC finished with errors.")
    return ok
