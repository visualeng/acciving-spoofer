#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Acciving Spoofer — Linux backend (Arch Linux, CachyOS and other systemd distros).

User-mode spoof:
  machineid : /etc/machine-id + /var/lib/dbus/machine-id
  hostname  : /etc/hostname, live hostname, /etc/hosts 127.0.1.1 entry
  mac       : physical NICs (runtime ip link + persistent systemd .link files)
  dmi       : /sys/class/dmi/id/* overrides via bind-mounts + systemd unit
  cpu       : /proc/cpuinfo model name override via bind-mount
"""

import base64
import html
import json
import os
import re
import zlib
import acciving_rng as secrets
import shutil
import socket
import subprocess
import sys
import uuid
from datetime import datetime

VERSION = "8.0.0"

DMI_DIR = "/sys/class/dmi/id"
DMI_FIELDS = [
    "product_uuid", "product_serial", "board_serial", "chassis_serial",
    "product_name", "board_name", "sys_vendor", "board_vendor",
    "bios_vendor", "bios_version", "bios_date", "product_family", "product_sku",
]
COMPONENTS = {
    "machineid": "Machine ID (/etc/machine-id + dbus)",
    "hostname": "Hostname (/etc/hostname, live, /etc/hosts)",
    "mac": "MAC addresses of physical NICs (runtime + .link)",
    "dmi": "DMI/SMBIOS serials + UUID (sysfs bind-mounts + systemd unit)",
    "cpu": "CPU model name in /proc/cpuinfo (bind-mount)",
}

VENDORS = ["ASUS", "Gigabyte Technology Co., Ltd.", "Micro-Star International Co., Ltd.", "ASRock"]
BOARD_POOL = ["B650M-PRO", "X670E-AORUS", "MPG B760", "Z790 Steel Legend", "B550M-HDV", "X570 Phantom"]
CPU_POOL = ["AMD Ryzen 7 7800X3D 8-Core Processor", "AMD Ryzen 5 7600X 6-Core Processor",
            "AMD Ryzen 9 7950X 16-Core Processor", "Intel(R) Core(TM) i7-13700K",
            "Intel(R) Core(TM) i5-12600K", "AMD Ryzen 7 5800X3D 8-Core Processor"]


# ---------------------------------------------------------------- fs / process helpers

def is_root():
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


def _try_mkdir(path):
    try:
        os.makedirs(path, exist_ok=True)
        probe = os.path.join(path, ".w")
        with open(probe, "w"):
            pass
        os.remove(probe)
        return True
    except OSError:
        return False


def _resolve_data_dir():
    if is_root() and _try_mkdir("/var/lib/acciving"):
        return "/var/lib/acciving"
    base = os.path.join(os.environ.get("XDG_DATA_HOME", os.path.expanduser("~/.local/share")), "acciving")
    os.makedirs(base, exist_ok=True)
    return base


DATA_DIR = _resolve_data_dir()
REPORTS_DIR = os.path.join(DATA_DIR, "reports")
PROFILES_DIR = os.path.join(DATA_DIR, "profiles")
BACKUP_PATH = os.path.join(DATA_DIR, "backup.json")
CONFIG_PATH = os.path.join(DATA_DIR, "config.json")
DB_PATH = os.path.join(DATA_DIR, "history.json")
FAKE_DMI_DIR = os.path.join(DATA_DIR, "fake_dmi")
FAKE_CPUINFO = os.path.join(DATA_DIR, "fake_cpuinfo")
UNIT_PATH = "/etc/systemd/system/acciving-dmi.service"
MOUNT_SCRIPT = os.path.join(DATA_DIR, "dmi-mount.sh")
LINK_DIR = "/etc/systemd/network"


def _ensure_dirs():
    for d in (REPORTS_DIR, PROFILES_DIR, FAKE_DMI_DIR):
        try:
            os.makedirs(d, exist_ok=True)
        except OSError:
            pass


def run(cmd, timeout=25):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors="replace")
    except Exception:
        return None


def read_file(path, default=None):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return default


def write_file(path, text):
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def load_json(path, default=None):
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else default
    except (OSError, ValueError):
        return default


def save_json(path, data, mode=0o600):
    _ensure_dirs()
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        try:
            os.chmod(path, mode)
        except OSError:
            pass
    except OSError:
        pass


def load_config():
    return load_json(CONFIG_PATH, {}) or {}


def save_config(data):
    save_json(CONFIG_PATH, data)


def _psquote(s):
    return s


# ---------------------------------------------------------------- generators

def new_mac():
    b = [secrets.randbelow(256) for _ in range(6)]
    b[0] = (b[0] | 0x02) & 0xFE
    return ":".join(f"{x:02x}" for x in b)


def new_hostname():
    return "acciving-" + secrets.token_hex(3)


def _rand_alnum(n, upper=True):
    cs = "0123456789ABCDEFGHJKLMNPQRSTUVWXYZ" if upper else "0123456789abcdefghjkmnpqrstuvwxyz"
    return "".join(secrets.choice(cs) for _ in range(n))


def fake_dmi_value(field, orig):
    orig = (orig or "").strip()
    if field == "product_uuid":
        return str(uuid.uuid4()).upper()
    if field in ("product_serial", "board_serial", "chassis_serial"):
        return _rand_alnum(max(8, min(len(orig) or 12, 16)))
    if field == "product_sku":
        return "SKU-" + _rand_alnum(8)
    if field == "product_family":
        return "Acciving-" + _rand_alnum(4)
    if field == "product_name":
        return secrets.choice(BOARD_POOL) + " " + _rand_alnum(4)
    if field == "board_name":
        return secrets.choice(BOARD_POOL)
    if field in ("sys_vendor", "board_vendor", "bios_vendor"):
        return secrets.choice(VENDORS)
    if field == "bios_version":
        return f"F{secrets.randbelow(90) + 10}{secrets.choice('ABCDEFG')}"
    if field == "bios_date":
        return f"{secrets.randbelow(12) + 1:02d}/{secrets.randbelow(27) + 1:02d}/{secrets.randbelow(6) + 2019}"
    return orig


# ---------------------------------------------------------------- collectors

def _read_dmi():
    out = {}
    for field in DMI_FIELDS:
        p = os.path.join(DMI_DIR, field)
        if os.path.exists(p):
            val = read_file(p)
            out[field] = (val or "").strip()
    return out


def list_ifaces():
    out = []
    base = "/sys/class/net"
    try:
        names = sorted(os.listdir(base))
    except OSError:
        names = []
    for name in names:
        if name == "lo":
            continue
        p = os.path.join(base, name)
        if not (os.path.exists(os.path.join(p, "device")) or os.path.exists(os.path.join(p, "phy80211"))):
            continue
        addr = (read_file(os.path.join(p, "address"), "") or "").strip().lower()
        if not addr or addr == "00:00:00:00:00:00":
            continue
        out.append({"name": name, "mac": addr})
    return out


def _cpu_summary():
    txt = read_file("/proc/cpuinfo", "") or ""
    model = ""
    vendor = ""
    for line in txt.splitlines():
        if line.lower().startswith("model name") and not model:
            model = line.split(":", 1)[1].strip()
        if line.lower().startswith("vendor_id") and not vendor:
            vendor = line.split(":", 1)[1].strip()
        if model and vendor:
            break
    return {"model": model, "vendor": vendor, "threads": txt.count("processor\t:") or txt.count("processor :")}


def _collect_pci():
    out = {}
    base = "/sys/bus/pci/devices"
    try:
        names = os.listdir(base)
    except OSError:
        return out
    for name in names:
        p = os.path.join(base, name)
        vendor = (read_file(os.path.join(p, "vendor"), "") or "").strip()
        device = (read_file(os.path.join(p, "device"), "") or "").strip()
        cls = (read_file(os.path.join(p, "class"), "") or "").strip()
        driver = os.path.basename(os.path.realpath(os.path.join(p, "driver"))) if os.path.exists(os.path.join(p, "driver")) else ""
        if vendor or device:
            out[name] = {"vendor": vendor, "device": device, "class": cls, "driver": driver}
    return out


def _collect_usb():
    out = {}
    base = "/sys/bus/usb/devices"
    try:
        names = os.listdir(base)
    except OSError:
        return out
    for name in names:
        p = os.path.join(base, name)
        vid = (read_file(os.path.join(p, "idVendor"), "") or "").strip()
        pid = (read_file(os.path.join(p, "idProduct"), "") or "").strip()
        if not vid:
            continue
        out[name] = {
            "vendor": vid, "product": pid,
            "name": (read_file(os.path.join(p, "product"), "") or "").strip(),
            "manufacturer": (read_file(os.path.join(p, "manufacturer"), "") or "").strip(),
            "serial": (read_file(os.path.join(p, "serial"), "") or "").strip(),
        }
    return out


def _collect_block():
    out = {}
    r = run(["lsblk", "-J", "-b", "-o", "NAME,MODEL,SERIAL,SIZE,TYPE,TRAN,UUID,FSTYPE,MOUNTPOINT"])
    if r and r.returncode == 0 and r.stdout.strip():
        try:
            data = json.loads(r.stdout)
            for dev in data.get("blockdevices", []):
                name = dev.get("name")
                if not name:
                    continue
                out[name] = {
                    "model": (dev.get("model") or "").strip(),
                    "serial": (dev.get("serial") or "").strip(),
                    "size": dev.get("size"),
                    "type": dev.get("type"),
                    "tran": dev.get("tran"),
                    "uuid": dev.get("uuid"),
                    "fstype": dev.get("fstype"),
                    "mountpoint": dev.get("mountpoint"),
                }
                for child in dev.get("children") or []:
                    cname = child.get("name")
                    if cname:
                        out[cname] = {
                            "model": (child.get("model") or dev.get("model") or "").strip(),
                            "serial": (child.get("serial") or dev.get("serial") or "").strip(),
                            "size": child.get("size"), "type": child.get("type"),
                            "tran": child.get("tran"), "uuid": child.get("uuid"),
                            "fstype": child.get("fstype"), "mountpoint": child.get("mountpoint"),
                        }
        except ValueError:
            pass
    return out


def _collect_monitors():
    out = []
    base = "/sys/class/drm"
    try:
        names = sorted(os.listdir(base))
    except OSError:
        return out
    for name in names:
        edid_path = os.path.join(base, name, "edid")
        if not os.path.isfile(edid_path):
            continue
        try:
            with open(edid_path, "rb") as f:
                blob = f.read()
        except OSError:
            continue
        if not blob or blob[:8] != b"\x00\xff\xff\xff\xff\xff\xff\x00":
            continue
        serial = int.from_bytes(blob[12:16], "little") if len(blob) >= 16 else 0
        prod = int.from_bytes(blob[10:12], "little") if len(blob) >= 12 else 0
        out.append({"connector": name, "serial": f"{serial:08X}", "product": f"{prod:04X}",
                    "sha": f"{zlib.crc32(blob):08X}"})
    return out


def _collect_modules():
    mods = []
    txt = read_file("/proc/modules", "") or ""
    for line in txt.splitlines():
        parts = line.split()
        if parts:
            mods.append(parts[0])
    return sorted(set(mods))


def collect_snapshot():
    osrel = {}
    for line in (read_file("/etc/os-release", "") or "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            osrel[k] = v.strip().strip('"')
    machine_id = (read_file("/etc/machine-id", "") or "").strip()
    dbus_path = "/var/lib/dbus/machine-id"
    if os.path.islink(dbus_path):
        try:
            dbus_path = os.path.realpath(dbus_path)
        except OSError:
            pass
    dbus_id = (read_file(dbus_path, "") or "").strip()
    mem_kb = 0
    for line in (read_file("/proc/meminfo", "") or "").splitlines():
        if line.startswith("MemTotal:"):
            try:
                mem_kb = int(line.split()[1])
            except (IndexError, ValueError):
                pass
            break
    uname = os.uname()
    return {
        "schema": 1,
        "collected_at": datetime.now().isoformat(timespec="seconds"),
        "host": socket.gethostname(),
        "os": {"name": osrel.get("PRETTY_NAME") or osrel.get("NAME") or "Linux",
               "id": osrel.get("ID"), "version": osrel.get("VERSION_ID")},
        "kernel": uname.release if hasattr(uname, "release") else "",
        "arch": uname.machine if hasattr(uname, "machine") else "",
        "machine_id": machine_id,
        "dbus_id": dbus_id,
        "hostname": {"live": socket.gethostname(), "etc": (read_file("/etc/hostname", "") or "").strip()},
        "dmi": _read_dmi(),
        "cpu": _cpu_summary(),
        "memory_kb": mem_kb,
        "network": list_ifaces(),
        "pci": _collect_pci(),
        "usb": _collect_usb(),
        "block": _collect_block(),
        "monitors": _collect_monitors(),
        "modules": _collect_modules(),
    }


# ---------------------------------------------------------------- spoofing

def load_backup():
    return load_json(BACKUP_PATH)


def save_backup(data):
    save_json(BACKUP_PATH, data, 0o600)


def _need_root(log):
    if not is_root():
        log("[!] нужен root: запусти через sudo")
        return False
    return True


def _spoof_machineid(dry_run, log, backup):
    cur = (read_file("/etc/machine-id", "") or "").strip()
    new = secrets.token_hex(16)
    dbus_path = "/var/lib/dbus/machine-id"
    dbus_link = os.path.islink(dbus_path)
    dbus_cur = None if dbus_link else (read_file(dbus_path) or "").strip()
    if dry_run:
        log(f"[~] machine-id: {cur} -> {new}")
        return True
    if backup is not None and "machineid" not in backup:
        backup["machineid"] = {"etc": cur, "dbus": dbus_cur, "dbus_link": dbus_link}
    try:
        write_file("/etc/machine-id", new + "\n")
        if not dbus_link:
            os.makedirs(os.path.dirname(dbus_path), exist_ok=True)
            write_file(dbus_path, new + "\n")
        log(f"[+] machine-id -> {new}")
        return True
    except OSError as e:
        log(f"[!] machine-id: {e}")
        return False


def _spoof_hostname(dry_run, log, backup):
    etc_cur = (read_file("/etc/hostname", "") or "").strip()
    live_cur = socket.gethostname()
    hosts_cur = read_file("/etc/hosts", "")
    new = new_hostname()
    if dry_run:
        log(f"[~] hostname: {live_cur} -> {new}")
        return True
    if backup is not None and "hostname" not in backup:
        backup["hostname"] = {"etc": etc_cur, "hosts": hosts_cur}
    try:
        write_file("/etc/hostname", new + "\n")
        r = run(["hostnamectl", "set-hostname", new])
        if r is None or r.returncode != 0:
            run(["hostname", new])
        if hosts_cur is not None:
            lines = hosts_cur.splitlines()
            out = []
            replaced = False
            for line in lines:
                if line.strip().startswith("127.0.1.1"):
                    out.append(f"127.0.1.1\t{new}")
                    replaced = True
                else:
                    out.append(line)
            if not replaced:
                out.append(f"127.0.1.1\t{new}")
            write_file("/etc/hosts", "\n".join(out) + "\n")
        log(f"[+] hostname -> {new}")
        return True
    except OSError as e:
        log(f"[!] hostname: {e}")
        return False


def _link_file_for(iface):
    return os.path.join(LINK_DIR, f"99-acciving-{iface}.link")


def _spoof_mac(dry_run, log, backup):
    ifaces = list_ifaces()
    if not ifaces:
        log("[!] физических сетевых интерфейсов не найдено")
        return False
    ok = True
    for item in ifaces:
        name, old = item["name"], item["mac"]
        new = new_mac()
        if dry_run:
            log(f"[~] MAC {name}: {old} -> {new}")
            continue
        if backup is not None and name not in backup.get("mac", {}):
            backup.setdefault("mac", {})[name] = {"mac": old, "link": None}
        r = run(["ip", "link", "set", "dev", name, "address", new])
        if r is None or r.returncode != 0:
            log(f"[!] MAC {name}: runtime не сменился (можно после перезагрузки)")
            ok = False
        else:
            log(f"[+] MAC {name}: {old} -> {new}")
        try:
            os.makedirs(LINK_DIR, exist_ok=True)
            path = _link_file_for(name)
            existed = os.path.exists(path)
            write_file(path, f"[Match]\nMACAddress={old}\n\n[Link]\nMACAddressPolicy=none\nMACAddress={new}\n")
            if backup is not None and not existed:
                backup.setdefault("mac", {})[name]["link"] = path
            log(f"[+] .link persistence: {path}")
        except OSError as e:
            log(f"[!] .link для {name}: {e}")
            ok = False
    return ok


def _mount_over(fake_path, target, log):
    if not os.path.exists(target):
        return False
    r = run(["mount", "--bind", fake_path, target])
    if r is None or r.returncode != 0:
        msg = (r.stderr or r.stdout or "").strip() if r else "mount unavailable"
        log(f"[!] bind {target}: {msg[:120]}")
        return False
    return True


def _write_mount_service(mount_pairs, log):
    lines = ["#!/bin/sh"]
    for src, dst in mount_pairs:
        lines.append(f'mount --bind "{src}" "{dst}" 2>/dev/null || true')
    write_file(MOUNT_SCRIPT, "\n".join(lines) + "\n")
    try:
        os.chmod(MOUNT_SCRIPT, 0o755)
    except OSError:
        pass
    unit = (
        "[Unit]\nDescription=Acciving DMI/CPU overrides\nAfter=local-fs.target\n\n"
        "[Service]\nType=oneshot\nRemainAfterExit=yes\n"
        f"ExecStart=/bin/sh {MOUNT_SCRIPT}\n\n"
        "[Install]\nWantedBy=multi-user.target\n"
    )
    try:
        write_file(UNIT_PATH, unit)
    except OSError as e:
        log(f"[!] systemd unit: {e}")
        return
    run(["systemctl", "daemon-reload"])
    r = run(["systemctl", "enable", "--now", "acciving-dmi.service"])
    if r and r.returncode == 0:
        log("[+] persistence: acciving-dmi.service enabled (DMI/CPU mounts)")
    else:
        log("[i] systemd не активен — применяю mount напрямую")
        for src, dst in mount_pairs:
            _mount_over(src, dst, log)


def _spoof_dmi(dry_run, log, backup):
    if not os.path.isdir(DMI_DIR):
        log("[!] /sys/class/dmi/id не найден")
        return False
    fields = _read_dmi()
    fakes = {}
    for field, orig in fields.items():
        if not orig:
            continue
        fakes[field] = fake_dmi_value(field, orig)
    if dry_run:
        for field, val in fakes.items():
            log(f"[~] DMI {field}: {fields.get(field)} -> {val}")
        return True
    if backup is not None and "dmi" not in backup:
        backup["dmi"] = fields
    pairs = []
    ok = True
    _ensure_dirs()
    for field, val in fakes.items():
        fake_path = os.path.join(FAKE_DMI_DIR, field)
        try:
            write_file(fake_path, val + "\n")
        except OSError as e:
            log(f"[!] DMI {field}: {e}")
            ok = False
            continue
        if _mount_over(fake_path, os.path.join(DMI_DIR, field), log):
            log(f"[+] DMI {field} -> {val}")
            pairs.append((fake_path, os.path.join(DMI_DIR, field)))
        else:
            ok = False
    if pairs:
        _write_mount_service(pairs, log)
    return ok


def _spoof_cpu(dry_run, log, backup):
    orig = read_file("/proc/cpuinfo", "")
    if orig is None:
        log("[!] /proc/cpuinfo не читается")
        return False
    new_name = secrets.choice(CPU_POOL)
    fake = re.sub(r"(?m)^model name\s*:.*$", f"model name\t: {new_name}", orig, count=1)
    if fake == orig:
        fake = orig + f"\nmodel name\t: {new_name}\n"
    if dry_run:
        log(f"[~] CPU model name -> {new_name}")
        return True
    _ensure_dirs()
    try:
        write_file(FAKE_CPUINFO, fake)
    except OSError as e:
        log(f"[!] cpuinfo fake: {e}")
        return False
    ok = _mount_over(FAKE_CPUINFO, "/proc/cpuinfo", log)
    if ok:
        log(f"[+] CPU model name -> {new_name}")
        if backup is not None and "cpu" not in backup:
            backup["cpu"] = {"model": _cpu_summary().get("model")}
        pairs = [(FAKE_CPUINFO, "/proc/cpuinfo")]
        for field in _read_dmi():
            fp = os.path.join(FAKE_DMI_DIR, field)
            if os.path.isfile(fp):
                pairs.append((fp, os.path.join(DMI_DIR, field)))
        try:
            _write_mount_service(pairs, log)
        except Exception:
            pass
    return ok


def spoof(components=None, dry_run=False, log=print):
    comps = [c for c in (components or COMPONENTS.keys()) if c in COMPONENTS]
    if not comps:
        log("[!] компоненты не выбраны")
        return False
    if not dry_run and not _need_root(log):
        return False
    backup = None
    if not dry_run:
        backup = load_backup()
        if backup is None:
            backup = {"created_at": datetime.now().isoformat(timespec="seconds")}
            save_backup(backup)
            log(f"[+] бэкап создан: {BACKUP_PATH}")
        else:
            log(f"[i] бэкап уже есть: {BACKUP_PATH}")
    else:
        log("[i] dry-run: ничего не записывается")

    ok_all = True
    for name in ("machineid", "hostname", "mac", "dmi", "cpu"):
        if name not in comps:
            continue
        try:
            if name == "machineid":
                res = _spoof_machineid(dry_run, log, backup)
            elif name == "hostname":
                res = _spoof_hostname(dry_run, log, backup)
            elif name == "mac":
                res = _spoof_mac(dry_run, log, backup)
            elif name == "dmi":
                res = _spoof_dmi(dry_run, log, backup)
            else:
                res = _spoof_cpu(dry_run, log, backup)
            ok_all = ok_all and res
        except Exception as e:
            log(f"[!] {name}: {e}")
            ok_all = False
    if backup is not None:
        save_backup(backup)
    log("[i] готово (dry-run)." if dry_run else "[i] готово. Часть изменений — после перелогина/перезагрузки.")
    return ok_all


# ---------------------------------------------------------------- restore

def _is_mounted(target):
    txt = read_file("/proc/mounts", "") or ""
    return f" {target} " in txt


def _restore_mounts(log):
    targets = [os.path.join(DMI_DIR, f) for f in DMI_FIELDS] + ["/proc/cpuinfo"]
    for t in targets:
        if _is_mounted(t):
            run(["umount", t])
    if os.path.exists(UNIT_PATH):
        run(["systemctl", "disable", "--now", "acciving-dmi.service"])
        try:
            os.remove(UNIT_PATH)
        except OSError:
            pass
        run(["systemctl", "daemon-reload"])
        log("[+] systemd unit удалён")
    for p in (MOUNT_SCRIPT, FAKE_CPUINFO):
        try:
            if os.path.exists(p):
                os.remove(p)
        except OSError:
            pass
    if os.path.isdir(FAKE_DMI_DIR):
        shutil.rmtree(FAKE_DMI_DIR, ignore_errors=True)
    log("[+] DMI/CPU mounts сняты")


def restore(components=None, log=print):
    comps = [c for c in (components or COMPONENTS.keys()) if c in COMPONENTS]
    if not _need_root(log):
        return False
    backup = load_backup()
    if not backup:
        log("[!] бэкапа нет")
        return False
    ok = True
    if "machineid" in comps and "machineid" in backup:
        info = backup["machineid"]
        try:
            if info.get("etc") is not None:
                write_file("/etc/machine-id", info["etc"] + "\n")
            if not info.get("dbus_link") and info.get("dbus") is not None:
                write_file("/var/lib/dbus/machine-id", info["dbus"] + "\n")
            log("[+] machine-id восстановлен")
        except OSError as e:
            log(f"[!] machine-id: {e}")
            ok = False
    if "hostname" in comps and "hostname" in backup:
        info = backup["hostname"]
        try:
            if info.get("etc") is not None:
                write_file("/etc/hostname", info["etc"] + "\n")
            if info.get("hosts") is not None:
                write_file("/etc/hosts", info["hosts"])
            if info.get("etc"):
                r = run(["hostnamectl", "set-hostname", info["etc"]])
                if r is None or r.returncode != 0:
                    run(["hostname", info["etc"]])
            log("[+] hostname восстановлен")
        except OSError as e:
            log(f"[!] hostname: {e}")
            ok = False
    if "mac" in comps and "mac" in backup:
        for name, info in backup.get("mac", {}).items():
            try:
                r = run(["ip", "link", "set", "dev", name, "address", info["mac"]])
                if r is None or r.returncode != 0:
                    ok = False
                lf = info.get("link")
                if lf and os.path.exists(lf):
                    os.remove(lf)
                elif os.path.exists(_link_file_for(name)):
                    os.remove(_link_file_for(name))
                log(f"[+] MAC {name} восстановлен")
            except OSError as e:
                log(f"[!] MAC {name}: {e}")
                ok = False
    if "dmi" in comps or "cpu" in comps:
        _restore_mounts(log)
    if set(comps) == set(COMPONENTS) and ok:
        try:
            os.remove(BACKUP_PATH)
            log("[i] бэкап удалён")
        except OSError:
            pass
    log("[i] оригиналы возвращены" if ok else "[!] restore завершён с ошибками")
    return ok


# ---------------------------------------------------------------- history / diff / anomalies

def _db_load():
    try:
        with open(DB_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            data = {}
    except (OSError, ValueError):
        data = {}
    data.setdefault("next_snapshot_id", 1)
    data.setdefault("snapshots", [])
    return data


def _db_save(db):
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    tmp = DB_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(db, f, ensure_ascii=False)
    os.replace(tmp, DB_PATH)


def take_snapshot(label="manual", data=None):
    if data is None:
        data = collect_snapshot()
    ts = data.get("collected_at") or datetime.now().isoformat(timespec="seconds")
    db = _db_load()
    sid = int(db["next_snapshot_id"])
    db["next_snapshot_id"] = sid + 1
    db["snapshots"].append({"id": sid, "ts": ts, "label": label, "data": data})
    _db_save(db)
    return sid


def list_snapshots():
    db = _db_load()
    return [{"id": s.get("id"), "ts": s.get("ts"), "label": s.get("label"),
             "size": len(json.dumps(s.get("data"), ensure_ascii=False))}
            for s in sorted(db["snapshots"], key=lambda x: x.get("id", 0))]


def get_snapshot(sid):
    try:
        sid = int(sid)
    except (TypeError, ValueError):
        return None
    for s in _db_load()["snapshots"]:
        if s.get("id") == sid:
            return s.get("data")
    return None


def flatten(obj, prefix=""):
    out = {}
    if isinstance(obj, dict):
        if not obj and prefix:
            out[prefix] = "{}"
        for k, v in obj.items():
            key = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, dict):
                out.update(flatten(v, key))
            elif isinstance(v, list):
                out[key] = json.dumps(v, ensure_ascii=False, sort_keys=True)
            else:
                out[key] = v
    else:
        out[prefix] = obj
    return out


def _short(v, limit=100):
    s = "" if v is None else str(v)
    return s if len(s) <= limit else s[:limit - 3] + "..."


def diff_dicts(a, b):
    fa, fb = flatten(a), flatten(b)
    diff = []
    for key in sorted(set(fa) | set(fb)):
        if key == "collected_at":
            continue
        if key not in fa:
            diff.append({"path": key, "change": "added", "old": None, "new": fb[key]})
        elif key not in fb:
            diff.append({"path": key, "change": "removed", "old": fa[key], "new": None})
        elif fa[key] != fb[key]:
            diff.append({"path": key, "change": "changed", "old": fa[key], "new": fb[key]})
    return diff


def diff_summary(diff):
    c = {"added": 0, "removed": 0, "changed": 0}
    for d in diff or []:
        c[d["change"]] = c.get(d["change"], 0) + 1
    return c


def diff_lines(diff, limit=60):
    c = diff_summary(diff)
    lines = [f"[i] changes: +{c['added']} added · -{c['removed']} removed · ~{c['changed']} changed"]
    for d in (diff or [])[:limit]:
        sign = {"added": "+", "removed": "-", "changed": "~"}[d["change"]]
        if d["change"] == "changed":
            lines.append(f"[~] {sign} {d['path']}: {_short(d['old'], 52)} -> {_short(d['new'], 52)}")
        elif d["change"] == "added":
            lines.append(f"[+] {sign} {d['path']} = {_short(d['new'], 52)}")
        else:
            lines.append(f"[!] {sign} {d['path']} (was {_short(d['old'], 52)})")
    if len(diff or []) > limit:
        lines.append(f"[i] ... and {len(diff) - limit} more")
    return lines


def export_diff_html(a_id, b_id, diff, path=None):
    _ensure_dirs()
    path = path or os.path.join(REPORTS_DIR, f"diff_{a_id}_vs_{b_id}.html")
    color = {"added": "#4ade80", "removed": "#f87171", "changed": "#fbbf24"}
    rows = "".join(
        f"<tr><td style='color:{color.get(d['change'],'#fff')}'>{html.escape(d['change'])}</td>"
        f"<td>{html.escape(d['path'])}</td><td>{html.escape(_short(d['old'], 300))}</td>"
        f"<td>{html.escape(_short(d['new'], 300))}</td></tr>" for d in (diff or [])
    )
    doc = ("<!doctype html><html><head><meta charset='utf-8'><style>"
           "body{background:#0b0b0f;color:#e4e4e7;font-family:monospace;padding:20px}"
           "td,th{border:1px solid #27272a;padding:4px 6px;font-size:12px}th{color:#2dd4bf;text-align:left}"
           "</style></head><body>"
           f"<h2>Acciving Spoofer — snapshot #{a_id} vs #{b_id}</h2>"
           "<table><tr><th>change</th><th>path</th><th>old</th><th>new</th></tr>" + rows + "</table></body></html>")
    try:
        write_file(path, doc)
        return path
    except OSError:
        return None


def export_diff_json(a_id, b_id, diff, path=None):
    _ensure_dirs()
    path = path or os.path.join(REPORTS_DIR, f"diff_{a_id}_vs_{b_id}.json")
    try:
        write_file(path, json.dumps({"a": a_id, "b": b_id, "diff": diff}, indent=2, ensure_ascii=False))
        return path
    except OSError:
        return None


def anomaly_scan():
    snaps = list_snapshots()
    if not snaps:
        return [{"severity": "info", "title": "No snapshots", "detail": "Take a snapshot first."}]
    cur = get_snapshot(snaps[-1]["id"]) or {}
    prev = get_snapshot(snaps[-2]["id"]) if len(snaps) >= 2 else None
    out = []

    def add(sev, title, detail):
        out.append({"severity": sev, "title": title, "detail": detail})

    placeholders = {"", "default string", "none", "not specified", "to be filled by o.e.m.", "system serial number", "n/a"}
    dmi = cur.get("dmi") or {}
    for field in ("product_serial", "board_serial", "chassis_serial"):
        if str(dmi.get(field, "")).strip().lower() in placeholders:
            add("info", "DMI placeholder", f"{field} = {dmi.get(field)!r}")
    uuid_val = str(dmi.get("product_uuid", ""))
    if uuid_val in ("", "00000000-0000-0000-0000-000000000000", "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF"):
        add("warn", "DMI UUID empty", f"product_uuid = {uuid_val!r}")
    if cur.get("machine_id") and cur.get("dbus_id") and cur["machine_id"] != cur["dbus_id"]:
        add("warn", "machine-id mismatch", "/etc/machine-id != /var/lib/dbus/machine-id")
    hn = cur.get("hostname") or {}
    if hn.get("live") and hn.get("etc") and hn["live"].strip() != hn["etc"].strip():
        add("info", "hostname mismatch", f"live={hn['live']} etc={hn['etc']}")
    macs = {}
    for nic in cur.get("network") or []:
        macs.setdefault(nic.get("mac"), []).append(nic.get("name"))
    for mac, names in macs.items():
        if mac and len(names) > 1:
            add("high", "Duplicate MAC", f"{mac}: {', '.join(names)}")
    for mon in cur.get("monitors") or []:
        if str(mon.get("serial")) == "00000000":
            add("info", "Monitor serial is zero", f"{mon.get('connector')}")
    if prev:
        for section, keyname, label, sev in (
            ("dmi", None, "DMI", "info"), ("block", None, "Block device", "warn"),
            ("pci", None, "PCI device", "warn"), ("usb", None, "USB device", "info"),
        ):
            a = prev.get(section) or {}
            b = cur.get(section) or {}
            if isinstance(a, dict) and isinstance(b, dict):
                added = sorted(set(b) - set(a))
                removed = sorted(set(a) - set(b))
                if added:
                    add(sev, f"{label} appeared", ", ".join(added[:6]))
                if removed:
                    add(sev, f"{label} disappeared", ", ".join(removed[:6]))
        mods_a, mods_b = set(prev.get("modules") or []), set(cur.get("modules") or [])
        if mods_b - mods_a:
            add("warn", "Kernel modules loaded", ", ".join(sorted(mods_b - mods_a)[:8]))
        if mods_a - mods_b:
            add("info", "Kernel modules removed", ", ".join(sorted(mods_a - mods_b)[:8]))
        if prev.get("machine_id") != cur.get("machine_id"):
            add("info", "machine-id changed", "value differs from previous snapshot")
        if (prev.get("dmi") or {}).get("product_uuid") != dmi.get("product_uuid"):
            add("info", "DMI UUID changed", f"{(prev.get('dmi') or {}).get('product_uuid')!r} -> {dmi.get('product_uuid')!r}")
    if not out:
        add("info", "No anomalies", "Configuration looks consistent.")
    return out


def anomaly_lines(findings):
    out = []
    for f in findings:
        tag = "[!]" if f["severity"] in ("high", "warn") else "[i]"
        out.append(f"{tag} [{f['severity'].upper()}] {f['title']}: {f['detail']}")
    return out


def health_score(findings=None):
    findings = anomaly_scan() if findings is None else findings
    pen = {"high": 12, "warn": 5, "info": 1}
    score = 100
    for f in findings:
        if f.get("title") == "No anomalies":
            continue
        score -= pen.get(f.get("severity"), 1)
    return max(0, min(100, score))


def health_lines():
    findings = anomaly_scan()
    score = health_score(findings)
    filled = round(score / 5)
    bar = "█" * filled + "░" * (20 - filled)
    real = [f for f in findings if f.get("title") != "No anomalies"]
    return [f"[i] integrity score: {score}/100  [{bar}]", f"[i] findings: {len(real)}"] + anomaly_lines(findings)


def device_genealogy():
    snaps = list_snapshots()
    devices = {}
    for meta in snaps:
        snap = get_snapshot(meta["id"]) or {}
        ts = meta["ts"]
        for section in ("pci", "usb", "block", "network"):
            items = snap.get(section)
            if isinstance(items, list):
                mapd = {str(i.get("name") or i.get("connector")): i for i in items}
            elif isinstance(items, dict):
                mapd = items
            else:
                continue
            for did, info in mapd.items():
                key = f"{section}:{did}"
                d = devices.setdefault(key, {"device": key, "section": section, "info": info,
                                             "first_seen": ts, "last_seen": ts, "appearances": 0})
                d["last_seen"] = ts
                d["appearances"] += 1
                d["info"] = info
    return sorted(devices.values(), key=lambda x: (x["first_seen"], x["device"]))


def dna_tree(snap):
    nodes = []
    nodes.append((0, f"SYSTEM {snap.get('host', '?')}", f"{snap.get('os', {}).get('name')} · kernel {snap.get('kernel')}", "ok"))
    nodes.append((1, f"CPU {snap.get('cpu', {}).get('model')}", f"threads={snap.get('cpu', {}).get('threads')} vendor={snap.get('cpu', {}).get('vendor')}", "ok"))
    dmi = snap.get("dmi") or {}
    nodes.append((1, f"MOTHERBOARD {dmi.get('sys_vendor')} {dmi.get('board_name') or dmi.get('product_name')}", f"serial={dmi.get('board_serial')}", "ok"))
    nodes.append((2, f"BIOS {dmi.get('bios_vendor')} {dmi.get('bios_version')}", f"date={dmi.get('bios_date')}", "ok"))
    for name, p in (snap.get("pci") or {}).items():
        nodes.append((1, f"PCI {name}", f"{p.get('vendor')}:{p.get('device')} driver={p.get('driver')}", "ok"))
    for name, u in (snap.get("usb") or {}).items():
        nodes.append((1, f"USB {name} {u.get('name') or ''}", f"{u.get('vendor')}:{u.get('product')} serial={u.get('serial')}", "ok"))
    for name, b in (snap.get("block") or {}).items():
        nodes.append((1, f"STORAGE {name} {b.get('model') or ''}", f"serial={b.get('serial')} fstype={b.get('fstype')} uuid={b.get('uuid')}", "ok"))
    for nic in snap.get("network") or []:
        nodes.append((1, f"NET {nic.get('name')}", f"mac={nic.get('mac')}", "ok"))
    for mon in snap.get("monitors") or []:
        nodes.append((1, f"MONITOR {mon.get('connector')}", f"serial={mon.get('serial')} product={mon.get('product')}", "ok"))
    return nodes


def dna_lines(nodes):
    lines = []
    for idx, (depth, label, detail, status) in enumerate(nodes, 1):
        prefix = ("  " * (depth - 1)) + ("└─ " if depth else "")
        lines.append(f"[i] {idx:>2}. {prefix}{label}")
    return lines


def export_dna_html(sid=None, path=None):
    snaps = list_snapshots()
    if sid is None:
        if not snaps:
            return None
        sid = snaps[-1]["id"]
    snap = get_snapshot(sid)
    if not snap:
        return None
    _ensure_dirs()
    path = path or os.path.join(REPORTS_DIR, f"dna_{sid}.html")
    nodes = dna_tree(snap)
    rows = "".join(
        f"<div>{idx:>2}. {'&nbsp;&nbsp;' * max(0, d - 1)}{'└─ ' if d else ''}{html.escape(str(label))}"
        f" <span style='color:#71717a'>— {html.escape(str(detail))}</span></div>"
        for idx, (d, label, detail, st) in enumerate(nodes, 1)
    )
    doc = ("<!doctype html><html><head><meta charset='utf-8'><style>"
           "body{background:#0b0b0f;color:#e4e4e7;font-family:monospace;padding:20px;font-size:13px}"
           "h1{color:#2dd4bf;font-size:18px}</style></head><body>"
           f"<h1>Acciving Spoofer — Hardware DNA · snapshot #{sid}</h1>{rows}</body></html>")
    try:
        write_file(path, doc)
        return path
    except OSError:
        return None


# ---------------------------------------------------------------- profiles / verify / cleaner / tools

def capture_identity(components=None):
    snap = collect_snapshot()
    values = {"machine_id": snap.get("machine_id"), "hostname": snap.get("hostname", {}).get("etc") or snap.get("host"),
              "dmi": snap.get("dmi") or {}, "mac": {n["name"]: n["mac"] for n in snap.get("network") or []}}
    return values


def _profile_path(name):
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", name.strip()) or "profile"
    return os.path.join(PROFILES_DIR, safe + ".json")


def save_profile(name, components=None, log=print):
    _ensure_dirs()
    data = {"name": name, "created_at": datetime.now().isoformat(timespec="seconds"), "values": capture_identity(components)}
    try:
        write_file(_profile_path(name), json.dumps(data, indent=2, ensure_ascii=False))
        cfg = load_config()
        cfg["last_profile"] = name
        save_config(cfg)
        log(f"[+] профиль сохранён: {name}")
        return True
    except OSError as e:
        log(f"[!] профиль не сохранён: {e}")
        return False


def list_profiles():
    _ensure_dirs()
    out = []
    try:
        for fn in sorted(os.listdir(PROFILES_DIR)):
            if fn.endswith(".json"):
                data = load_json(os.path.join(PROFILES_DIR, fn), {}) or {}
                out.append({"name": data.get("name") or fn[:-5], "created_at": data.get("created_at") or "?"})
    except OSError:
        pass
    return out


def load_profile(name):
    return load_json(_profile_path(name))


def delete_profile(name, log=print):
    try:
        os.remove(_profile_path(name))
        log(f"[+] профиль удалён: {name}")
        return True
    except OSError as e:
        log(f"[!] профиль не удалён: {e}")
        return False


def apply_profile(name, log=print):
    if not _need_root(log):
        return False
    data = load_profile(name)
    if not data:
        log(f"[!] профиль не найден: {name}")
        return False
    values = data.get("values") or {}
    backup = load_backup() or {"created_at": datetime.now().isoformat(timespec="seconds")}
    ok = True
    if values.get("machine_id"):
        backup.setdefault("machineid", {"etc": (read_file("/etc/machine-id", "") or "").strip(),
                                        "dbus": None, "dbus_link": False})
        try:
            write_file("/etc/machine-id", values["machine_id"] + "\n")
            if os.path.exists("/var/lib/dbus") and not os.path.islink("/var/lib/dbus/machine-id"):
                write_file("/var/lib/dbus/machine-id", values["machine_id"] + "\n")
            log(f"[+] machine-id -> {values['machine_id']}")
        except OSError as e:
            log(f"[!] machine-id: {e}")
            ok = False
    if values.get("hostname"):
        hn = values["hostname"]
        backup.setdefault("hostname", {"etc": (read_file("/etc/hostname", "") or "").strip(),
                                        "hosts": read_file("/etc/hosts", "")})
        try:
            write_file("/etc/hostname", hn + "\n")
            r = run(["hostnamectl", "set-hostname", hn])
            if r is None or r.returncode != 0:
                run(["hostname", hn])
            log(f"[+] hostname -> {hn}")
        except OSError as e:
            log(f"[!] hostname: {e}")
            ok = False
    if values.get("mac"):
        for item in list_ifaces():
            nm = item["name"]
            if nm in values["mac"] and values["mac"][nm] != item["mac"]:
                backup.setdefault("mac", {}).setdefault(nm, {"mac": item["mac"], "link": None})
                r = run(["ip", "link", "set", "dev", nm, "address", values["mac"][nm]])
                if r is None or r.returncode != 0:
                    ok = False
                log(f"[+] MAC {nm} -> {values['mac'][nm]}")
    if values.get("dmi"):
        backup.setdefault("dmi", _read_dmi())
        _ensure_dirs()
        pairs = []
        for field, val in values["dmi"].items():
            target = os.path.join(DMI_DIR, field)
            fake = os.path.join(FAKE_DMI_DIR, field)
            try:
                write_file(fake, str(val) + "\n")
            except OSError:
                continue
            if _mount_over(fake, target, log):
                pairs.append((fake, target))
            log(f"[+] DMI {field} -> {val}")
        if pairs:
            _write_mount_service(pairs, log)
    save_backup(backup)
    log(f"[+] профиль применён: {data.get('name') or name}" if ok else "[!] профиль применён с ошибками")
    return ok


def codename():
    a = ["GHOST", "PHANTOM", "VIPER", "CIPHER", "NOMAD", "ONYX", "RAVEN", "ECHO", "TITAN", "KRAKEN"]
    b = ["ZERO", "VOID", "PULSE", "CORE", "WOLF", "HAWK", "DRIFT", "NOVA", "STORM", "FANG"]
    return f"{secrets.choice(a)}-{secrets.choice(b)}-{secrets.token_hex(2).upper()}"


def verify_lines(log=print):
    snap = collect_snapshot()
    dmi = snap.get("dmi") or {}
    lines = [
        f"[i] host: {snap.get('hostname', {}).get('live')}  (etc: {snap.get('hostname', {}).get('etc')})",
        f"[i] os: {snap.get('os', {}).get('name')}  kernel {snap.get('kernel')}",
        f"[i] machine-id: {snap.get('machine_id')}",
        f"[i] dbus-id:    {snap.get('dbus_id')}",
        f"[i] DMI uuid:   {dmi.get('product_uuid')}",
        f"[i] DMI system: {dmi.get('sys_vendor')} / {dmi.get('product_name')} serial={dmi.get('product_serial')}",
        f"[i] DMI board:  {dmi.get('board_vendor')} / {dmi.get('board_name')} serial={dmi.get('board_serial')}",
        f"[i] DMI bios:   {dmi.get('bios_vendor')} {dmi.get('bios_version')} {dmi.get('bios_date')}",
        f"[i] cpu: {snap.get('cpu', {}).get('model')}",
        f"[i] ram: {snap.get('memory_kb', 0) // 1024} MB",
    ]
    for nic in snap.get("network") or []:
        lines.append(f"[i] nic: {nic['name']} mac={nic['mac']}")
    for name, b in (snap.get("block") or {}).items():
        if b.get("type") == "disk":
            lines.append(f"[i] disk {name}: {b.get('model')} serial={b.get('serial')}")
    for mon in snap.get("monitors") or []:
        lines.append(f"[i] monitor {mon.get('connector')}: serial={mon.get('serial')} product={mon.get('product')}")
    lines.append(f"[i] mounts active: dmi={_is_mounted(os.path.join(DMI_DIR, 'product_uuid'))} cpu={_is_mounted('/proc/cpuinfo')}")
    r = run(["systemctl", "is-active", "acciving-dmi.service"])
    if r is not None:
        lines.append(f"[i] acciving-dmi.service: {(r.stdout or '').strip() or 'inactive'}")
    _ensure_dirs()
    path = os.path.join(REPORTS_DIR, f"verify_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt")
    try:
        write_file(path, "\n".join(lines) + "\n")
        lines.append(f"[+] отчёт сохранён: {path}")
    except OSError:
        pass
    for line in lines:
        log(line)
    return lines


def hwid_card(log=print):
    snap = collect_snapshot()
    dmi = snap.get("dmi") or {}
    code = codename()
    inner = 66
    rows = [
        ("ACCIVING SPOOFER  ·  HARDWARE PASSPORT (LINUX)", True),
        (f"codename: {code:<18} issued: {datetime.now().strftime('%d.%m.%Y %H:%M')}", False),
        ("", False),
        (f"{'HOST':<11}{snap.get('hostname', {}).get('live')}", False),
        (f"{'MACHINE-ID':<11}{snap.get('machine_id')}", False),
        (f"{'DMI UUID':<11}{dmi.get('product_uuid')}", False),
        (f"{'SYSTEM':<11}{dmi.get('sys_vendor')} / {dmi.get('product_name')}", False),
        (f"{'BOARD':<11}{dmi.get('board_name')} / {dmi.get('board_serial')}", False),
        (f"{'BIOS':<11}{dmi.get('bios_version')} {dmi.get('bios_date')}", False),
        (f"{'CPU':<11}{snap.get('cpu', {}).get('model')}", False),
        (f"{'KERNEL':<11}{snap.get('kernel')}", False),
    ]
    for nic in (snap.get("network") or [])[:2]:
        rows.append((f"{'NIC':<11}{nic['name']} {nic['mac']}", False))
    seed = str(snap.get("machine_id")) + str(dmi.get("product_uuid"))
    bars = "".join("#" if (ord(c) + i * 7) % 3 else " " for i, c in enumerate(seed[:32]))
    rows += [("", False), (f"///  {bars}  ///", False)]
    lines = ["+" + "-" * inner + "+"]
    for text, bold in rows:
        lines.append("| " + text[:inner - 2].ljust(inner - 2) + " |")
    lines.append("+" + "-" * inner + "+")
    _ensure_dirs()
    path = os.path.join(REPORTS_DIR, f"passport_{code}.txt")
    try:
        write_file(path, "\n".join(lines) + "\n")
        lines.append(f"[+] сохранено: {path}")
    except OSError:
        pass
    for line in lines:
        log(line)
    return lines


def clean_traces(log=print):
    removed = 0
    freed = 0
    home = os.path.expanduser("~")
    for hist in (".bash_history", ".zsh_history", ".python_history", ".local/share/fish/fish_history"):
        p = os.path.join(home, hist)
        try:
            if os.path.isfile(p):
                freed += os.path.getsize(p)
                with open(p, "w"):
                    pass
                removed += 1
                log(f"[+] history cleared: {hist}")
        except OSError:
            pass
    steam_roots = [os.path.join(home, ".steam/steam"), os.path.join(home, ".local/share/Steam"),
                   os.path.join(home, ".var/app/com.valvesoftware.Steam/.local/share/Steam")]
    for root in steam_roots:
        for rel in ("logs", "appcache/httpcache", "appcache/librarycache", "config/htmlcache"):
            d = os.path.join(root, rel)
            if not os.path.isdir(d):
                continue
            try:
                for entry in os.scandir(d):
                    try:
                        if entry.is_file(follow_symlinks=False):
                            freed += entry.stat().st_size
                            os.remove(entry.path)
                            removed += 1
                        elif entry.is_dir(follow_symlinks=False):
                            for r, _ds, fs in os.walk(entry.path):
                                for fn in fs:
                                    try:
                                        freed += os.path.getsize(os.path.join(r, fn))
                                    except OSError:
                                        pass
                            shutil.rmtree(entry.path, ignore_errors=True)
                            removed += 1
                    except OSError:
                        pass
                log(f"[+] steam {rel} cleared")
            except OSError:
                pass
    r = run(["resolvectl", "flush-caches"])
    if r is not None and r.returncode == 0:
        log("[+] systemd-resolved caches flushed")
    log(f"[i] cleaner done: {removed} items, {freed // 1024} KB")
    return True


def panic(log=print):
    if not _need_root(log):
        return False
    ok = restore(list(COMPONENTS.keys()), log=log)
    try:
        clean_traces(log=log)
    except Exception as e:
        log(f"[!] cleaner: {e}")
    log("[i] PANIC complete." if ok else "[!] PANIC finished with errors.")
    return ok


def export_dossier():
    snaps = list_snapshots()
    snap = get_snapshot(snaps[-1]["id"]) if snaps else collect_snapshot()
    findings = anomaly_scan()
    score = health_score(findings)
    nodes = dna_tree(snap)
    _ensure_dirs()
    path = os.path.join(REPORTS_DIR, f"dossier_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html")
    dmi = snap.get("dmi") or {}
    ident = "".join(
        f"<tr><td style='color:#71717a'>{html.escape(k)}</td><td>{html.escape(str(v))}</td></tr>"
        for k, v in (
            ("Host", snap.get("hostname", {}).get("live")), ("Machine-ID", snap.get("machine_id")),
            ("DBus ID", snap.get("dbus_id")), ("DMI UUID", dmi.get("product_uuid")),
            ("System", f"{dmi.get('sys_vendor')} / {dmi.get('product_name')}"),
            ("Board", f"{dmi.get('board_name')} / {dmi.get('board_serial')}"),
            ("CPU", snap.get("cpu", {}).get("model")), ("Kernel", snap.get("kernel")),
        )
    )
    f_html = "".join(
        f"<div style='color:{'#f87171' if f['severity']=='high' else ('#fbbf24' if f['severity']=='warn' else '#a1a1aa')}'>"
        f"[{html.escape(f['severity'])}] {html.escape(f['title'])}: {html.escape(str(f['detail']))}</div>" for f in findings
    )
    dna = "".join(
        f"<div>{idx:>2}. {'&nbsp;&nbsp;' * max(0, d - 1)}{'└─ ' if d else ''}{html.escape(str(label))} "
        f"<span style='color:#71717a'>— {html.escape(str(detail))}</span></div>"
        for idx, (d, label, detail, st) in enumerate(nodes, 1)
    )
    doc = ("<!doctype html><html><head><meta charset='utf-8'><style>"
           "body{background:#0b0b0f;color:#e4e4e7;font-family:monospace;padding:20px;font-size:13px}"
           "h1{font-size:20px;color:#2dd4bf}h2{font-size:15px;color:#2dd4bf;margin-top:18px}"
           "td{border:1px solid #27272a;padding:4px 8px}</style></head><body>"
           f"<h1>Acciving Spoofer — Full Dossier (Linux)</h1>"
           f"<p style='color:#71717a'>{datetime.now().isoformat(timespec='seconds')} · integrity {score}/100</p>"
           f"<h2>Identity</h2><table>{ident}</table><h2>Anomalies ({len(findings)})</h2>{f_html}"
           f"<h2>Hardware DNA</h2>{dna}</body></html>")
    try:
        write_file(path, doc)
        return path
    except OSError:
        return None


def matrix_fx_available():
    return True
