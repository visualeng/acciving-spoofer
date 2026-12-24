#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Acciving History: snapshots, Ghost History, diff engine, anomaly detector, genealogy, DNA map."""

import base64
import html
import json
import os
import re
import subprocess
from datetime import datetime

import acciving_ops as ops
import hwid_spoofer as hw

DB_PATH = os.path.join(ops.DATA_DIR, "history.json")

SNAP_PS = r"""
[Console]::OutputEncoding=[System.Text.Encoding]::UTF8
$OutputEncoding=[System.Text.Encoding]::UTF8
$ErrorActionPreference='SilentlyContinue'
$o=[ordered]@{}
$o.bios = Get-CimInstance Win32_BIOS | Select-Object SerialNumber,SMBIOSBIOSVersion,Manufacturer,ReleaseDate,Version | Select-Object -First 1
$o.system = Get-CimInstance Win32_ComputerSystemProduct | Select-Object UUID,IdentifyingNumber,Vendor,Name,Version | Select-Object -First 1
$o.baseboard = Get-CimInstance Win32_BaseBoard | Select-Object Manufacturer,Product,SerialNumber,Version | Select-Object -First 1
$o.chassis = Get-CimInstance Win32_SystemEnclosure | Select-Object Manufacturer,SerialNumber,AssetTag,ChassisTypes | Select-Object -First 1
$o.cpu = @(Get-CimInstance Win32_Processor | Select-Object Name,ProcessorId,Manufacturer,NumberOfCores,NumberOfLogicalProcessors)
$o.memory = @(Get-CimInstance Win32_PhysicalMemory | Select-Object DeviceLocator,BankLabel,Manufacturer,PartNumber,SerialNumber,Capacity,Speed)
$o.disks = @(Get-CimInstance Win32_DiskDrive | Select-Object Index,Model,SerialNumber,Size,InterfaceType,MediaType,DeviceID,PNPDeviceID,FirmwareRevision)
$o.gpu = @(Get-CimInstance Win32_VideoController | Select-Object Name,PNPDeviceID,DriverVersion,AdapterRAM)
$o.os = Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber,InstallDate,SerialNumber | Select-Object -First 1
$o.drivers = @(Get-CimInstance Win32_PnPSignedDriver | Select-Object DeviceID,DeviceName,DriverVersion,DriverDate,Manufacturer,DeviceClass)
$o.pnp = @(Get-PnpDevice | Select-Object InstanceId,Class,FriendlyName,Status,Present)
$o.net = @(Get-NetAdapter | Select-Object Name,InterfaceDescription,MacAddress,InterfaceGuid,Status,PnpDeviceID)
try { $o.tpm = Get-Tpm | Select-Object TpmPresent,TpmReady,TpmEnabled } catch { $o.tpm = $null }
$o | ConvertTo-Json -Depth 5 -Compress
"""


def _ps_json(ps_cmd, timeout=120):
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_cmd],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout,
        )
    except Exception:
        return None
    if r.returncode != 0 or not r.stdout or not r.stdout.strip():
        return None
    try:
        return json.loads(r.stdout)
    except ValueError:
        return None


def _first(x):
    if isinstance(x, list):
        return x[0] if x else None
    return x


def _lst(x):
    if x is None:
        return []
    if isinstance(x, list):
        return x
    return [x]


# ---------------------------------------------------------------- collector

def collect_snapshot():
    data = _ps_json(SNAP_PS) or {}
    snap = {
        "schema": 1,
        "collected_at": datetime.now().isoformat(timespec="seconds"),
        "host": os.environ.get("COMPUTERNAME", ""),
        "bios": _first(data.get("bios")),
        "system": _first(data.get("system")),
        "baseboard": _first(data.get("baseboard")),
        "chassis": _first(data.get("chassis")),
        "os": _first(data.get("os")),
        "cpu": _lst(data.get("cpu")),
        "memory": _lst(data.get("memory")),
        "disks": _lst(data.get("disks")),
        "gpu": _lst(data.get("gpu")),
        "network": _lst(data.get("net")),
        "tpm": _first(data.get("tpm")) if data.get("tpm") else None,
        "drivers": {},
        "pnp": {},
        "volumes": {},
        "monitors": [],
        "pci": {},
        "network_cache": {},
        "registry": {},
        "hardware_cpu": {},
    }
    for d in _lst(data.get("drivers")):
        if not isinstance(d, dict):
            continue
        dev = d.get("DeviceID")
        if dev:
            snap["drivers"][dev] = {
                "name": d.get("DeviceName"),
                "version": d.get("DriverVersion"),
                "date": str(d.get("DriverDate")),
                "class": d.get("DeviceClass"),
                "manufacturer": d.get("Manufacturer"),
            }
    for p in _lst(data.get("pnp")):
        if not isinstance(p, dict):
            continue
        iid = p.get("InstanceId")
        if iid:
            snap["pnp"][iid] = {
                "class": p.get("Class"),
                "name": p.get("FriendlyName"),
                "status": p.get("Status"),
                "present": bool(p.get("Present")),
            }
    for path, name in hw.REG_ITEMS:
        value = hw.reg_get(path, name)
        if value is not None:
            snap["registry"][name if name != "ComputerName" or "Active" in path else "ComputerNamePending"] = value
    for path in hw._cpu_instances():
        snap["hardware_cpu"] = {
            "name": hw.reg_get(path, "ProcessorNameString"),
            "identifier": hw.reg_get(path, "Identifier"),
            "vendor": hw.reg_get(path, "VendorIdentifier"),
        }
        break
    for drive in hw.list_fixed_drives():
        info = None
        try:
            info = hw.read_volume_serial(drive)
        except OSError:
            pass
        if info:
            low_val = info["value"] & 0xFFFFFFFF
            fs = info["fs"]
        else:
            low_val = hw.get_volume_serial(drive)
            fs = hw.get_volume_fs(drive) or "?"
        snap["volumes"][drive] = {
            "serial": f"{low_val:08X}" if low_val is not None else None,
            "fs": fs,
        }
    for path, _name, blob in hw._iter_edid_values():
        summary = hw._edid_summary(blob)
        if summary:
            snap["monitors"].append({"path": "\\".join(path.split("\\")[-3:]), "summary": summary})
    for _v, _i, path in hw._iter_pci_devices():
        hwid = hw._reg_get_multi(path, "HardwareID")
        if not hwid:
            continue
        snap["pci"][path] = {
            "class": (hw.reg_get(path, "ClassGUID") or "").lower(),
            "hwid": hwid[0] if hwid else None,
        }
    try:
        snap["network_cache"] = {k: v for k, v in hw._iter_network_connections()}
    except Exception:
        pass
    return snap


# ---------------------------------------------------------------- storage

def _db_load():
    try:
        with open(DB_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            data = {}
    except (OSError, ValueError):
        data = {}
    data.setdefault("next_snapshot_id", 1)
    data.setdefault("next_comparison_id", 1)
    data.setdefault("snapshots", [])
    data.setdefault("comparisons", [])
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
             "size": len(json.dumps(s.get("data"), ensure_ascii=False))} for s in sorted(db["snapshots"], key=lambda x: x.get("id", 0))]


def get_snapshot(sid):
    try:
        sid = int(sid)
    except (TypeError, ValueError):
        return None
    for s in _db_load()["snapshots"]:
        if s.get("id") == sid:
            return s.get("data")
    return None


def delete_snapshot(sid):
    db = _db_load()
    try:
        sid = int(sid)
    except (TypeError, ValueError):
        return
    db["snapshots"] = [s for s in db["snapshots"] if s.get("id") != sid]
    _db_save(db)


# ---------------------------------------------------------------- diff engine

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


def _short(v, limit=110):
    s = "" if v is None else str(v)
    return s if len(s) <= limit else s[:limit - 3] + "..."


def diff_snapshots(a_id, b_id):
    a = get_snapshot(a_id)
    b = get_snapshot(b_id)
    if a is None or b is None:
        return None
    return diff_dicts(a, b)


def diff_dicts(a, b):
    fa = flatten(a)
    fb = flatten(b)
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
    counts = {"added": 0, "removed": 0, "changed": 0}
    for d in diff or []:
        counts[d["change"]] = counts.get(d["change"], 0) + 1
    return counts


def diff_lines(diff, limit=60):
    counts = diff_summary(diff)
    lines = [f"[i] changes: +{counts['added']} added · -{counts['removed']} removed · ~{counts['changed']} changed"]
    for d in (diff or [])[:limit]:
        sign = {"added": "+", "removed": "-", "changed": "~"}[d["change"]]
        path = d["path"]
        if d["change"] == "changed":
            lines.append(f"[~] {sign} {path}: {_short(d['old'], 60)} -> {_short(d['new'], 60)}")
        elif d["change"] == "added":
            lines.append(f"[+] {sign} {path} = {_short(d['new'], 60)}")
        else:
            lines.append(f"[!] {sign} {path} (was {_short(d['old'], 60)})")
    if len(diff or []) > limit:
        lines.append(f"[i] ... and {len(diff) - limit} more")
    return lines


def record_comparison(a_id, b_id, diff):
    db = _db_load()
    cid = int(db["next_comparison_id"])
    db["next_comparison_id"] = cid + 1
    db["comparisons"].append({
        "id": cid, "ts": datetime.now().isoformat(timespec="seconds"),
        "a": int(a_id), "b": int(b_id), "summary": json.dumps(diff_summary(diff)),
    })
    _db_save(db)


def comparison_history(limit=20):
    db = _db_load()
    comps = sorted(db["comparisons"], key=lambda x: x.get("id", 0), reverse=True)[:limit]
    return [{"id": c.get("id"), "ts": c.get("ts"), "a": c.get("a"), "b": c.get("b"),
             "summary": c.get("summary")} for c in comps]


def export_diff_html(a_id, b_id, diff, path=None):
    ops._ensure_dirs()
    if path is None:
        path = os.path.join(ops.REPORTS_DIR, f"diff_{a_id}_vs_{b_id}.html")
    counts = diff_summary(diff)
    rows = []
    color = {"added": "#4ade80", "removed": "#f87171", "changed": "#fbbf24"}
    for d in diff or []:
        rows.append(
            "<tr>"
            f"<td style='color:{color.get(d['change'], '#fff')}'>{html.escape(d['change'])}</td>"
            f"<td>{html.escape(d['path'])}</td>"
            f"<td>{html.escape(_short(d['old'], 400))}</td>"
            f"<td>{html.escape(_short(d['new'], 400))}</td>"
            "</tr>"
        )
    doc = (
        "<!doctype html><html><head><meta charset='utf-8'><title>Acciving Diff "
        f"{a_id} vs {b_id}</title><style>"
        "body{background:#0b0b0f;color:#e4e4e7;font-family:Consolas,monospace;padding:24px}"
        "h1{font-size:18px}table{border-collapse:collapse;width:100%;font-size:12px}"
        "td,th{border:1px solid #27272a;padding:4px 6px;vertical-align:top}th{color:#2dd4bf;text-align:left}"
        "</style></head><body>"
        f"<h1>Acciving Spoofer — snapshot #{a_id} vs #{b_id}</h1>"
        f"<p>added: {counts['added']} · removed: {counts['removed']} · changed: {counts['changed']} · "
        f"generated: {html.escape(datetime.now().isoformat(timespec='seconds'))}</p>"
        "<table><tr><th>change</th><th>path</th><th>old</th><th>new</th></tr>"
        + "".join(rows) + "</table></body></html>"
    )
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write(doc)
        return path
    except OSError:
        return None


def export_diff_json(a_id, b_id, diff, path=None):
    ops._ensure_dirs()
    if path is None:
        path = os.path.join(ops.REPORTS_DIR, f"diff_{a_id}_vs_{b_id}.json")
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(
                {"a": a_id, "b": b_id, "generated": datetime.now().isoformat(timespec="seconds"), "diff": diff},
                f, indent=2, ensure_ascii=False,
            )
        return path
    except OSError:
        return None


# ---------------------------------------------------------------- device changes / anomaly

def device_changes(a_id, b_id):
    a = get_snapshot(a_id) or {}
    b = get_snapshot(b_id) or {}
    pa, pb = a.get("pnp") or {}, b.get("pnp") or {}
    added = sorted(set(pb) - set(pa))
    removed = sorted(set(pa) - set(pb))
    changed = []
    for iid in sorted(set(pa) & set(pb)):
        if pa[iid].get("present") != pb[iid].get("present") or pa[iid].get("status") != pb[iid].get("status"):
            changed.append((iid, pa[iid].get("status"), pb[iid].get("status"),
                            pa[iid].get("present"), pb[iid].get("present")))
    return {"added": added, "removed": removed, "changed": changed}


def anomaly_scan():
    snaps = list_snapshots()
    if not snaps:
        return [{"severity": "info", "title": "No snapshots", "detail": "Take a snapshot first."}]
    cur = get_snapshot(snaps[-1]["id"]) or {}
    prev = get_snapshot(snaps[-2]["id"]) if len(snaps) >= 2 else None
    out = []

    def add(sev, title, detail):
        out.append({"severity": sev, "title": title, "detail": detail})

    # evidence of empty/placeholder hardware strings
    default_serials = {"to be filled by o.e.m.", "default string", "system serial number", "none", "not applicable", ""}
    bios = cur.get("bios") or {}
    if str(bios.get("SerialNumber") or "").strip().lower() in default_serials:
        add("info", "BIOS serial placeholder", f"Win32_BIOS.SerialNumber = {bios.get('SerialNumber')!r}")
    uuid = str((cur.get("system") or {}).get("UUID") or "")
    if uuid in ("", "00000000-0000-0000-0000-000000000000", "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF"):
        add("warn", "SMBIOS UUID empty", f"Win32_ComputerSystemProduct.UUID = {uuid!r}")

    # CPU name mismatch between WMI and HARDWARE hive
    cpu = (cur.get("cpu") or [{}])[0]
    hw_name = (cur.get("hardware_cpu") or {}).get("name")
    if cpu.get("Name") and hw_name and str(cpu.get("Name")).strip() != str(hw_name).strip():
        add("warn", "CPU name mismatch", f"WMI: {cpu.get('Name')}  |  HARDWARE: {hw_name}")

    # duplicate MACs
    macs = {}
    for a in (cur.get("network") or []):
        mac = (a.get("MacAddress") or "").upper()
        if mac and mac not in ("00-00-00-00-00-00",):
            macs.setdefault(mac, []).append(a.get("Name"))
    for mac, names in macs.items():
        if len(names) > 1:
            add("high", "Duplicate MAC address", f"{mac}: {', '.join(str(n) for n in names)}")

    # monitor EDID checksum
    for mon in (cur.get("monitors") or []):
        if "serial=00000000" in str(mon.get("summary")):
            add("info", "Monitor serial is zero", f"{mon.get('path')}: {mon.get('summary')}")

    # PCI HardwareID vs network PnP cache consistency
    pci = cur.get("pci") or {}
    for cpath, pnp in (cur.get("network_cache") or {}).items():
        m = re.match(r"PCI\\(VEN_[0-9A-Fa-f]{4}&DEV_[0-9A-Fa-f]{4})&SUBSYS_([0-9A-Fa-f]{8})&REV_([0-9A-Fa-f]{2})\\", pnp)
        if not m:
            continue
        vendev, subsys, rev = m.group(1).upper(), m.group(2).upper(), m.group(3).upper()
        match = None
        for path, info in pci.items():
            hwid = str(info.get("hwid") or "")
            if f"\\{vendev}&".upper() in hwid.upper():
                match = hwid
                break
        if match and f"SUBSYS_{subsys}" not in match.upper():
            add("high", "NIC PnP cache mismatch", f"cache SUBSYS_{subsys} != Enum\\PCI HardwareID ({match})")

    # history-based anomalies
    if prev:
        changes = device_changes(snaps[-2]["id"], snaps[-1]["id"])
        if changes["added"]:
            add("info", "Devices appeared", ", ".join(changes["added"][:6]))
        if changes["removed"]:
            add("warn", "Devices disappeared", ", ".join(changes["removed"][:6]))
        sensitive = {"diskdrive", "display", "net", "usb", "hidclass", "securitydevices", "scsiadapter", "volume", "system", "processor"}
        d_old = prev.get("drivers") or {}
        d_new = cur.get("drivers") or {}
        for dev in sorted(set(d_old) | set(d_new)):
            o, n = d_old.get(dev), d_new.get(dev)
            if o and not n:
                sev = "high" if str((o or {}).get("class") or "").lower() in sensitive else "warn"
                add(sev, "Driver removed", f"{dev} ({(o or {}).get('class')})")
            elif n and not o:
                sev = "high" if str((n or {}).get("class") or "").lower() in sensitive else "warn"
                add(sev, "Driver installed", f"{dev} ({(n or {}).get('class')}) {n.get('version')}")
            elif o and n and o.get("version") != n.get("version"):
                sev = "high" if str((n or {}).get("class") or "").lower() in sensitive else "warn"
                add(sev, "Driver version changed", f"{dev} ({(n or {}).get('class')}): {o.get('version')} -> {n.get('version')}")
        # identity changes between snapshots
        for section, label in (("bios", "BIOS serial"), ("system", "System UUID"), ("baseboard", "Baseboard serial")):
            ov, nv = prev.get(section) or {}, cur.get(section) or {}
            key = {"bios": "SerialNumber", "system": "UUID", "baseboard": "SerialNumber"}[section]
            if ov.get(key) != nv.get(key):
                add("info", f"{label} changed", f"{ov.get(key)!r} -> {nv.get(key)!r}")
        if (prev.get("registry") or {}).get("MachineGuid") != (cur.get("registry") or {}).get("MachineGuid"):
            add("info", "MachineGuid changed", "registry MachineGuid differs from previous snapshot")

    if not out:
        add("info", "No anomalies", "Configuration looks consistent across snapshots.")
    return out


def anomaly_lines(findings):
    lines = []
    for f in findings:
        tag = {"high": "[!]", "warn": "[!]", "info": "[i]"}.get(f["severity"], "[i]")
        lines.append(f"{tag} [{f['severity'].upper()}] {f['title']}: {f['detail']}")
    return lines


def health_score(findings=None):
    findings = anomaly_scan() if findings is None else findings
    penalty = {"high": 12, "warn": 5, "info": 1}
    score = 100
    for f in findings:
        if f.get("title") == "No anomalies":
            continue
        score -= penalty.get(f.get("severity"), 2)
    return max(0, min(100, score))


def health_lines():
    findings = anomaly_scan()
    score = health_score(findings)
    filled = round(score / 5)
    bar = "█" * filled + "░" * (20 - filled)
    real = [f for f in findings if f.get("title") != "No anomalies"]
    lines = [f"[i] integrity score: {score}/100  [{bar}]",
             f"[i] findings: {len(real)}"]
    lines.extend(anomaly_lines(findings))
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
    nodes = dna_tree(snap)
    ops._ensure_dirs()
    if path is None:
        path = os.path.join(ops.REPORTS_DIR, f"dna_{sid}.html")
    rows = []
    for idx, (depth, label, detail, status) in enumerate(nodes, 1):
        prefix = ("&nbsp;&nbsp;" * max(0, depth - 1)) + ("└─ " if depth else "")
        color = "#f87171" if status == "problem" else "#e4e4e7"
        rows.append(
            f"<div style='color:{color}'>{idx:>2}. {prefix}{html.escape(str(label))}"
            f" <span style='color:#71717a'>— {html.escape(str(detail))}</span></div>"
        )
    doc = (
        "<!doctype html><html><head><meta charset='utf-8'><title>Acciving DNA</title><style>"
        "body{background:#0b0b0f;color:#e4e4e7;font-family:Consolas,monospace;padding:24px;font-size:13px}"
        "h1{font-size:18px;color:#2dd4bf}</style></head><body>"
        f"<h1>Acciving Spoofer — Hardware DNA · snapshot #{sid}</h1>"
        f"<p style='color:#71717a'>{html.escape(str(snap.get('collected_at')))}</p>"
        + "".join(rows) + "</body></html>"
    )
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write(doc)
        return path
    except OSError:
        return None


# ---------------------------------------------------------------- baseline

def set_baseline(sid=None):
    snaps = list_snapshots()
    if sid is None:
        if not snaps:
            return None
        sid = snaps[-1]["id"]
    sid = int(sid)
    if get_snapshot(sid) is None:
        return None
    cfg = ops.load_config()
    cfg["baseline_id"] = sid
    ops.save_config(cfg)
    return sid


def get_baseline():
    return ops.load_config().get("baseline_id")


def baseline_diff_lines():
    bid = get_baseline()
    if not bid:
        return ["[i] baseline not set — History -> Baseline (pins latest snapshot)"]
    base = get_snapshot(bid)
    if not base:
        return [f"[!] baseline snapshot #{bid} missing"]
    cur = collect_snapshot()
    diff = diff_dicts(base, cur)
    c = diff_summary(diff)
    critical_prefixes = (
        "registry.MachineGuid", "system.UUID", "bios.SerialNumber",
        "baseboard.SerialNumber", "registry.SusClientId", "registry.ProductId",
        "volumes.", "hardware_cpu.", "monitors", "network",
    )
    alerts = [d for d in diff if any(d["path"].startswith(p) for p in critical_prefixes)]
    lines = [
        f"[i] baseline: snapshot #{bid} ({base.get('collected_at')}) vs live",
        f"[i] diff: +{c['added']} -{c['removed']} ~{c['changed']}",
    ]
    if alerts:
        lines.append(f"[!] critical identity changes: {len(alerts)}")
        for d in alerts[:20]:
            lines.append(
                f"    {d['change']}: {d['path']}: {_short(d['old'], 40)} -> {_short(d['new'], 40)}"
            )
    else:
        lines.append("[+] critical identities match baseline")
    lines.append(f"[i] other changes (drivers/devices/etc): {max(0, len(diff) - len(alerts))}")
    return lines


def export_dossier():
    snaps = list_snapshots()
    snap = get_snapshot(snaps[-1]["id"]) if snaps else collect_snapshot()
    findings = anomaly_scan()
    score = health_score(findings)
    nodes = dna_tree(snap)
    ops._ensure_dirs()
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(ops.REPORTS_DIR, f"dossier_{stamp}.html")
    sysd = snap.get("system") or {}
    bios = snap.get("bios") or {}
    board = snap.get("baseboard") or {}
    cpu = (snap.get("cpu") or [{}])[0]
    gpu = (snap.get("gpu") or [{}])[0]
    reg = snap.get("registry") or {}
    rows = [
        ("Host", reg.get("ComputerName")),
        ("MachineGuid", reg.get("MachineGuid")),
        ("ProductId", reg.get("ProductId")),
        ("SMBIOS UUID", sysd.get("UUID")),
        ("System", f"{sysd.get('Vendor')} / {sysd.get('Name')}"),
        ("BIOS", f"{bios.get('Manufacturer')} {bios.get('SMBIOSBIOSVersion')} / {bios.get('SerialNumber')}"),
        ("Baseboard", f"{board.get('Manufacturer')} {board.get('Product')} / {board.get('SerialNumber')}"),
        ("CPU", cpu.get("Name")),
        ("GPU", gpu.get("Name")),
        ("Disks", "; ".join(f"{d.get('Model')} / {d.get('SerialNumber')}" for d in (snap.get("disks") or []))),
        ("Monitors", "; ".join(m.get("summary", "") for m in (snap.get("monitors") or []))),
        ("Volumes", "; ".join(f"{k}: {v.get('serial')}" for k, v in (snap.get("volumes") or {}).items())),
    ]
    table = "".join(
        f"<tr><td style='color:#71717a'>{html.escape(str(k))}</td><td>{html.escape(str(v))}</td></tr>"
        for k, v in rows
    )
    f_html = "".join(
        f"<div style='color:{'#f87171' if f['severity']=='high' else ('#fbbf24' if f['severity']=='warn' else '#71717a')}'>"
        f"[{html.escape(f['severity'].upper())}] {html.escape(f['title'])}: {html.escape(str(f['detail']))}</div>"
        for f in findings
    )
    dna_html = "".join(
        f"<div style='color:{'#f87171' if st=='problem' else '#e4e4e7'}'>"
        f"{idx:>2}. {'&nbsp;&nbsp;' * max(0, d - 1)}{'└─ ' if d else ''}{html.escape(str(label))} "
        f"<span style='color:#71717a'>— {html.escape(str(detail))}</span></div>"
        for idx, (d, label, detail, st) in enumerate(nodes, 1)
    )
    doc = (
        "<!doctype html><html><head><meta charset='utf-8'><title>Acciving Dossier</title><style>"
        "body{background:#0b0b0f;color:#e4e4e7;font-family:Consolas,monospace;padding:24px;font-size:13px}"
        "h1{font-size:20px;color:#2dd4bf}h2{font-size:15px;color:#2dd4bf;margin-top:22px}"
        "table{border-collapse:collapse}td{border:1px solid #27272a;padding:4px 8px;vertical-align:top}"
        "</style></head><body>"
        f"<h1>Acciving Spoofer — Full Dossier</h1>"
        f"<p style='color:#71717a'>{html.escape(datetime.now().isoformat(timespec='seconds'))} · "
        f"integrity {score}/100</p>"
        f"<h2>Identity</h2><table>{table}</table>"
        f"<h2>Anomalies ({len(findings)})</h2>{f_html}"
        f"<h2>Hardware DNA</h2>{dna_html}"
        "</body></html>"
    )
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write(doc)
        return path
    except OSError:
        return None


# ---------------------------------------------------------------- genealogy

def device_genealogy():
    snaps = list_snapshots()
    devices = {}
    for meta in snaps:
        snap = get_snapshot(meta["id"]) or {}
        ts = meta["ts"]
        for iid, info in (snap.get("pnp") or {}).items():
            d = devices.setdefault(iid, {
                "instance_id": iid, "name": info.get("name"), "class": info.get("class"),
                "first_seen": ts, "last_seen": ts, "appearances": 0,
                "status_log": [], "driver_log": [], "present_now": False,
            })
            d["last_seen"] = ts
            d["appearances"] += 1
            d["present_now"] = bool(info.get("present"))
            if info.get("name"):
                d["name"] = info.get("name")
            if info.get("class"):
                d["class"] = info.get("class")
            st = (info.get("status"), bool(info.get("present")))
            if not d["status_log"] or d["status_log"][-1][1:] != st:
                d["status_log"].append([ts, st[0], st[1]])
        for devid, drv in (snap.get("drivers") or {}).items():
            d = devices.get(devid)
            if d is None:
                continue
            ver = drv.get("version")
            if not d["driver_log"] or d["driver_log"][-1][1] != ver:
                d["driver_log"].append([ts, ver, drv.get("date")])
    return sorted(devices.values(), key=lambda x: (x["first_seen"], x["instance_id"]))


# ---------------------------------------------------------------- DNA tree

def dna_tree(snap):
    """Плоский список узлов: (depth, label, detail, status)."""
    nodes = []
    reg = snap.get("registry") or {}
    nodes.append((0, f"SYSTEM {reg.get('ComputerName') or snap.get('host') or ''}", "root", "ok"))
    for cpu in (snap.get("cpu") or []):
        nodes.append((1, f"CPU  {cpu.get('Name')}", f"cores={cpu.get('NumberOfCores')} threads={cpu.get('NumberOfLogicalProcessors')}", "ok"))
    board = snap.get("baseboard") or {}
    if board:
        nodes.append((1, f"MOTHERBOARD  {board.get('Manufacturer')} {board.get('Product')}",
                      f"serial={board.get('SerialNumber')}", "ok"))
    bios = snap.get("bios") or {}
    if bios:
        nodes.append((2, f"BIOS  {bios.get('Manufacturer')} {bios.get('SMBIOSBIOSVersion')}",
                      f"serial={bios.get('SerialNumber')}", "ok"))
    for g in (snap.get("gpu") or []):
        nodes.append((1, f"GPU  {g.get('Name')}", f"pnp={g.get('PNPDeviceID')}", "ok"))
    for mem in (snap.get("memory") or []):
        nodes.append((1, f"RAM  {mem.get('DeviceLocator')} {mem.get('PartNumber')}",
                      f"serial={mem.get('SerialNumber')}", "ok"))
    for a in (snap.get("network") or []):
        nodes.append((2, f"NIC  {a.get('Name')} ({a.get('InterfaceDescription')})",
                      f"mac={a.get('MacAddress')} status={a.get('Status')}", "ok"))
    for path, info in (snap.get("pci") or {}).items():
        hwid = str(info.get("hwid") or "")
        cg = str(info.get("class") or "")
        label = "PCI"
        if cg == hw.PCI_WHITELIST.get("{4d36e968-e325-11ce-bfc1-08002be10318}", "").lower() and cg:
            label = "GPU"
        elif "VEN_" in hwid:
            label = "PCI"
        nodes.append((1, f"{label}  {hwid}", f"class={cg}", "ok"))
    for iid, info in (snap.get("pnp") or {}).items():
        if iid.upper().startswith("USB\\") or iid.upper().startswith("USBSTOR\\"):
            status = "ok" if info.get("present") and str(info.get("status")) == "OK" else "problem"
            nodes.append((1, f"USB  {info.get('name') or iid}", f"status={info.get('status')} present={info.get('present')}", status))
    for disk in (snap.get("disks") or []):
        nodes.append((1, f"STORAGE  disk {disk.get('Index')} {disk.get('Model')}",
                      f"serial={disk.get('SerialNumber')} size={disk.get('Size')}", "ok"))
    for drive, info in (snap.get("volumes") or {}).items():
        nodes.append((2, f"VOLUME  {drive}: {info.get('fs')}", f"serial={info.get('serial')}", "ok"))
    for mon in (snap.get("monitors") or []):
        nodes.append((1, f"MONITOR  {mon.get('path')}", str(mon.get("summary")), "ok"))
    tpm = snap.get("tpm")
    if isinstance(tpm, dict):
        nodes.append((1, f"TPM  present={tpm.get('TpmPresent')} ready={tpm.get('TpmReady')}", "security", "ok"))
    return nodes


def dna_lines(nodes):
    lines = []
    for idx, (depth, label, detail, status) in enumerate(nodes, 1):
        prefix = ("  " * (depth - 1)) + ("└─ " if depth else "")
        tag = "[!]" if status == "problem" else "[i]"
        lines.append(f"{tag} {idx:>2}. {prefix}{label}")
    return lines
