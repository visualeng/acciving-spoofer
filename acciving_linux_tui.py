#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Acciving Spoofer — Linux TUI (Arch / CachyOS)."""

import os
import re
import shutil
import sys
import time

import acciving_linux as al

try:
    import acciving_logo
except Exception:
    acciving_logo = None

VERSION = al.VERSION
RESET = "\x1b[0m"
ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
COLORS_ON = bool(sys.stdout.isatty()) and not os.environ.get("NO_COLOR")

GRADIENT = [
    (45, 212, 191), (56, 189, 248), (96, 165, 250), (129, 140, 248),
    (139, 128, 255), (167, 139, 250), (168, 85, 247), (192, 132, 252),
]


def fg(r, g, b):
    return f"\x1b[38;2;{r};{g};{b}m"


C = {
    "cyan": fg(45, 212, 191), "sky": fg(56, 189, 248), "white": fg(228, 228, 231),
    "dim": fg(113, 113, 122), "green": fg(74, 222, 128), "amber": fg(251, 191, 36),
    "red": fg(248, 113, 113),
}


def paint(text, color, bold=False):
    if not COLORS_ON:
        return text
    b = "\x1b[1m" if bold else ""
    return f"{C.get(color, '')}{b}{text}{RESET}"


def _lerp(t):
    t = max(0.0, min(1.0, t))
    pos = t * (len(GRADIENT) - 1)
    a = int(pos)
    b = min(len(GRADIENT) - 1, a + 1)
    f = pos - a
    ca, cb = GRADIENT[a], GRADIENT[b]
    return (int(ca[0] + (cb[0] - ca[0]) * f), int(ca[1] + (cb[1] - ca[1]) * f), int(ca[2] + (cb[2] - ca[2]) * f))


def smooth_gradient(text):
    if not COLORS_ON:
        return text
    n = len(text)
    if n == 0:
        return ""
    return "".join(f"{fg(*_lerp(i / max(1, n - 1)))}{ch}" for i, ch in enumerate(text)) + RESET


def gradient_rule(width=64):
    return smooth_gradient("─" * width)


def gradient_bar(fill, width):
    if not COLORS_ON:
        return "█" * fill + "░" * (width - fill)
    parts = []
    for i in range(width):
        if i < fill:
            r, g, b = _lerp(i / max(1, width - 1))
            parts.append(f"{fg(r, g, b)}█")
        else:
            parts.append(C["dim"] + "░")
    return "".join(parts) + RESET


def vlen(s):
    return len(ANSI_RE.sub("", s))


def pad(s, width):
    return s + " " * max(0, width - vlen(s))


def _clear():
    if COLORS_ON:
        sys.stdout.write("\x1b[2J\x1b[3J\x1b[H")


def colorize(line):
    t = str(line)
    if t.startswith("[+]"):
        return paint(t, "green")
    if t.startswith("[!]"):
        return paint(t, "red")
    if t.startswith("[~]"):
        return paint(t, "sky")
    if t.startswith("[i]"):
        return paint(t, "dim")
    return paint(t, "white")


def _brand():
    return smooth_gradient(f"ACCIVING SPOOFER  v{VERSION}")


def _os_name():
    for line in (al.read_file("/etc/os-release", "") or "").splitlines():
        if line.startswith("PRETTY_NAME="):
            return line.split("=", 1)[1].strip().strip('"')
    return "Linux"


def _status_line():
    root = paint("root yes", "green") if al.is_root() else paint("root no", "amber")
    bak = paint("backup yes", "green") if os.path.exists(al.BACKUP_PATH) else paint("backup none", "dim")
    return paint(_os_name()[:36], "white") + paint("  ·  ", "dim") + root + paint("  ·  ", "dim") + bak


def _menu_rows(items):
    cells = []
    for num, label, desc in items:
        cell = pad(
            paint(num.rjust(2), "cyan") + paint("  " + label[:9].ljust(9) + " ", "white") + paint(desc[:16], "dim"),
            30,
        )
        cells.append(cell)
    return ["  ".join(cells[i:i + 2]) for i in range(0, len(cells), 2)]


def _side_capable():
    term = shutil.get_terminal_size((120, 30))
    return COLORS_ON and term.columns >= 114 and term.lines >= 25


def _render_panel(right, hint):
    _clear()
    out = []
    if _side_capable() and acciving_logo is not None and hasattr(acciving_logo, "big_lines"):
        logo = acciving_logo.big_lines(color=True)
        lw = acciving_logo.BIG_W
        total = max(len(logo), len(right))
        for i in range(total):
            left = ("  " + pad(logo[i], lw)) if i < len(logo) else (" " * (2 + lw))
            r = right[i] if i < len(right) else ""
            out.append(left + "   " + r)
    else:
        out.append("  " + _brand())
        out.append("  " + _status_line())
        out.append("")
        if acciving_logo is not None:
            try:
                for l in acciving_logo.compact_lines(color=COLORS_ON):
                    out.append("  " + l)
                out.append("")
            except Exception:
                pass
        for r in right[2:]:
            out.append(("  " + r) if r else "")
    out.append("")
    out.append("  " + paint(hint, "dim"))
    sys.stdout.write("\n".join(out) + "\n")
    sys.stdout.flush()


def _render_menu(title, items, hint):
    right = [_brand(), _status_line(), gradient_rule(64), "", smooth_gradient(title.upper()), ""] + _menu_rows(items)
    _render_panel(right, hint)


def _render_screen(lines, hint="press enter..."):
    _clear()
    out = ["  " + _brand(), "  " + _status_line(), "  " + gradient_rule(64), ""]
    out += ["  " + colorize(l) for l in lines]
    out += ["", "  " + paint(hint, "dim")]
    sys.stdout.write("\n".join(out) + "\n")
    sys.stdout.flush()


def show_lines(lines):
    rule = gradient_rule(64)
    print()
    print("  " + rule)
    for line in lines:
        print("  " + colorize(line))
    print("  " + rule)
    print()
    try:
        input("  " + paint("press enter...", "dim"))
    except (EOFError, KeyboardInterrupt):
        print()


def _ask():
    try:
        return input("  " + paint(">", "cyan") + " ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return "0"


def _ask_text(prompt, default=""):
    try:
        suffix = f" [{default}]" if default else ""
        return input("  " + paint(prompt + suffix + ": ", "dim")).strip() or default
    except (EOFError, KeyboardInterrupt):
        return default


# ---------------------------------------------------------------- boot animation

_GLITCH = "01<>/\\|#%&*"
BOOT_STEPS = [3, 7, 4, 9, 12, 5, 8, 6, 11, 4, 13, 7, 3, 8]
BOOT_STAGES = [
    (0, "инициализация ядра"),
    (3, "проверка железа"),
    (10, "чтение DMI / SMBIOS"),
    (23, "проверка machine-id"),
    (35, "сканирование PCI и USB"),
    (40, "анализ накопителей"),
    (54, "проверка сетевых интерфейсов"),
    (65, "проверка CPU"),
    (69, "проверка EDID монитора"),
    (82, "поиск аномалий"),
    (92, "подготовка интерфейса"),
    (100, "готово"),
]


def _stage_index(pct):
    idx = 0
    for i, (th, _t) in enumerate(BOOT_STAGES):
        if pct >= th:
            idx = i
    return idx


def _logo_frame(p, step):
    chars = acciving_logo.ASCII_CHARS
    cols = acciving_logo.ASCII_COLORS
    rows = []
    for y, row in enumerate(chars):
        parts = []
        reveal_to = p * (acciving_logo.LOGO_W + 10) - y * 0.9
        for x, ch in enumerate(row):
            if ch == " ":
                parts.append(" ")
                continue
            if x < reveal_to:
                hx = cols[y][x * 6:x * 6 + 6]
                r, g, b = int(hx[0:2], 16), int(hx[2:4], 16), int(hx[4:6], 16)
                parts.append(f"\x1b[38;2;{r};{g};{b}m{ch}")
            else:
                parts.append(paint(_GLITCH[(x * 7 + y * 13 + step) % len(_GLITCH)], "dim"))
        rows.append("   " + "".join(parts) + RESET)
    return rows


def boot_animation():
    if not COLORS_ON or os.environ.get("ACCIVING_NO_ANIM"):
        return
    if acciving_logo is None or not hasattr(acciving_logo, "ASCII_CHARS"):
        return
    if al.load_config().get("anim") is False:
        return
    bar_w = 30
    try:
        sys.stdout.write("\x1b[?25l")
        pct = 0
        for delta in BOOT_STEPS:
            pct += delta
            p = pct / 100.0
            idx = _stage_index(pct)
            sys.stdout.write("\x1b[2J\x1b[3J\x1b[H\n")
            for r in _logo_frame(min(1.0, pct / 35.0), pct):
                sys.stdout.write(r + "\n")
            bar = gradient_bar(int(bar_w * p), bar_w)
            sys.stdout.write(
                "\n   " + bar + paint(f"  {pct:3d}%", "white") + paint(f" (+{delta}%)", "dim")
                + paint(f"  {BOOT_STAGES[idx][1]}...", "dim") + "\n\n"
            )
            for text in [t for th, t in BOOT_STAGES[:idx]][-4:]:
                sys.stdout.write("   " + paint("[ok]", "green") + " " + paint(text, "white") + "\n")
            sys.stdout.flush()
            time.sleep(0.24)
        time.sleep(0.15)
        sys.stdout.write("\x1b[2J\x1b[3J\x1b[H")
        sys.stdout.flush()
    finally:
        sys.stdout.write("\x1b[?25h")


def matrix_rain(seconds=2.4):
    if not COLORS_ON or os.environ.get("ACCIVING_NO_ANIM"):
        return
    import random
    size = shutil.get_terminal_size((84, 24))
    cols = max(20, min(size.columns - 2, 98))
    rows = max(12, min(size.lines - 1, 26))
    glyphs = "01<>/\\|#%&*+=ABCDEFabcdef"
    drops = [{"y": random.randrange(-rows, 0), "len": random.randrange(4, 12)} for _ in range(cols)]
    try:
        sys.stdout.write("\x1b[?25l")
        for _ in range(int(seconds / 0.045)):
            grid = [[" "] * cols for _ in range(rows)]
            colors = [[None] * cols for _ in range(rows)]
            for cx, drop in enumerate(drops):
                for k in range(drop["len"]):
                    y = drop["y"] - k
                    if 0 <= y < rows:
                        grid[y][cx] = random.choice(glyphs)
                        colors[y][cx] = "white" if k == 0 else ("cyan" if k < 3 else "green")
                drop["y"] += 1
                if drop["y"] - drop["len"] > rows:
                    drop["y"] = random.randrange(-6, 0)
                    drop["len"] = random.randrange(4, 12)
            out = ["".join(" " if ch == " " else paint(ch, colors[y][x] or "green") for x, ch in enumerate(row))
                   for y, row in enumerate(grid)]
            sys.stdout.write("\x1b[2J\x1b[3J\x1b[H" + "\n".join(out))
            sys.stdout.flush()
            time.sleep(0.045)
        sys.stdout.write("\x1b[2J\x1b[3J\x1b[H")
        sys.stdout.flush()
    finally:
        sys.stdout.write("\x1b[?25h")


# ---------------------------------------------------------------- main menu logic

MAIN_ACTIONS = [
    ("1", "FULL", "spoof everything"),
    ("2", "MachineID", "machine-id + dbus"),
    ("3", "Hostname", "hostname + hosts"),
    ("4", "MAC", "physical NICs"),
    ("5", "DMI+CPU", "sysfs dmi + cpu"),
    ("6", "Restore", "rollback backup"),
    ("7", "Verify", "HWID report"),
    ("8", "History", "snapshots & diff"),
    ("9", "Devices", "DNA + anomalies"),
    ("10", "Tools", "cleaner / card"),
    ("11", "Profiles", "identity ids"),
    ("0", "Exit", "close the tool"),
]

HISTORY_ACTIONS = [
    ("1", "Snapshot", "capture config"),
    ("2", "Timeline", "ghost history"),
    ("3", "Compare", "diff snapshots"),
    ("4", "Export", "HTML/JSON export"),
    ("5", "Anomalies", "anomaly scan"),
    ("0", "Back", "return"),
]

DEVICES_ACTIONS = [
    ("1", "DNA map", "interactive map"),
    ("2", "Genealogy", "origin & last seen"),
    ("3", "Anomalies", "inconsistency"),
    ("4", "Health", "integrity 0-100"),
    ("5", "ExportDNA", "DNA map -> HTML"),
    ("0", "Back", "return"),
]

TOOLS_ACTIONS = [
    ("1", "Verify", "HWID report"),
    ("2", "Cleaner", "history / steam / dns"),
    ("3", "Card", "HWID passport"),
    ("4", "Dossier", "full HTML report"),
    ("5", "Matrix", "matrix rain fx"),
    ("6", "Anim", "toggle anim"),
    ("0", "Back", "return"),
]

PROFILE_ACTIONS = [
    ("1", "Save", "save identity"),
    ("2", "Apply", "apply profile"),
    ("3", "List", "show profiles"),
    ("4", "Delete", "delete profile"),
    ("0", "Back", "return"),
]


def _spoof_action(comps, label):
    lines = [f"[i] {label}: {', '.join(comps)}"]
    if not al.is_root():
        lines.append("[!] нужен root: запусти через sudo")
        show_lines(lines)
        return
    try:
        sid = al.take_snapshot(f"pre-{label}")
        lines.append(f"[i] history: snapshot #{sid} (pre-{label})")
    except Exception:
        pass
    ok = al.spoof(comps, log=lines.append)
    if ok:
        try:
            al.save_profile("last", comps, log=lines.append)
        except Exception:
            pass
        try:
            sid = al.take_snapshot(f"post-{label}")
            lines.append(f"[i] history: snapshot #{sid} (post-{label})")
        except Exception:
            pass
    show_lines(lines)


def _history_screen():
    while True:
        _render_menu("ghost history", HISTORY_ACTIONS, "press a number to choose")
        c = _ask()
        if c in ("0", "q", "b"):
            return
        if c == "1":
            label = _ask_text("snapshot label", "manual")
            sid = al.take_snapshot(label)
            show_lines([f"[+] snapshot #{sid} saved"])
        elif c == "2":
            snaps = al.list_snapshots()
            if not snaps:
                show_lines(["[i] no snapshots yet"])
                continue
            prev = None
            lines = []
            for meta in snaps[-40:]:
                snap = al.get_snapshot(meta["id"]) or {}
                extra = ""
                if prev is not None:
                    d = al.diff_dicts(prev, snap)
                    cnt = al.diff_summary(d)
                    extra = f"  (+{cnt['added']} -{cnt['removed']} ~{cnt['changed']})"
                lines.append(f"[i] #{meta['id']:>3}  {meta['ts']}  [{meta['label']}]{extra}")
                prev = snap
            _render_screen(lines, "press enter...")
            try:
                input()
            except (EOFError, KeyboardInterrupt):
                pass
        elif c in ("3", "4"):
            snaps = al.list_snapshots()
            if len(snaps) < 2:
                show_lines(["[i] need at least 2 snapshots"])
                continue
            a = _ask_text("snapshot A id", str(snaps[-2]["id"]))
            b = _ask_text("snapshot B id", str(snaps[-1]["id"]))
            try:
                a, b = int(a), int(b)
            except ValueError:
                show_lines(["[!] bad ids"])
                continue
            sa, sb = al.get_snapshot(a), al.get_snapshot(b)
            if not sa or not sb:
                show_lines(["[!] snapshot not found"])
                continue
            diff = al.diff_dicts(sa, sb)
            lines = al.diff_lines(diff, 80)
            if c == "4":
                lines.append(f"[+] html: {al.export_diff_html(a, b, diff)}")
                lines.append(f"[+] json: {al.export_diff_json(a, b, diff)}")
            show_lines(lines)
        elif c == "5":
            show_lines(al.anomaly_lines(al.anomaly_scan()))
        else:
            show_lines(["[!] unknown choice"])


def _devices_screen():
    while True:
        _render_menu("devices & diagnostics", DEVICES_ACTIONS, "press a number to choose")
        c = _ask()
        if c in ("0", "q", "b"):
            return
        if c == "1":
            snaps = al.list_snapshots()
            sid = snaps[-1]["id"] if snaps else al.take_snapshot("dna")
            snap = al.get_snapshot(sid) or {}
            nodes = al.dna_tree(snap)
            while True:
                _render_screen(al.dna_lines(nodes), f"snapshot #{sid}  ·  number for details  ·  0 = back")
                ch = _ask()
                if ch in ("0", "q", "b", ""):
                    break
                if ch.isdigit() and 1 <= int(ch) <= len(nodes):
                    d, label, detail, status = nodes[int(ch) - 1]
                    show_lines([f"[i] {label}", f"    detail: {detail}", f"    status: {status}"])
                else:
                    show_lines(["[!] unknown node"])
        elif c == "2":
            devs = al.device_genealogy()
            if not devs:
                show_lines(["[i] no snapshots yet"])
                continue
            lines = []
            for i, d in enumerate(devs[:40], 1):
                info = d["info"]
                name = info.get("name") or info.get("model") or info.get("mac") or ""
                lines.append(f"[i] {i:>2}. {d['first_seen'][:16]}  {d['section']:<7} {d['device'][:34]}  {str(name)[:26]}")
            _render_screen(lines, "0 = back")
            try:
                input()
            except (EOFError, KeyboardInterrupt):
                pass
        elif c == "3":
            show_lines(al.anomaly_lines(al.anomaly_scan()))
        elif c == "4":
            show_lines(al.health_lines())
        elif c == "5":
            p = al.export_dna_html()
            show_lines([f"[+] dna map: {p}" if p else "[!] no snapshot"])
        else:
            show_lines(["[!] unknown choice"])


def _tools_screen():
    while True:
        _render_menu("tools", TOOLS_ACTIONS, "press a number to choose")
        c = _ask()
        if c in ("0", "q", "b"):
            return
        if c == "1":
            lines = []
            al.verify_lines(log=lines.append)
            show_lines(lines)
        elif c == "2":
            lines = []
            al.clean_traces(log=lines.append)
            show_lines(lines)
        elif c == "3":
            lines = []
            al.hwid_card(log=lines.append)
            show_lines(lines)
        elif c == "4":
            p = al.export_dossier()
            show_lines([f"[+] dossier: {p}" if p else "[!] dossier failed"])
        elif c == "5":
            matrix_rain()
        elif c == "6":
            cfg = al.load_config()
            cfg["anim"] = not cfg.get("anim", True)
            al.save_config(cfg)
            show_lines([f"[i] animations: {'on' if cfg['anim'] else 'off'}"])
        else:
            show_lines(["[!] unknown choice"])


def _profiles_screen():
    while True:
        _render_menu("identity profiles", PROFILE_ACTIONS, "press a number to choose")
        c = _ask()
        if c in ("0", "q", "b"):
            return
        lines = []
        if c == "1":
            name = _ask_text("profile name", "last")
            al.save_profile(name, log=lines.append)
        elif c == "2":
            profs = al.list_profiles()
            if not profs:
                lines.append("[i] no profiles")
            else:
                for p in profs:
                    lines.append(f"[i] {p['name']}  ({p['created_at']})")
                name = _ask_text("profile to apply", "last")
                al.apply_profile(name, log=lines.append)
        elif c == "3":
            profs = al.list_profiles()
            for p in profs or []:
                lines.append(f"[i] {p['name']}  ({p['created_at']})")
            if not profs:
                lines.append("[i] no profiles")
        elif c == "4":
            name = _ask_text("profile to delete")
            if name:
                al.delete_profile(name, log=lines.append)
        else:
            lines.append("[!] unknown choice")
        show_lines(lines)


def main():
    boot_animation()
    hint = "press a number to choose  ·  DMI/CPU via bind-mount + systemd unit"
    while True:
        _render_menu("what are we spoofing?", MAIN_ACTIONS, hint)
        c = _ask()
        if c in ("0", "q", "exit"):
            break
        if c == "1":
            _spoof_action(list(al.COMPONENTS.keys()), "full")
        elif c == "2":
            _spoof_action(["machineid"], "machineid")
        elif c == "3":
            _spoof_action(["hostname"], "hostname")
        elif c == "4":
            _spoof_action(["mac"], "mac")
        elif c == "5":
            _spoof_action(["dmi", "cpu"], "dmi+cpu")
        elif c == "6":
            lines = []
            al.restore(log=lines.append)
            show_lines(lines)
        elif c == "7":
            lines = []
            al.verify_lines(log=lines.append)
            show_lines(lines)
        elif c == "8":
            _history_screen()
        elif c == "9":
            _devices_screen()
        elif c == "10":
            _tools_screen()
        elif c == "11":
            _profiles_screen()
        else:
            show_lines(["[!] unknown choice"])


if __name__ == "__main__":
    main()
