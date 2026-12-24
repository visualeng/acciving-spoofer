#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Acciving Spoofer — interactive cmd interface (v5)."""

import ctypes
import os
import re
import shutil
import sys
import time
from datetime import datetime

import hwid_spoofer as hw

try:
    import acciving_logo
except Exception:
    acciving_logo = None

try:
    import acciving_ops as _ops_ver
    VERSION = _ops_ver.VERSION
except Exception:
    VERSION = "6.1.0"

W = 76

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
RESET = "\x1b[0m"
BOLD = "\x1b[1m"


def _enable_vt():
    try:
        k = ctypes.windll.kernel32
        h = k.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if not k.GetConsoleMode(h, ctypes.byref(mode)):
            return False
        k.SetConsoleMode(h, mode.value | 0x0004)
        return True
    except Exception:
        return False


COLORS_ON = bool(sys.stdout.isatty()) and not os.environ.get("NO_COLOR") and _enable_vt()


def _fg(r, g, b):
    return f"\x1b[38;2;{r};{g};{b}m"


C = {
    "cyan": _fg(45, 212, 191),
    "sky": _fg(56, 189, 248),
    "blue": _fg(96, 165, 250),
    "violet": _fg(139, 128, 255),
    "purple": _fg(168, 85, 247),
    "white": _fg(228, 228, 231),
    "dim": _fg(113, 113, 122),
    "green": _fg(74, 222, 128),
    "amber": _fg(251, 191, 36),
    "red": _fg(248, 113, 113),
}

THEMES = {
    "cyan": {
        "cyan": (45, 212, 191), "sky": (56, 189, 248), "blue": (96, 165, 250),
        "violet": (139, 128, 255), "purple": (168, 85, 247),
    },
    "violet": {
        "cyan": (167, 139, 250), "sky": (192, 132, 252), "blue": (139, 92, 246),
        "violet": (217, 70, 239), "purple": (232, 121, 249),
    },
    "green": {
        "cyan": (74, 222, 128), "sky": (52, 211, 153), "blue": (45, 212, 191),
        "violet": (110, 231, 183), "purple": (16, 185, 129),
    },
    "amber": {
        "cyan": (251, 191, 36), "sky": (253, 224, 71), "blue": (245, 158, 11),
        "violet": (249, 115, 22), "purple": (251, 146, 60),
    },
}

GRADIENT = [
    (45, 212, 191), (56, 189, 248), (96, 165, 250), (129, 140, 248),
    (139, 128, 255), (167, 139, 250), (168, 85, 247), (192, 132, 252),
]


def _apply_theme(name):
    global GRADIENT
    pal = THEMES.get(name) or THEMES["cyan"]
    for key, rgb in pal.items():
        C[key] = _fg(*rgb)
    GRADIENT = [
        pal["cyan"], pal["sky"], pal["blue"], pal["violet"], pal["purple"],
        pal["violet"], pal["purple"], pal["sky"],
    ]


def paint(text, color, bold=False):
    if not COLORS_ON:
        return text
    pre = C.get(color, "") + (BOLD if bold else "")
    return f"{pre}{text}{RESET}"


def gradient(text, colors=None):
    colors = colors or GRADIENT
    if not COLORS_ON:
        return text
    parts = []
    for i, ch in enumerate(text):
        r, g, b = colors[i % len(colors)]
        parts.append(f"{_fg(r, g, b)}{ch}")
    return "".join(parts) + RESET


def _lerp_color(t, colors=None):
    colors = colors or GRADIENT
    if t < 0:
        t = 0.0
    if t > 1:
        t = 1.0
    pos = t * (len(colors) - 1)
    a = int(pos)
    b = min(len(colors) - 1, a + 1)
    f = pos - a
    ca, cb = colors[a], colors[b]
    return (
        int(ca[0] + (cb[0] - ca[0]) * f),
        int(ca[1] + (cb[1] - ca[1]) * f),
        int(ca[2] + (cb[2] - ca[2]) * f),
    )


def smooth_gradient(text, colors=None):
    """Smooth gradient across the whole string (start -> end of palette)."""
    if not COLORS_ON:
        return text
    n = len(text)
    if n == 0:
        return ""
    parts = []
    for i, ch in enumerate(text):
        r, g, b = _lerp_color(i / max(1, n - 1), colors)
        parts.append(f"{_fg(r, g, b)}{ch}")
    return "".join(parts) + RESET


def gradient_rule(width=64, colors=None):
    return smooth_gradient("─" * width, colors)


def gradient_bar(fill, width, colors=None):
    if not COLORS_ON:
        return "█" * fill + "░" * (width - fill)
    parts = []
    for i in range(width):
        if i < fill:
            r, g, b = _lerp_color(i / max(1, width - 1), colors)
            parts.append(f"{_fg(r, g, b)}█")
        else:
            parts.append(C["dim"] + "░")
    return "".join(parts) + RESET


def vlen(text):
    return len(ANSI_RE.sub("", text))


def pad(text, width):
    return text + " " * max(0, width - vlen(text))


_ALL = {
    "guids": True, "mac": True, "volume": True, "disk": True,
    "pci": True, "monitor": True, "cpu": True,
}

PRESETS = {
    "eac": {
        "label": "EAC ban",
        "components": dict(_ALL),
    },
    "steam": {
        "label": "Steam",
        "components": {
            "guids": True, "mac": True, "volume": True, "disk": True,
            "pci": False, "monitor": False, "cpu": True,
        },
    },
    "hwid": {
        "label": "HWID",
        "components": {
            "guids": False, "mac": True, "volume": True, "disk": True,
            "pci": True, "monitor": True, "cpu": True,
        },
    },
    "privacy": {
        "label": "Privacy",
        "components": {
            "guids": True, "mac": False, "volume": False, "disk": False,
            "pci": False, "monitor": False, "cpu": False,
        },
    },
    "custom": {
        "label": "Custom",
        "components": dict(_ALL),
    },
}

# This is the launch menu: presets 1-5 + all functions right on it.
MENU_ITEMS = [
    ("1", "EAC ban", "user-mode ids"),
    ("2", "Steam", "machine id, mac"),
    ("3", "HWID", "disk pci edid"),
    ("4", "Privacy", "registry ids"),
    ("5", "Custom", "pick components"),
    ("6", "Verify", "HWID report"),
    ("7", "History", "ghost history"),
    ("8", "Devices", "DNA, anomalies"),
    ("9", "Tools", "cleaner, fx"),
    ("10", "Profiles", "identity ids"),
    ("11", "Health", "integrity 0-100"),
    ("12", "Card", "HWID passport"),
    ("13", "SysInfo", "PC summary"),
    ("14", "Processes", "anti-cheat/games"),
    ("15", "Network", "adapters & IP"),
    ("16", "Baseline", "pin snapshot"),
    ("17", "CheckBase", "diff vs baseline"),
    ("18", "ALL-IN", "spoof everything"),
    ("19", "Kernel", "smbios + disks"),
    ("0", "Exit", "close the tool"),
]

MENU_FUNCS = {
    "6": "verify", "7": "history", "8": "devices", "9": "tools", "10": "profiles",
    "11": "health", "12": "card", "13": "sysinfo", "14": "processes",
    "15": "network", "16": "baseline", "17": "checkbase",
    "18": "allin", "19": "kernel",
}

KERNEL_ACTIONS = [
    ("1", "Status", "driver + service"),
    ("2", "Install", "load kernel pack"),
    ("3", "Uninstall", "remove driver"),
    ("4", "TestSign", "testsigning on"),
    ("5", "Verify", "raw SMBIOS, disk"),
    ("0", "Back", "return"),
]

PRESET_BY_NUM = {"1": "eac", "2": "steam", "3": "hwid", "4": "privacy", "5": "custom"}

COMPONENT_KEYS = [
    ("guids", "G", "GUIDs"),
    ("mac", "M", "MAC"),
    ("volume", "V", "Volume"),
    ("disk", "D", "Disk"),
    ("pci", "P", "PCI/GPU"),
    ("monitor", "E", "Monitor"),
    ("cpu", "C", "CPU"),
]

MAIN_ACTIONS = [
    ("1", "Spoof", "apply selected"),
    ("2", "Restore", "rollback backup"),
    ("3", "Verify", "HWID report"),
    ("4", "Dry run", "preview only"),
    ("5", "History", "ghost history"),
    ("6", "Devices", "DNA / genealogy"),
    ("7", "Tools", "tools & cleaner"),
    ("8", "Profiles", "identities"),
    ("9", "Menu", "back to menu"),
    ("0", "Exit", "close tool"),
]

HISTORY_ACTIONS = [
    ("1", "Snapshot", "capture config"),
    ("2", "Timeline", "ghost history"),
    ("3", "Compare", "diff snapshots"),
    ("4", "Export", "HTML/JSON export"),
    ("5", "Devices", "appear/disappear"),
    ("6", "Anomalies", "anomaly scan"),
    ("7", "Card", "HWID passport"),
    ("8", "Baseline", "pin trusted snap"),
    ("9", "CheckBase", "diff vs baseline"),
    ("0", "Back", "return"),
]

DEVICES_ACTIONS = [
    ("1", "DNA map", "interactive map"),
    ("2", "Genealogy", "origin & drivers"),
    ("3", "Anomalies", "inconsistency"),
    ("4", "Health", "integrity 0-100"),
    ("5", "ExportDNA", "DNA map -> HTML"),
    ("6", "SysInfo", "PC summary"),
    ("7", "Processes", "anti-cheat, games"),
    ("8", "Network", "adapters & IP"),
    ("9", "Autostart", "startup audit"),
    ("10", "Dossier", "full HTML report"),
    ("0", "Back", "return"),
]

TOOLS_ACTIONS = [
    ("1", "Verify", "HWID report"),
    ("2", "Dossier", "full HTML report"),
    ("3", "Cleaner", "prefetch/temp"),
    ("4", "DeepSweep", "MRU/recycle/USN"),
    ("5", "RestorePt", "restore point"),
    ("6", "ExportBak", "backup -> file"),
    ("7", "ImportBak", "backup <- file"),
    ("8", "Persist", "auto-reapply"),
    ("9", "Storage", "SCSI + vol GUID"),
    ("10", "RestoreSt", "undo storage"),
    ("11", "Update", "check updates"),
    ("12", "Card", "HWID passport"),
    ("13", "Matrix", "matrix rain fx"),
    ("14", "Anim", "toggle anim"),
    ("15", "Theme", "cycle UI theme"),
    ("16", "Adapters", "toggle restart"),
    ("17", "PANIC", "full rollback"),
    ("0", "Back", "return"),
]

PROFILE_ACTIONS = [
    ("1", "Save", "save identity"),
    ("2", "Apply", "apply profile"),
    ("3", "List", "show profiles"),
    ("4", "NewID", "new codename id"),
    ("5", "Delete", "delete profile"),
    ("0", "Back", "return"),
]

HOTKEYS = {"g": "guids", "m": "mac", "v": "volume", "d": "disk", "p": "pci", "e": "monitor", "c": "cpu"}


def box(title, rows, color="cyan"):
    t = title.upper()
    inner = W - 4
    out = [paint("┌─ " + t + " " + "─" * (W - 5 - len(t)) + "┐", color)]
    for row in rows:
        out.append(paint("│", color) + " " + pad(row, inner) + " " + paint("│", color))
    out.append(paint("└" + "─" * (W - 2) + "┘", color))
    return out


def _brand():
    return smooth_gradient(f"ACCIVING SPOOFER  v{VERSION}")


def _format_backup_time(backup):
    stamp = (backup or {}).get("created_at")
    if not stamp:
        return "unknown"
    try:
        return datetime.fromisoformat(stamp).strftime("%d.%m.%Y %H:%M")
    except ValueError:
        return str(stamp)


def _status_line_min(state):
    admin = paint("admin yes", "green") if hw.is_admin() else paint("admin no", "amber")
    backup = hw.load_backup()
    bak = paint("backup " + _format_backup_time(backup), "white") if backup else paint("backup none", "dim")
    rst = paint("restart on", "cyan") if state["restart"] else paint("restart off", "dim")
    return admin + paint("  ·  ", "dim") + bak + paint("  ·  ", "dim") + rst


def _component_tokens(state, keys):
    tokens = []
    for key, letter, label in keys:
        if state["components"][key]:
            tokens.append(paint(letter, "cyan", True) + " " + paint(label, "white"))
        else:
            tokens.append(paint(letter, "dim") + " " + paint(label, "dim"))
    return tokens


def _component_rows(state):
    row1 = "  " + "   ".join(_component_tokens(state, COMPONENT_KEYS[:4]))
    row2 = "  " + "   ".join(_component_tokens(state, COMPONENT_KEYS[4:]))
    row3 = paint("  kernel pack: ", "dim") + paint("19 Kernel", "cyan") + paint(" · smbios + disk", "dim")
    return [row1, row2, row3]


def _clear():
    if COLORS_ON:
        sys.stdout.write("\x1b[2J\x1b[3J\x1b[H")


def _menu_rows(items):
    cells = []
    for num, label, desc in items:
        cell = pad(
            paint(num.rjust(2), "cyan") + paint("  " + label[:9].ljust(9) + " ", "white") + paint(desc[:16], "dim"),
            30,
        )
        cells.append(cell)
    rows = []
    for i in range(0, len(cells), 2):
        rows.append("  ".join(cells[i:i + 2]))
    return rows


def _side_capable():
    term = shutil.get_terminal_size((120, 30))
    return COLORS_ON and term.columns >= 114 and term.lines >= 25


def _render_panel(state, right, hint):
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
        out.append("  " + _status_line_min(state))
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


def _render_menu(state, title, items, hint, menu_screen=False, two_col=True):
    right = [
        _brand(), _status_line_min(state), gradient_rule(64), "",
        smooth_gradient(title.upper()), "",
    ] + _menu_rows(items)
    _render_panel(state, right, hint)


def _render_main(state, hint):
    right = (
        [_brand(), _status_line_min(state), gradient_rule(64), "", smooth_gradient("COMPONENTS")]
        + _component_rows(state)
        + ["", smooth_gradient("ACTIONS")]
        + _menu_rows(MAIN_ACTIONS)
    )
    _render_panel(state, right, hint)


def _render_screen(state, lines, hint="press enter..."):
    _clear()
    out = ["  " + _brand(), "  " + _status_line_min(state), "  " + gradient_rule(64), ""]
    for line in lines:
        out.append("  " + colorize(line))
    out.append("")
    out.append("  " + paint(hint, "dim"))
    sys.stdout.write("\n".join(out) + "\n")
    sys.stdout.flush()


def colorize(line):
    text = str(line)
    if text.startswith("[+]"):
        return paint(text, "green")
    if text.startswith("[!]"):
        return paint(text, "red")
    if text.startswith("[~]"):
        return paint(text, "sky")
    if text.startswith("[i]"):
        return paint(text, "dim")
    return paint(text, "white")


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
        print()
        return "0"


def _ask_text(prompt, default=""):
    try:
        suffix = f" [{default}]" if default else ""
        value = input("  " + paint(prompt + suffix + ": ", "dim")).strip()
        return value or default
    except (EOFError, KeyboardInterrupt):
        print()
        return default


def _confirm(prompt):
    ans = _ask_text(prompt + " (y/n)", "n").lower()
    return ans in ("y", "yes", "д", "да")


def _selected(state):
    return [key for key, _l, _n in COMPONENT_KEYS if state["components"][key]]


# ---------------------------------------------------------------- boot animation (3-4s)

_GLITCH = "01<>/\\|#%&*"

BOOT_STEPS = [3, 7, 4, 9, 12, 5, 8, 6, 11, 4, 13, 7, 3, 8]  # chaotic deltas, sum = 100

BOOT_STAGES = [
    (0, "инициализация ядра"),
    (3, "проверка железа"),
    (10, "чтение SMBIOS и UUID"),
    (23, "проверка совместимости компонентов"),
    (35, "сканирование PCI и USB"),
    (40, "анализ накопителей и томов"),
    (54, "проверка сетевых адаптеров"),
    (65, "проверка драйверов"),
    (69, "проверка EDID монитора"),
    (82, "поиск аномалий и несоответствий"),
    (92, "подготовка интерфейса"),
    (100, "готово"),
]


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
                gc = _GLITCH[(x * 7 + y * 13 + step) % len(_GLITCH)]
                parts.append(paint(gc, "dim"))
        rows.append("   " + "".join(parts) + RESET)
    return rows


def _boot_stage_index(pct):
    idx = 0
    for i, (threshold, _text) in enumerate(BOOT_STAGES):
        if pct >= threshold:
            idx = i
    return idx


def boot_animation():
    if not COLORS_ON or os.environ.get("ACCIVING_NO_ANIM"):
        return
    if acciving_logo is None or not hasattr(acciving_logo, "ASCII_CHARS"):
        return
    try:
        import acciving_ops as ops
        if ops.load_config().get("anim") is False:
            return
    except Exception:
        pass
    bar_w = 30
    try:
        sys.stdout.write("\x1b[?25l")
        pct = 0
        for delta in BOOT_STEPS:
            pct += delta
            p = pct / 100.0
            reveal = min(1.0, pct / 35.0)
            idx = _boot_stage_index(pct)
            status_text = BOOT_STAGES[idx][1]
            sys.stdout.write("\x1b[2J\x1b[3J\x1b[H\n")
            for r in _logo_frame(reveal, pct):
                sys.stdout.write(r + "\n")
            fill = int(bar_w * p)
            bar = gradient_bar(fill, bar_w)
            sys.stdout.write(
                "\n   " + bar + paint(f"  {pct:3d}%", "white")
                + paint(f" (+{delta}%)", "dim")
                + paint(f"  {status_text}...", "dim") + "\n\n"
            )
            done = [text for threshold, text in BOOT_STAGES[:idx]]
            for text in done[-4:]:
                sys.stdout.write("   " + paint("[ok]", "green") + " " + paint(text, "white") + "\n")
            sys.stdout.flush()
            time.sleep(0.255)
        time.sleep(0.15)
        sys.stdout.write("\x1b[2J\x1b[3J\x1b[H")
        sys.stdout.flush()
    finally:
        sys.stdout.write("\x1b[?25h")


def matrix_rain(seconds=2.6):
    if not COLORS_ON or os.environ.get("ACCIVING_NO_ANIM"):
        return
    import random
    size = shutil.get_terminal_size((80, 24))
    cols = max(20, min(size.columns - 2, 98))
    rows = max(12, min(size.lines - 1, 26))
    glyphs = "01<>/\\|#%&*+=ABCDEFabcdef"
    drops = [{"y": random.randrange(-rows, 0), "len": random.randrange(4, 12)} for _ in range(cols)]
    frames = int(seconds / 0.045)
    try:
        sys.stdout.write("\x1b[?25l")
        for _ in range(frames):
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
            out = []
            for y in range(rows):
                line = []
                for x in range(cols):
                    ch = grid[y][x]
                    line.append(" " if ch == " " else paint(ch, colors[y][x] or "green"))
                out.append("".join(line))
            sys.stdout.write("\x1b[2J\x1b[3J\x1b[H" + "\n".join(out))
            sys.stdout.flush()
            time.sleep(0.045)
        sys.stdout.write("\x1b[2J\x1b[3J\x1b[H")
        sys.stdout.flush()
    finally:
        sys.stdout.write("\x1b[?25h")


# ---------------------------------------------------------------- actions

def apply_target(state, key):
    state["target"] = key
    if key == "custom":
        state["components"] = dict(state.get("custom") or PRESETS["custom"]["components"])
    else:
        state["components"] = dict(PRESETS[key]["components"])
        state["custom"] = None


def _default_pair(snaps):
    if len(snaps) < 2:
        return None, None
    return snaps[-2]["id"], snaps[-1]["id"]


def _pick_pair(snaps):
    a, b = _default_pair(snaps)
    if a is None:
        return None, None
    a_s = _ask_text("snapshot A id", str(a))
    b_s = _ask_text("snapshot B id", str(b))
    try:
        return int(a_s), int(b_s)
    except ValueError:
        return None, None


def action_spoof(state):
    import acciving_history as hist
    import acciving_ops as ops
    comps = _selected(state)
    lines = []
    if not comps:
        lines.append("[!] no components selected — toggle G / M / V / D / P / E / C")
        return lines
    try:
        ac = ops.anticheat_running()
        if ac:
            lines.append(f"[!] RUNNING: {', '.join(ac)} — закрой игру/античит перед Spoof!")
    except Exception:
        pass
    if hw.is_admin():
        try:
            sid = hist.take_snapshot("pre-spoof")
            lines.append(f"[i] history: snapshot #{sid} (pre-spoof)")
        except Exception as e:
            lines.append(f"[i] history pre-snapshot skipped: {e}")
    ok = hw.spoof(comps, restart=state["restart"], log=lines.append)
    if ok:
        try:
            ops.save_profile("last", comps, log=lines.append)
        except Exception as e:
            lines.append(f"[!] profile save failed: {e}")
        try:
            sid = hist.take_snapshot("post-spoof")
            lines.append(f"[i] history: snapshot #{sid} (post-spoof)")
        except Exception as e:
            lines.append(f"[i] history post-snapshot failed: {e}")
    cfg = ops.load_config()
    cfg["components"] = comps
    cfg["target"] = state["target"]
    ops.save_config(cfg)
    return lines


def action_restore(state):
    import acciving_history as hist
    comps = _selected(state)
    lines = []
    if not comps:
        lines.append("[!] no components selected — toggle G / M / V / D / P / E / C")
        return lines
    ok = hw.restore(comps, restart=state["restart"], log=lines.append)
    if ok:
        try:
            sid = hist.take_snapshot("post-restore")
            lines.append(f"[i] history: snapshot #{sid} (post-restore)")
        except Exception as e:
            lines.append(f"[i] history snapshot failed: {e}")
    return lines


def action_dry_run(state):
    comps = _selected(state)
    lines = []
    if not comps:
        lines.append("[!] no components selected — toggle G / M / V / D / P / E / C")
        return lines
    hw.spoof(comps, restart=False, dry_run=True, log=lines.append)
    return lines


def command_storm(real_lines):
    """Крутая визуалка: по экрану летит куча команд, реальные строки лога идут вперемешку."""
    if not COLORS_ON or os.environ.get("ACCIVING_NO_ANIM"):
        show_lines(real_lines)
        return
    import random
    size = shutil.get_terminal_size((84, 26))
    view_rows = max(14, min(size.lines - 3, 34))
    verbs = ["spoofing", "patching", "rehashing", "rotating", "flushing", "scanning", "rebinding", "obfuscating", "rewriting", "encrypting", "finalizing"]
    targets = ["MachineGuid", "SMBIOS UUID", "Baseboard SN", "Disk serial", "Volume serial", "MAC address", "GPU PNP ID", "Monitor EDID", "CPU identifier", "SusClientId", "Steam cache", "ARP table", "DNS cache", "SCSI Enum", "TPM handle", "WinUpdate ID", "ProductId", "DHCP lease", "Prefetch", "USN journal"]
    stream = []
    for line in real_lines:
        for _ in range(random.randrange(4, 9)):
            stream.append(("cmd", f"C:\\Windows\\system32> acciving --{random.choice(verbs)} {random.choice(targets)} .. {random.randrange(0x100, 0xFFFFFF):06X}"))
        stream.append(("real", line))
    for _ in range(10):
        stream.append(("cmd", f"C:\\Windows\\system32> acciving --finalize identity .. {random.randrange(0x100, 0xFFFFFF):06X}"))
    try:
        sys.stdout.write("\x1b[?25l")
        shown = []
        for i, item in enumerate(stream):
            shown.append(item)
            if i % 2 == 1 or i == len(stream) - 1:
                view = shown[-view_rows:]
                out = ["  " + smooth_gradient("ACCIVING // SPOOF EVERYTHING // executing..."), ""]
                for kind, text in view:
                    if kind == "cmd":
                        out.append("  " + paint(text, "sky"))
                    else:
                        out.append("  " + colorize(text))
                while len(out) < view_rows + 2:
                    out.append("")
                sys.stdout.write("\x1b[2J\x1b[3J\x1b[H" + "\n".join(out))
                sys.stdout.flush()
                time.sleep(0.018)
        time.sleep(0.45)
        sys.stdout.write("\x1b[2J\x1b[3J\x1b[H")
    finally:
        sys.stdout.write("\x1b[?25h")
    show_lines(real_lines)


def _run_spoof_all(state):
    import acciving_history as hist
    import acciving_ops as ops
    if not hw.is_admin():
        show_lines(["[!] нужны права администратора — перезапусти exe от имени администратора"])
        return
    lines = []
    try:
        ac = ops.anticheat_running()
        if ac:
            lines.append(f"[!] RUNNING: {', '.join(ac)} — закрой игру/античит перед ALL-IN!")
    except Exception:
        pass
    try:
        sid = hist.take_snapshot("pre-all")
        lines.append(f"[i] history: snapshot #{sid} (pre-all)")
    except Exception as e:
        lines.append(f"[i] pre-snapshot skipped: {e}")
    try:
        if ops._driver_sys_path():
            lines.append("[i] kernel pack: loading acciving_kernel.sys ...")
            ops.install_kernel_driver(log=lines.append)
        else:
            lines.append("[i] kernel pack: acciving_kernel.sys not bundled")
    except Exception as e:
        lines.append(f"[!] kernel pack: {e}")
    comps = list(hw.COMPONENTS)
    ok = hw.spoof(comps, restart=True, log=lines.append)
    if ok:
        try:
            ops.save_profile("last", comps, log=lines.append)
        except Exception as e:
            lines.append(f"[!] profile save: {e}")
        try:
            lines.append("[i] storage extras: SCSI enum + volume GUID (non-boot) ...")
            ops.spoof_storage_extras(log=lines.append)
        except Exception as e:
            lines.append(f"[!] storage extras: {e}")
        try:
            lines.extend(ops.network_refresh(log=lines.append))
        except Exception as e:
            lines.append(f"[!] network refresh: {e}")
        try:
            ops.clean_steam(log=lines.append)
        except Exception:
            pass
        try:
            sid = hist.take_snapshot("post-all")
            lines.append(f"[i] history: snapshot #{sid} (post-all)")
        except Exception as e:
            lines.append(f"[i] post-snapshot: {e}")
    cfg = ops.load_config()
    cfg["components"] = comps
    cfg["target"] = "all"
    ops.save_config(cfg)
    command_storm(lines)


# ---------------------------------------------------------------- history screens

def show_timeline(state):
    import acciving_history as hist
    snaps = hist.list_snapshots()
    if not snaps:
        show_lines(["[i] no snapshots yet — take one (History -> Snapshot)"])
        return
    prev = None
    lines = []
    for meta in snaps[-40:]:
        snap = hist.get_snapshot(meta["id"]) or {}
        extra = ""
        if prev is not None:
            diff = hist.diff_dicts(prev, snap)
            c = hist.diff_summary(diff)
            extra = f"  (+{c['added']} -{c['removed']} ~{c['changed']})"
        devs = len(snap.get("pnp") or {})
        lines.append(f"[i] #{meta['id']:>3}  {meta['ts']}  [{meta['label']}]  devices={devs}{extra}")
        prev = snap
    _render_screen(state, lines, "press enter...")
    try:
        input()
    except (EOFError, KeyboardInterrupt):
        print()


def show_compare(state, export=False):
    import acciving_history as hist
    snaps = hist.list_snapshots()
    if len(snaps) < 2:
        show_lines(["[i] need at least 2 snapshots for compare"])
        return
    a, b = _pick_pair(snaps)
    if a is None:
        show_lines(["[!] bad snapshot id"])
        return
    diff = hist.diff_snapshots(a, b)
    if diff is None:
        show_lines(["[!] snapshot not found"])
        return
    hist.record_comparison(a, b, diff)
    lines = hist.diff_lines(diff, 80)
    if export:
        html_path = hist.export_diff_html(a, b, diff)
        json_path = hist.export_diff_json(a, b, diff)
        lines.append(f"[+] html: {html_path}")
        lines.append(f"[+] json: {json_path}")
    show_lines(lines)


def show_device_changes(state):
    import acciving_history as hist
    snaps = hist.list_snapshots()
    if len(snaps) < 2:
        show_lines(["[i] need at least 2 snapshots"])
        return
    a, b = _pick_pair(snaps)
    ch = hist.device_changes(a, b)
    lines = [f"[i] snapshot #{a} -> #{b}"]
    lines.append(f"[+] appeared ({len(ch['added'])}):")
    for iid in ch["added"][:30]:
        lines.append(f"    {iid}")
    lines.append(f"[!] disappeared ({len(ch['removed'])}):")
    for iid in ch["removed"][:30]:
        lines.append(f"    {iid}")
    lines.append(f"[~] status changed ({len(ch['changed'])}):")
    for iid, st1, st2, p1, p2 in ch["changed"][:30]:
        lines.append(f"    {iid}: {st1}({p1}) -> {st2}({p2})")
    show_lines(lines)


def show_anomalies(state):
    import acciving_history as hist
    findings = hist.anomaly_scan()
    show_lines(hist.anomaly_lines(findings))


# ---------------------------------------------------------------- devices screens

def _latest_or_snapshot():
    import acciving_history as hist
    snaps = hist.list_snapshots()
    if snaps:
        return snaps[-1]["id"]
    return hist.take_snapshot("dna")


def show_dna_map(state):
    import acciving_history as hist
    sid = _latest_or_snapshot()
    snap = hist.get_snapshot(sid)
    if not snap:
        show_lines(["[!] no snapshot"])
        return
    nodes = hist.dna_tree(snap)
    while True:
        _render_screen(state, hist.dna_lines(nodes),
                       f"snapshot #{sid}  ·  device number for details  ·  0 = back")
        choice = _ask()
        if choice in ("0", "q", "b", ""):
            break
        if choice.isdigit() and 1 <= int(choice) <= len(nodes):
            depth, label, detail, status = nodes[int(choice) - 1]
            show_lines([f"[i] {label}", f"    detail: {detail}", f"    status: {status}"])
        else:
            show_lines(["[!] unknown node"])


def show_genealogy(state):
    import acciving_history as hist
    devices = hist.device_genealogy()
    if not devices:
        show_lines(["[i] no snapshots yet — take one first"])
        return
    while True:
        lines = []
        for idx, d in enumerate(devices[:40], 1):
            flag = "present" if d["present_now"] else "absent"
            lines.append(
                f"[i] {idx:>2}. {str(d['first_seen'])[:16]}  [{flag}]  {d['class'] or '?'}  "
                f"{(d['name'] or d['instance_id'])[:52]}"
            )
        if len(devices) > 40:
            lines.append(f"[i] ... {len(devices) - 40} more devices")
        _render_screen(state, lines, "device number for history  ·  0 = back")
        choice = _ask()
        if choice in ("0", "q", "b", ""):
            break
        if choice.isdigit() and 1 <= int(choice) <= min(40, len(devices)):
            d = devices[int(choice) - 1]
            detail = [
                f"[i] {d['name'] or d['instance_id']}",
                f"    instance: {d['instance_id']}",
                f"    class: {d['class']}",
                f"    first seen: {d['first_seen']}",
                f"    last seen:  {d['last_seen']}",
                f"    snapshots:  {d['appearances']}",
                "[i] status history:",
            ]
            for ts, st, pres in d["status_log"][-8:]:
                detail.append(f"    {ts}: {st} (present={pres})")
            detail.append("[i] driver history:")
            for ts, ver, date in d["driver_log"][-8:]:
                detail.append(f"    {ts}: {ver} ({date})")
            show_lines(detail)
        else:
            show_lines(["[!] unknown device"])


# ---------------------------------------------------------------- tools screen

def run_tool(choice, state):
    import acciving_ops as ops
    import acciving_history as hist
    lines = []
    if choice == "1":
        ops.run_verify(log=lines.append)
    elif choice == "2":
        path = hist.export_dossier()
        lines = [f"[+] dossier: {path}" if path else "[!] dossier failed"]
    elif choice == "3":
        show_lines(["[i] cleaning prefetch / temp / recent / WER / DNS cache / Steam cache..."])
        ops.clean_traces(log=lines.append, steam=True)
    elif choice == "4":
        if not _confirm("deep sweep: MRU, recycle bin, ARP, USN journal, temp, Steam?"):
            return
        lines = []
        ops.deep_clean(log=lines.append)
    elif choice == "5":
        ops.create_restore_point(log=lines.append)
    elif choice == "6":
        ops.export_backup(log=lines.append)
    elif choice == "7":
        path = _ask_text("backup json path")
        ops.import_backup(path, log=lines.append)
    elif choice == "8":
        ok, _text = ops.persistence_status()
        lines.append(f"[i] persistence task: {'installed' if ok else 'not installed'}")
        lines.append(f"[i] command: {ops.persistence_command()}")
        show_lines(lines)
        ans = _ask_text("install / remove / cancel [i/r/c]", "c").lower()
        lines2 = []
        if ans.startswith("i"):
            ops.install_persistence(log=lines2.append)
        elif ans.startswith("r"):
            ops.remove_persistence(log=lines2.append)
        if not lines2:
            return
        lines = lines2
    elif choice == "9":
        show_lines(["[i] rotating SCSI Enum keys and volume GUIDs for NON-boot volumes..."])
        ops.spoof_storage_extras(log=lines.append)
    elif choice == "10":
        show_lines(["[i] restoring storage extras..."])
        ops.restore_storage_extras(log=lines.append)
    elif choice == "11":
        info = ops.check_update(log=lines.append)
        if info:
            show_lines(lines)
            if _confirm("download acciving_spoofer.exe to Downloads?"):
                lines2 = []
                ops.download_update(info, log=lines2.append)
                show_lines(lines2)
            return
        if not lines:
            lines = ["[i] no update info"]
    elif choice == "12":
        lines = []
        ops.hwid_card(log=lines.append)
        show_lines(lines)
        return
    elif choice == "13":
        matrix_rain()
        return
    elif choice == "14":
        cfg = ops.load_config()
        cfg["anim"] = not cfg.get("anim", True)
        ops.save_config(cfg)
        lines = [f"[i] animations: {'on' if cfg['anim'] else 'off'}"]
    elif choice == "15":
        cfg = ops.load_config()
        order = list(THEMES)
        cur = cfg.get("theme", "cyan")
        nxt = order[(order.index(cur) + 1) % len(order)] if cur in order else "cyan"
        cfg["theme"] = nxt
        ops.save_config(cfg)
        _apply_theme(nxt)
        lines = [f"[i] theme: {nxt}"]
    elif choice == "16":
        state["restart"] = not state["restart"]
        return
    elif choice == "17":
        if not _confirm("PANIC: restore everything, drop persistence and clean traces?"):
            return
        lines = []
        ops.panic(log=lines.append)
    if lines:
        show_lines(lines)


# ---------------------------------------------------------------- profiles screen

def run_profile_action(choice, state, log_lines):
    import acciving_ops as ops
    if choice == "1":
        name = _ask_text("profile name", "last")
        ops.save_profile(name, _selected(state), log=log_lines.append)
    elif choice == "2":
        profiles = ops.list_profiles()
        if not profiles:
            log_lines.append("[i] no profiles saved yet")
            return
        for p in profiles:
            log_lines.append(f"[i] {p['name']}  ({p['created_at']})  components={','.join(p['components'])}")
        name = _ask_text("profile to apply", "last")
        ops.apply_profile(name, log=log_lines.append)
    elif choice == "3":
        profiles = ops.list_profiles()
        if not profiles:
            log_lines.append("[i] no profiles saved yet")
        for p in profiles:
            log_lines.append(f"[i] {p['name']}  ({p['created_at']})  components={','.join(p['components'])}")
    elif choice == "4":
        ops.new_identity(_selected(state), restart=state["restart"], log=log_lines.append)
    elif choice == "5":
        name = _ask_text("profile to delete")
        if name:
            ops.delete_profile(name, log=log_lines.append)


# ---------------------------------------------------------------- main

def main():
    if "--reapply" in sys.argv:
        import acciving_ops
        sys.exit(acciving_ops.reapply())

    if os.name == "nt":
        try:
            ctypes.windll.kernel32.SetConsoleTitleW(f"Acciving Spoofer v{VERSION}")
        except Exception:
            pass

    if (
        os.name == "nt"
        and not hw.is_admin()
        and sys.stdout.isatty()
        and not os.environ.get("ACCIVING_NO_ELEVATE")
        and "--no-elevate" not in sys.argv
    ):
        try:
            import acciving_ops
            if acciving_ops.relaunch_as_admin():
                return
        except Exception:
            pass

    try:
        import acciving_ops as _ops
        _apply_theme(_ops.load_config().get("theme", "cyan"))
    except Exception:
        pass

    boot_animation()

    state = {
        "target": "eac",
        "components": dict(PRESETS["eac"]["components"]),
        "custom": None,
        "restart": True,
        "return_to": "menu",
    }
    screen = "menu"
    main_hint = "press a number  ·  G M V D P E C toggles  ·  B U T info"
    menu_hint = "press a number  ·  1-5 target  ·  6-19 tools"

    allowed_tools = {num for num, _l, _d in TOOLS_ACTIONS if num != "0"}

    while True:
        if screen == "menu":
            _render_menu(state, "what are we spoofing?", MENU_ITEMS, menu_hint, menu_screen=True)
            choice = _ask()
            if choice in ("0", "q", "exit"):
                break
            if choice in PRESET_BY_NUM:
                apply_target(state, PRESET_BY_NUM[choice])
                screen = "main"
                continue
            func = MENU_FUNCS.get(choice)
            if func is None:
                show_lines(["[!] unknown choice — press 0-19"])
                continue
            if func == "allin":
                _run_spoof_all(state)
                continue
            if func == "kernel":
                state["return_to"] = "menu"
                screen = "kernel"
                continue
            _run_menu_func(func, state)
            if func in ("history", "devices", "tools", "profiles"):
                state["return_to"] = "menu"
                screen = func
            continue

        if screen == "main":
            _render_main(state, main_hint)
            choice = _ask()
            if choice in ("0", "q", "exit"):
                break
            if choice in HOTKEYS:
                key = HOTKEYS[choice]
                if state["target"] != "custom":
                    state["custom"] = dict(state["components"])
                    state["target"] = "custom"
                state["components"][key] = not state["components"][key]
                state["custom"] = dict(state["components"])
            elif choice in ("b", "u", "t"):
                show_lines(["[i] SMBIOS (B) and disk hardware serials (D) are spoofed by the kernel pack (menu -> 19 Kernel); GPU UUID (U) and TPM EK (T) are not implemented."])
            elif choice == "1":
                show_lines(action_spoof(state))
            elif choice == "2":
                show_lines(action_restore(state))
            elif choice == "3":
                lines = []
                import acciving_ops as ops
                ops.run_verify(log=lines.append)
                show_lines(lines)
            elif choice == "4":
                show_lines(action_dry_run(state))
            elif choice in ("5", "6", "7", "8"):
                state["return_to"] = "main"
                screen = {"5": "history", "6": "devices", "7": "tools", "8": "profiles"}[choice]
            elif choice == "9":
                screen = "menu"
            else:
                show_lines(["[!] unknown choice — press 0-9 or G / M / V / D / P / E / C"])
            continue

        if screen == "kernel":
            _render_menu(state, "kernel pack", KERNEL_ACTIONS, "press a number to choose")
            choice = _ask()
            if choice in ("0", "q", "b"):
                screen = state.get("return_to") or "menu"
            elif choice == "1":
                import acciving_ops as ops
                show_lines(ops.kernel_status_lines())
            elif choice == "2":
                import acciving_ops as ops
                lines = []
                ops.install_kernel_driver(log=lines.append)
                show_lines(lines)
            elif choice == "3":
                import acciving_ops as ops
                lines = []
                ops.uninstall_kernel_driver(log=lines.append)
                show_lines(lines)
            elif choice == "4":
                import acciving_ops as ops
                lines = []
                ops.enable_test_signing(log=lines.append)
                show_lines(lines)
            elif choice == "5":
                import acciving_ops as ops
                show_lines(ops.kernel_verify_lines())
            else:
                show_lines(["[!] unknown choice"])
            continue

        if screen == "history":
            _render_menu(state, "ghost history", HISTORY_ACTIONS, "press a number to choose")
            choice = _ask()
            if choice in ("0", "q", "b"):
                screen = state.get("return_to") or "menu"
            elif choice == "1":
                import acciving_history as hist
                label = _ask_text("snapshot label", "manual")
                sid = hist.take_snapshot(label)
                show_lines([f"[+] snapshot #{sid} saved"])
            elif choice == "2":
                show_timeline(state)
            elif choice == "3":
                show_compare(state, export=False)
            elif choice == "4":
                show_compare(state, export=True)
            elif choice == "5":
                show_device_changes(state)
            elif choice == "6":
                show_anomalies(state)
            elif choice == "7":
                import acciving_ops as ops
                lines = []
                ops.hwid_card(log=lines.append)
                show_lines(lines)
            elif choice == "8":
                import acciving_history as hist
                snaps = hist.list_snapshots()
                if not snaps:
                    show_lines(["[i] no snapshots yet — take one first"])
                else:
                    sid = hist.set_baseline(snaps[-1]["id"])
                    show_lines([f"[+] baseline pinned: snapshot #{sid}"])
            elif choice == "9":
                import acciving_history as hist
                show_lines(hist.baseline_diff_lines())
            else:
                show_lines(["[!] unknown choice"])
            continue

        if screen == "devices":
            _render_menu(state, "devices & diagnostics", DEVICES_ACTIONS, "press a number to choose")
            choice = _ask()
            if choice in ("0", "q", "b"):
                screen = state.get("return_to") or "menu"
            elif choice == "1":
                show_dna_map(state)
            elif choice == "2":
                show_genealogy(state)
            elif choice == "3":
                show_anomalies(state)
            elif choice == "4":
                import acciving_history as hist
                show_lines(hist.health_lines())
            elif choice == "5":
                import acciving_history as hist
                path = hist.export_dna_html()
                show_lines([f"[+] dna map: {path}" if path else "[!] no snapshot"])
            elif choice == "6":
                import acciving_ops as ops
                show_lines(ops.system_info_lines())
            elif choice == "7":
                import acciving_ops as ops
                lines = []
                ops.process_audit(log=lines.append)
                show_lines(lines)
            elif choice == "8":
                import acciving_ops as ops
                show_lines(ops.network_info_lines())
            elif choice == "9":
                import acciving_ops as ops
                show_lines(ops.autostart_lines())
            elif choice == "10":
                import acciving_history as hist
                path = hist.export_dossier()
                show_lines([f"[+] dossier: {path}" if path else "[!] dossier failed"])
            else:
                show_lines(["[!] unknown choice"])
            continue

        if screen == "tools":
            _render_menu(state, "tools", TOOLS_ACTIONS, "press a number to choose")
            choice = _ask()
            if choice in ("0", "q", "b"):
                screen = state.get("return_to") or "menu"
            elif choice in allowed_tools:
                run_tool(choice, state)
            else:
                show_lines(["[!] unknown choice"])
            continue

        if screen == "profiles":
            _render_menu(state, "identity profiles", PROFILE_ACTIONS, "press a number to choose")
            choice = _ask()
            if choice in ("0", "q", "b"):
                screen = state.get("return_to") or "menu"
            elif choice in ("1", "2", "3", "4", "5"):
                lines = []
                run_profile_action(choice, state, lines)
                show_lines(lines)
            else:
                show_lines(["[!] unknown choice"])
            continue


def _run_menu_func(func, state):
    import acciving_history as hist
    import acciving_ops as ops
    if func == "verify":
        lines = []
        ops.run_verify(log=lines.append)
        show_lines(lines)
    elif func == "health":
        show_lines(hist.health_lines())
    elif func == "card":
        lines = []
        ops.hwid_card(log=lines.append)
        show_lines(lines)
    elif func == "sysinfo":
        show_lines(ops.system_info_lines())
    elif func == "processes":
        lines = []
        ops.process_audit(log=lines.append)
        show_lines(lines)
    elif func == "network":
        show_lines(ops.network_info_lines())
    elif func == "baseline":
        snaps = hist.list_snapshots()
        if not snaps:
            sid = hist.take_snapshot("baseline")
            hist.set_baseline(sid)
            show_lines([f"[+] snapshot #{sid} saved and pinned as baseline"])
        else:
            sid = hist.set_baseline(snaps[-1]["id"])
            show_lines([f"[+] baseline pinned: snapshot #{sid} ({snaps[-1]['ts']})"])
    elif func == "checkbase":
        show_lines(hist.baseline_diff_lines())


if __name__ == "__main__":
    main()
