#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Acciving Spoofer — interactive cmd interface for hwid_spoofer (Windows 10/11)."""

import ctypes
import os
import re
import sys
from datetime import datetime

import hwid_spoofer as hw

try:
    import acciving_logo
except Exception:
    acciving_logo = None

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

GRADIENT = [
    (45, 212, 191), (56, 189, 248), (96, 165, 250), (129, 140, 248),
    (139, 128, 255), (167, 139, 250), (168, 85, 247), (192, 132, 252),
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
        "desc": "all user-mode ids: guids, mac, volume, disk, pci, edid, cpu",
        "components": dict(_ALL),
    },
    "steam": {
        "label": "Steam",
        "desc": "machine id · MAC · volume · disk · CPU",
        "components": {
            "guids": True, "mac": True, "volume": True, "disk": True,
            "pci": False, "monitor": False, "cpu": True,
        },
    },
    "hwid": {
        "label": "HWID",
        "desc": "MAC · volumes · disk GUID · PCI · EDID · CPU",
        "components": {
            "guids": False, "mac": True, "volume": True, "disk": True,
            "pci": True, "monitor": True, "cpu": True,
        },
    },
    "privacy": {
        "label": "Privacy",
        "desc": "windows registry ids only",
        "components": {
            "guids": True, "mac": False, "volume": False, "disk": False,
            "pci": False, "monitor": False, "cpu": False,
        },
    },
    "custom": {
        "label": "Custom",
        "desc": "pick components manually on the next screen",
        "components": dict(_ALL),
    },
}

TARGET_MENU = [
    ("1", "eac"),
    ("2", "steam"),
    ("3", "hwid"),
    ("4", "privacy"),
    ("5", "custom"),
]

COMPONENT_KEYS = [
    ("guids", "G", "GUIDs"),
    ("mac", "M", "MAC"),
    ("volume", "V", "Volume"),
    ("disk", "D", "Disk"),
    ("pci", "P", "PCI/GPU"),
    ("monitor", "E", "Monitor"),
    ("cpu", "C", "CPU"),
]

ACTIONS = [
    ("1", "Spoof", "apply selected components to this machine"),
    ("2", "Restore", "roll back originals from backup"),
    ("3", "Status", "show current identifiers and backup state"),
    ("4", "Dry run", "preview changes without writing anything"),
    ("5", "Adapters", "toggle adapter restart after spoof"),
    ("6", "Target", "change what we are spoofing"),
    ("0", "Exit", "close the tool"),
]


def box(title, rows, color="cyan"):
    t = title.upper()
    inner = W - 4
    out = [paint("┌─ " + t + " " + "─" * (W - 5 - len(t)) + "┐", color)]
    for row in rows:
        out.append(paint("│", color) + " " + pad(row, inner) + " " + paint("│", color))
    out.append(paint("└" + "─" * (W - 2) + "┘", color))
    return out


def _info_lines(state, target_screen=False):
    rows = [""] * 18
    if COLORS_ON:
        title = gradient("ACCIVING") + paint(" SPOOFER", "white", True) + paint("  v3.0", "cyan")
    else:
        title = "ACCIVING SPOOFER  v3.0"
    rows[2] = title
    rows[3] = paint("by visualeng", "dim")
    rows[4] = paint("github.com/visualeng/acciving-spoofer", "dim")
    if target_screen:
        rows[6] = paint("what are we spoofing?", "cyan", True)
    else:
        rows[6] = paint("target: ", "dim") + paint(PRESETS[state["target"]]["label"], "cyan", True)
    rows[7] = paint("windows 10 / 11  ·  ring 3", "dim")
    return rows


def _header(state, target_screen=False):
    info = _info_lines(state, target_screen)
    if COLORS_ON and acciving_logo is not None:
        try:
            art = acciving_logo.ansi_lines()
        except Exception:
            art = []
        if len(art) == len(info):
            out = []
            for i in range(len(info)):
                out.append("  " + pad(art[i], 36) + "   " + info[i])
            return out
    return ["  " + row for row in info if row]


def _format_backup_time(backup):
    stamp = (backup or {}).get("created_at")
    if not stamp:
        return "unknown"
    try:
        return datetime.fromisoformat(stamp).strftime("%d.%m.%Y %H:%M")
    except ValueError:
        return str(stamp)


def _status_bar(state):
    sep = paint("  │  ", "dim")
    if hw.is_admin():
        admin = paint("● ", "green") + paint("admin ", "dim") + paint("yes", "green")
    else:
        admin = paint("● ", "amber") + paint("admin ", "dim") + paint("no", "amber")
    backup = hw.load_backup()
    if backup:
        bak = paint("● ", "green") + paint("backup ", "dim") + paint(_format_backup_time(backup), "white")
    else:
        bak = paint("● ", "dim") + paint("backup ", "dim") + paint("none", "dim")
    if state["restart"]:
        rst = paint("● ", "cyan") + paint("restart ", "dim") + paint("on", "cyan")
    else:
        rst = paint("● ", "dim") + paint("restart ", "dim") + paint("off", "dim")
    return "  " + admin + sep + bak + sep + rst


def _component_tokens(state, keys):
    tokens = []
    for key, letter, label in keys:
        if state["components"][key]:
            tokens.append(paint(f"[{letter}]", "cyan", True) + " " + paint(label, "white"))
        else:
            tokens.append(paint(f"[{letter}]", "dim") + " " + paint(label, "dim"))
    return tokens


def _component_rows(state):
    row1 = "  " + "     ".join(_component_tokens(state, COMPONENT_KEYS[:4]))
    row2 = "  " + "     ".join(_component_tokens(state, COMPONENT_KEYS[4:]))
    row3 = (
        "  " + paint("soon: ", "dim")
        + paint("[B] SMBIOS   [U] GPU UUID   [T] TPM", "dim")
        + paint("   kernel pack", "dim")
    )
    return [row1, row2, row3]


def render_target(state):
    if COLORS_ON:
        sys.stdout.write("\x1b[2J\x1b[H")
    lines = _header(state, target_screen=True)
    lines.append("  " + paint("─" * W, "dim"))
    lines.append(_status_bar(state))
    lines.append("")
    rows = []
    for num, key in TARGET_MENU:
        preset = PRESETS[key]
        rows.append(
            " " + paint(num, "cyan", True) + "  "
            + paint(preset["label"].ljust(10), "white") + paint(preset["desc"], "dim")
        )
    rows.append(" " + paint("0", "cyan", True) + "  " + paint("Exit".ljust(10), "white") + paint("close the tool", "dim"))
    lines.extend(box("what are we spoofing?", rows, "cyan"))
    lines.append("")
    lines.append("  " + paint("press a number to choose", "dim"))
    sys.stdout.write("\n".join(lines) + "\n")
    sys.stdout.flush()


def render_dashboard(state):
    if COLORS_ON:
        sys.stdout.write("\x1b[2J\x1b[H")
    lines = _header(state)
    lines.append("  " + paint("─" * W, "dim"))
    lines.append(_status_bar(state))
    lines.append("")
    lines.extend(box("components", _component_rows(state), "cyan"))
    lines.append("")
    rows = []
    for num, label, desc in ACTIONS:
        rows.append(
            " " + paint(num, "cyan", True) + "  " + paint(label.ljust(10), "white") + paint(desc, "dim")
        )
    lines.extend(box("actions", rows, "cyan"))
    lines.append("")
    lines.append(
        "  " + paint("press a number", "dim") + paint("  ·  ", "dim")
        + paint("G M V D P E C", "cyan") + paint(" toggles", "dim") + paint("  ·  ", "dim")
        + paint("B U T", "dim") + paint(" kernel pack (soon)", "dim")
    )
    sys.stdout.write("\n".join(lines) + "\n")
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
    print()
    for line in lines:
        print("  " + colorize(line))
    print()
    try:
        input("  " + paint("press enter...", "dim"))
    except (EOFError, KeyboardInterrupt):
        print()


def _selected(state):
    return [key for key, _l, _n in COMPONENT_KEYS if state["components"][key]]


def run_action(choice, state):
    comps = _selected(state)
    lines = []
    if choice in ("1", "2", "4") and not comps:
        lines.append("[!] no components selected — toggle G / M / V / D / P / E / C")
    elif choice == "1":
        hw.spoof(comps, restart=state["restart"], log=lines.append)
    elif choice == "2":
        hw.restore(comps, restart=state["restart"], log=lines.append)
    elif choice == "3":
        lines.extend(hw.status_lines())
    elif choice == "4":
        hw.spoof(comps, restart=False, dry_run=True, log=lines.append)
    show_lines(lines)


def apply_target(state, key):
    state["target"] = key
    if key == "custom":
        state["components"] = dict(state.get("custom") or PRESETS["custom"]["components"])
    else:
        state["components"] = dict(PRESETS[key]["components"])
        state["custom"] = None


def _ask():
    try:
        return input("  " + paint(">", "cyan") + " ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return "0"


def main():
    if os.name == "nt":
        try:
            ctypes.windll.kernel32.SetConsoleTitleW("Acciving Spoofer v3.0")
        except Exception:
            pass

    state = {
        "target": "eac",
        "components": dict(PRESETS["eac"]["components"]),
        "custom": None,
        "restart": True,
    }
    screen = "target"
    hotkeys = {"g": "guids", "m": "mac", "v": "volume", "d": "disk", "p": "pci", "e": "monitor", "c": "cpu"}

    while True:
        if screen == "target":
            render_target(state)
            choice = _ask()
            if choice in ("0", "q", "exit"):
                break
            key = dict(TARGET_MENU).get(choice)
            if key is None:
                show_lines(["[!] unknown choice — press 0-5"])
                continue
            apply_target(state, key)
            screen = "main"
            continue

        render_dashboard(state)
        choice = _ask()

        if choice in ("0", "q", "exit"):
            break
        if choice in hotkeys:
            key = hotkeys[choice]
            if state["target"] != "custom":
                state["custom"] = dict(state["components"])
                state["target"] = "custom"
            state["components"][key] = not state["components"][key]
            state["custom"] = dict(state["components"])
        elif choice in ("b", "u", "t"):
            show_lines(["[i] SMBIOS / GPU UUID / TPM live spoof requires a kernel driver or EFI module — not wired yet (kernel pack)."])
        elif choice == "5":
            state["restart"] = not state["restart"]
        elif choice == "6":
            screen = "target"
        elif choice in ("1", "2", "3", "4"):
            run_action(choice, state)
        else:
            show_lines(["[!] unknown choice — press 0-6 or G / M / V / D / P / E / C"])


if __name__ == "__main__":
    main()
