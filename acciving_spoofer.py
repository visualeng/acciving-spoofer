#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Acciving Spoofer — unified entry: TUI by default, CLI with flags.

CLI:
  acciving_spoofer.exe                         -> interactive menu
  acciving_spoofer.exe --restore               -> restore from backup
  acciving_spoofer.exe --only guids,mac        -> spoof selected components
  acciving_spoofer.exe --dry-run               -> preview
  acciving_spoofer.exe --no-restart            -> skip adapter restart
  acciving_spoofer.exe --verify                -> HWID report
  acciving_spoofer.exe --snapshot [label]      -> save history snapshot
  acciving_spoofer.exe --list-snapshots        -> list snapshots
  acciving_spoofer.exe --clean                 -> clean traces
  acciving_spoofer.exe --reapply               -> reapply "last" profile (boot task)
"""

import os
import sys

CLI_EXACT = {
    "--restore", "--only", "--dry-run", "--no-restart", "--help", "-h",
    "--verify", "--snapshot", "--list-snapshots", "--clean", "--reapply",
}


def main():
    if sys.platform.startswith("linux"):
        import acciving_linux_entry
        return acciving_linux_entry.main()
    argv = sys.argv[1:]
    is_cli = bool(argv) and (argv[0] in CLI_EXACT or argv[0].startswith("--only="))
    if not is_cli:
        import hwid_tui as tui
        tui.main()
        return 0

    cmd = argv[0]
    if cmd == "--reapply":
        import acciving_ops as ops
        return ops.reapply()
    if cmd == "--verify":
        import acciving_ops as ops
        ops.run_verify()
        return 0
    if cmd == "--clean":
        import acciving_ops as ops
        ops.clean_traces()
        return 0
    if cmd == "--snapshot":
        import acciving_history as hist
        label = argv[1] if len(argv) > 1 else "cli"
        sid = hist.take_snapshot(label)
        print(f"[+] snapshot #{sid} saved")
        return 0
    if cmd == "--list-snapshots":
        import acciving_history as hist
        for meta in hist.list_snapshots():
            print(f"#{meta['id']:>3}  {meta['ts']}  [{meta['label']}]")
        return 0

    import hwid_spoofer as hw
    hw.main()  # exits via sys.exit
    return 0


if __name__ == "__main__":
    sys.exit(main() or 0)
