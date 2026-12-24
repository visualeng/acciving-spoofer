#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Acciving Spoofer — Linux CLI entry (Arch / CachyOS).

Flags:
  (none)                  -> TUI menu
  --restore               -> rollback backup
  --only machineid,mac    -> spoof selected components (machineid,hostname,mac,dmi,cpu)
  --dry-run               -> preview without writing
  --verify                -> HWID report
  --snapshot [label]      -> save history snapshot
  --list-snapshots        -> list snapshots
  --clean                 -> clean histories / steam logs / dns cache
  --panic                 -> restore + clean
  --help                  -> usage
"""

import argparse
import sys

import acciving_linux as al


def main():
    parser = argparse.ArgumentParser(description="Acciving Spoofer for Linux (Arch / CachyOS)")
    parser.add_argument("--restore", action="store_true", help="rollback originals from backup")
    parser.add_argument("--only", default="", help="components: " + ",".join(al.COMPONENTS))
    parser.add_argument("--dry-run", action="store_true", help="preview only")
    parser.add_argument("--verify", action="store_true", help="HWID report")
    parser.add_argument("--snapshot", nargs="?", const="cli", default=None, help="save snapshot")
    parser.add_argument("--list-snapshots", action="store_true", help="list snapshots")
    parser.add_argument("--clean", action="store_true", help="clean traces")
    parser.add_argument("--panic", action="store_true", help="restore + clean")
    args = parser.parse_args()

    if len(sys.argv) <= 1:
        import acciving_linux_tui as tui
        tui.main()
        return 0
    if args.list_snapshots:
        for meta in al.list_snapshots():
            print(f"#{meta['id']:>3}  {meta['ts']}  [{meta['label']}]")
        return 0
    if args.snapshot is not None:
        sid = al.take_snapshot(args.snapshot)
        print(f"[+] snapshot #{sid} saved")
        return 0
    if args.verify:
        al.verify_lines()
        return 0
    if args.clean:
        al.clean_traces()
        return 0
    if args.panic:
        return 0 if al.panic() else 1

    comps = None
    if args.only.strip():
        comps = [c.strip().lower() for c in args.only.split(",") if c.strip()]
        unknown = [c for c in comps if c not in al.COMPONENTS]
        if unknown:
            print(f"[!] unknown components: {', '.join(unknown)}; available: {', '.join(al.COMPONENTS)}")
            return 2
    if args.restore:
        ok = al.restore(comps)
    else:
        ok = al.spoof(comps, dry_run=args.dry_run)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
