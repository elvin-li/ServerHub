#!/usr/bin/env python3
"""Render /etc/pf.conf with ServerHub's WireGuard NAT anchor wired in.

install.sh used to append three lines to the end of /etc/pf.conf.  On a stock
macOS pf.conf that lands a `nat-anchor` after Apple's filter `anchor`, and pf
enforces an order on rule classes ("Rules must be in order: options,
normalization, queueing, translation, filtering"), so the file no longer
parsed: every pf rule on the machine became unloadable, and the failure was
hidden because the installer discarded pfctl's output.

This renders the file with the same code the panel uses to install NAT
(hub/wireguard_net_svc.py:render_pf_conf), so both writers agree on where each
directive belongs and re-running is idempotent.  The result is parse-checked
with `pfctl -n` before it is written; nothing under /etc is touched here.

    deploy/render-pf-conf.py <anchor-body-file> <output-pf.conf> [--current /etc/pf.conf]

Exit status: 0 when <output> holds a valid pf.conf, 1 otherwise.
"""
from __future__ import annotations

import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))


def render(current: str, anchor_path: Path) -> tuple[str, dict]:
    """(desired pf.conf text, parse-check verdict) for *current*."""
    from hub import wireguard_net_svc as n

    desired = n.render_pf_conf(current)
    return desired, n._validate_pf_conf(desired, anchor_path)


def main(argv: list[str]) -> int:
    args = list(argv)
    current_path = Path("/etc/pf.conf")
    if "--current" in args:
        i = args.index("--current")
        try:
            current_path = Path(args[i + 1])
        except IndexError:
            print("--current needs a value", file=sys.stderr)
            return 2
        del args[i : i + 2]
    if len(args) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    anchor_path, out_path = Path(args[0]), Path(args[1])
    if not anchor_path.is_file():
        print(f"anchor file missing: {anchor_path}", file=sys.stderr)
        return 1
    try:
        current = current_path.read_text(errors="replace")
    except OSError as exc:
        print(f"cannot read {current_path}: {exc}", file=sys.stderr)
        return 1

    desired, check = render(current, anchor_path)
    if not check.get("ok"):
        detail = check.get("message") or check.get("stage_failed") or "unknown error"
        print(f"generated pf.conf is invalid, not installing it: {detail}", file=sys.stderr)
        return 1
    out_path.write_text(desired)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
