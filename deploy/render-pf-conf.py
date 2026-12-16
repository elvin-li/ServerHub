#!/usr/bin/env python3
"""Render /etc/pf.conf with ServerHub's WireGuard NAT anchor wired in.

Parse-checks the candidate file with `pfctl -n` before writing; nothing under
/etc is touched here.

    deploy/render-pf-conf.py <anchor-body-file> <output-pf.conf> [--current /etc/pf.conf]

Exit status: 0 when <output> holds a valid pf.conf, 1 otherwise.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ANCHOR_NAME = "serverhub-wireguard"
PF_ANCHOR_PATH = f"/etc/pf.anchors/{ANCHOR_NAME}"
PF_MARKER = "# ServerHub WireGuard NAT"

_TRANSLATION_RE = re.compile(r"^\s*(?:nat|rdr|binat)(?:-anchor)?\b")
_NORMALIZATION_RE = re.compile(r"^\s*scrub(?:-anchor)?\b")
_FILTER_RE = re.compile(r"^\s*(?:anchor|pass|block|match|antispoof)\b")
_LOAD_RE = re.compile(r"^\s*load\s+anchor\b")


def _without_our_lines(text: str) -> list[str]:
    quoted = f'"{ANCHOR_NAME}"'
    kept = []
    for line in (text or "").splitlines():
        stripped = line.strip()
        if stripped == PF_MARKER or (stripped.startswith("#") and PF_MARKER in line):
            continue
        if quoted in line:
            continue
        kept.append(line)
    return kept


def _insert_after_last(lines: list[str], pattern: re.Pattern[str], entry: str) -> None:
    for index in range(len(lines) - 1, -1, -1):
        if pattern.match(lines[index]):
            lines.insert(index + 1, entry)
            return
    lines.append(entry)


def render_pf_conf(text: str) -> str:
    lines = _without_our_lines(text)
    tail_comment = f"  {PF_MARKER}"

    nat_entry = f'nat-anchor "{ANCHOR_NAME}"{tail_comment}'
    if any(_TRANSLATION_RE.match(line) for line in lines):
        _insert_after_last(lines, _TRANSLATION_RE, nat_entry)
    else:
        first_filter = next(
            (i for i, line in enumerate(lines) if _FILTER_RE.match(line)), None
        )
        if first_filter is not None:
            lines.insert(first_filter, nat_entry)
        else:
            _insert_after_last(lines, _NORMALIZATION_RE, nat_entry)

    _insert_after_last(lines, _FILTER_RE, f'anchor "{ANCHOR_NAME}"{tail_comment}')
    _insert_after_last(
        lines,
        _LOAD_RE,
        f'load anchor "{ANCHOR_NAME}" from "{PF_ANCHOR_PATH}"{tail_comment}',
    )
    return "\n".join(lines).strip("\n") + "\n"


def validate_pf_conf(body: str, anchor_path: Path) -> dict[str, object]:
    probe_body = body.replace(f'from "{PF_ANCHOR_PATH}"', f'from "{anchor_path}"')
    tmp_path = None
    try:
        fd, raw_tmp = tempfile.mkstemp(prefix="serverhub-pf-check-", suffix=".conf")
        tmp_path = Path(raw_tmp)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(probe_body)
        proc = subprocess.run(
            ["/sbin/pfctl", "-n", "-f", str(tmp_path)],
            text=True,
            capture_output=True,
            timeout=15,
        )
        if proc.returncode == 0:
            return {"ok": True, "message": ""}
        lines = [
            line.strip()
            for line in f"{proc.stderr}\n{proc.stdout}".splitlines()
            if line.strip()
        ]
        faults = [line for line in lines if re.search(r":\d+:", line)]
        return {"ok": False, "message": " ".join(faults or lines)[:300]}
    except Exception as exc:
        return {"ok": False, "message": str(exc)}
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


def render(current: str, anchor_path: Path) -> tuple[str, dict[str, object]]:
    desired = render_pf_conf(current)
    return desired, validate_pf_conf(desired, anchor_path)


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
        detail = check.get("message") or "unknown error"
        print(f"generated pf.conf is invalid, not installing it: {detail}", file=sys.stderr)
        return 1
    out_path.write_text(desired, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
