"""Summarise a report-mode file written by ``tests/_host_guard.py``.

    SERVERHUB_TESTS_HOST_REPORT=/path/report.tsv python -m unittest discover -s tests -t . -q
    python -m tests._host_guard_report /path/report.tsv [--tests]

Prints the real spawns, resolver lookups and local connects per kind and per
module (``--tests`` adds the test and the command).  Not collected as a test.
"""
from __future__ import annotations

import collections
import sys


def main(argv: list[str]) -> int:
    paths = [a for a in argv if not a.startswith("--")]
    per_test = "--tests" in argv
    if not paths:
        print(__doc__)
        return 2
    rows: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    for line in open(paths[0], encoding="utf-8", errors="replace"):
        parts = line.rstrip("\n").split("\t", 2)
        if len(parts) != 3:
            continue
        kind, test, detail = parts
        if per_test:
            key = (kind, test, detail)
        else:
            module = next((p for p in test.split(".") if p.startswith("test")), test)
            key = (kind, module, "")
        rows[kind][key] += 1
    for kind in sorted(rows):
        print(f"== {kind}: {sum(rows[kind].values())} calls")
        for (k, test, detail), n in sorted(rows[kind].items(), key=lambda kv: (-kv[1], kv[0])):
            print(f"{n:6d}  {test}  {detail}".rstrip())
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
