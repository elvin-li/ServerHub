"""metrics_rollup._rows_since sanitises only the rows it returns.

The 5m rollup asks for the rows since its watermark, usually one or two, and
reads a 64 KB tail chunk holding a few hundred.  Every row in the chunk used
to go through ``_jsonable`` before the time filter dropped it.  The answer
must stay exactly what it was.
"""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from unittest import mock

from hub import metrics_rollup as mr
from hub.util import safe_json_loads


def _reference_rows_since(path, since_ts):
    """The previous implementation, kept verbatim as the oracle."""
    size = os.path.getsize(path)
    chunk = min(64 * 1024, mr._ROWS_CAP)
    while True:
        offset = max(0, size - chunk)
        with open(path, "rb") as f:
            f.seek(offset)
            data = f.read()
        lines = data.decode(errors="replace").splitlines()
        if offset > 0 and lines:
            lines = lines[1:]
        rows, covered = [], offset == 0
        for ln in lines:
            try:
                o = safe_json_loads(ln)
            except (ValueError, RecursionError):
                continue
            t = mr._sample_ts(o.get("t") if mr._isinst(o, dict) else None)
            if t is None:
                continue
            o = mr._jsonable(o) if mr._isinst(o, dict) else None
            if not mr._isinst(o, dict):
                continue
            o["t"] = t
            if t < since_ts:
                covered = True
                continue
            rows.append(o)
        if covered or offset == 0 or chunk >= mr._ROWS_CAP:
            return rows
        chunk = min(chunk * 4, mr._ROWS_CAP)


class RowsSinceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "metrics.jsonl")
        lines = []
        for i in range(600):
            t = 1_800_000_000 + i * 90
            lines.append(json.dumps({
                "t": t, "load1": 1.5, "cpu_used_pct": i % 100, "nested": {"a": [1, 2, 3]},
                "text": "x\u00e9" * 3,
            }))
            if i % 97 == 0:
                lines.append("{not json")
            if i % 131 == 0:
                lines.append(json.dumps({"no_t": True}))
            if i % 157 == 0:
                lines.append(json.dumps({"t": "1800000000.5", "load1": 2}))
        with open(self.path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        self.last = 1_800_000_000 + 599 * 90

    def test_same_answer_as_before(self):
        for since in (0, 1_800_000_000, self.last - 5000, self.last - 300, self.last - 90,
                      self.last, self.last + 1):
            with self.subTest(since=since):
                self.assertEqual(mr._rows_since(self.path, since),
                                 _reference_rows_since(self.path, since))

    def test_only_returned_rows_are_sanitised(self):
        real = mr._jsonable
        top_level = []

        def counting(value, depth=0):
            if depth == 0:
                top_level.append(value)
            return real(value, depth)

        with mock.patch.object(mr, "_jsonable", counting):
            rows = mr._rows_since(self.path, self.last - 90)
        self.assertEqual([row["t"] for row in rows], [self.last - 90, self.last])
        self.assertEqual(len(top_level), 2)


if __name__ == "__main__":
    unittest.main()
