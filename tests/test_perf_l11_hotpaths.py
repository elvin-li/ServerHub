"""Hot-path shortcuts keep every answer byte-identical.

Each class pins one shortcut against a reference: either a verbatim copy of
the loop it replaced, or the same function fed the input in a form that
cannot take the shortcut (a subclass instance).
"""
from __future__ import annotations

import json
import random
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from hub import adaptive, alerts, docker_cli, fast_json, launchd_cache, proc_cache, freshness_svc, group_rules, metrics, metrics_rollup, service_signatures, util


def _reference_nesting_exceeds(raw, limit):
    """The per-character scan ``json_nesting_exceeds`` ran before the count gate."""
    if isinstance(raw, (bytes, bytearray)):
        data = raw
        quote, slash, openers, closers = 0x22, 0x5C, (0x7B, 0x5B), (0x7D, 0x5D)
    else:
        data = raw
        quote, slash, openers, closers = '"', "\\", ("{", "["), ("}", "]")
    depth = 0
    in_str = False
    escape = False
    for ch in data:
        if in_str:
            if escape:
                escape = False
            elif ch == slash:
                escape = True
            elif ch == quote:
                in_str = False
            continue
        if ch == quote:
            in_str = True
        elif ch in openers:
            depth += 1
            if depth > limit:
                return True
        elif ch in closers and depth:
            depth -= 1
    return False


class NestingGateTests(unittest.TestCase):
    def _corpus(self):
        rng = random.Random(7)
        docs = [
            "{}", "[]", '{"t":1767000000,"load1":1.5,"x":null}',
            '{"a":"[[[[[[[[{{{{{{{{"}', '"\\"[[[["', "[" * 10, "[" * 11,
            "[" * 300 + "]" * 300, "{" * 256 + "}" * 256, "{" * 257,
            '["' + "[" * 400 + '"]', '["\\\\"' + "[" * 300 + "]", "[[]]" * 200,
            "[" * 5 + "]" * 5 + "[" * 6,
        ]
        for _ in range(300):
            n = rng.randint(0, 12)
            docs.append("".join(rng.choice('{}[]"\\ab,:') for _ in range(n * 40)))
        return docs

    def test_matches_the_character_scan_for_str_and_bytes(self):
        for limit in (1, 2, 5, 10, 256):
            for doc in self._corpus():
                want = _reference_nesting_exceeds(doc, limit)
                self.assertEqual(util.json_nesting_exceeds(doc, limit), want, (limit, doc[:60]))
                raw = doc.encode()
                self.assertEqual(
                    util.json_nesting_exceeds(raw, limit),
                    _reference_nesting_exceeds(raw, limit), (limit, doc[:60]))
                self.assertEqual(util.json_nesting_exceeds(bytearray(raw), limit),
                                 _reference_nesting_exceeds(bytearray(raw), limit))
                self.assertEqual(util.json_nesting_exceeds(memoryview(raw), limit),
                                 _reference_nesting_exceeds(raw, limit))

    def test_default_limit_and_non_text(self):
        self.assertFalse(util.json_nesting_exceeds("[" * 256 + "]" * 256))
        self.assertTrue(util.json_nesting_exceeds("[" * 257))
        self.assertFalse(util.json_nesting_exceeds(None))
        self.assertTrue(util.json_nesting_exceeds("{}", 0))

    def test_str_subclass_takes_the_full_scan(self):
        class S(str):
            def count(self, *a):  # an override must not be consulted
                raise AssertionError("count override used")

        self.assertTrue(util.json_nesting_exceeds(S("[" * 300), 256))
        self.assertFalse(util.json_nesting_exceeds(S('{"a":[1]}'), 256))


class _F(float):
    pass


class _I(int):
    pass


class _S(str):
    pass


class _L(list):
    pass


class _D(dict):
    pass


def _subclassed(value):
    """The same value with every container/scalar swapped for a subclass, so
    the sanitizer must take its general branches."""
    if type(value) is float:
        return _F(value)
    if type(value) is bool or value is None:
        return value
    if type(value) is int:
        return _I(value)
    if type(value) is str:
        return _S(value)
    if type(value) is list:
        return _L(_subclassed(v) for v in value)
    if type(value) is dict:
        return _D((_S(k), _subclassed(v)) for k, v in value.items())
    return value


_INF = float("inf")
_VALUES = [
    None, True, False, 0, 1, -1, 7, 1500, 10**14, -(10**14), 10**15 - 1, 10**15, 10**30,
    0.0, -0.0, 1.5, 59.25, 1e300, float("nan"), _INF, -_INF,
    "", "abc", "t", "<object at 0x1f>", "x at 0xdead> y", "at 0x", "caf\u00e9", "\ud800", "a\udfffb", "\u4e2d\u6587", "x" * 300,
    [], [1, 2.5, "a"], [[1, [2, [3]]]], [float("nan"), _INF, "\ud800"],
    {}, {"t": 1767000000, "load1": 1.5, "x": None}, {"\ud800": 1, "k": "\ud801"},
    {"a": {"b": {"c": [1, {"d": float("nan")}]}}},
    {"t": 1767000000, "load1": 0.25, "load5": 1.5, "load15": 1.4, "load_pct": 12.5, "ncpu": 10,
     "cpu_used_pct": 3.3, "mem_free_pct": 41, "mem_used_pct": 59, "disk_pct": 41.2,
     "disk_used_gb": 380.5, "net_rx_bps": 123456, "net_tx_bps": None, "gpu_util_pct": 0.0},
]


def _deep(n):
    v = 1
    for _ in range(n):
        v = [v]
    return v


class JsonableShortcutTests(unittest.TestCase):
    def _each(self, fn):
        for v in _VALUES + [_deep(30), _deep(40), {"k": _deep(35)}] + [_nested_dict(n) for n in (29, 30, 31, 32, 33, 34)]:
            want = fn(_subclassed(v))
            got = fn(v)
            self.assertEqual(repr(got), repr(want), repr(v)[:80])
            self.assertIs(type(got), type(want))

    def test_metrics_jsonable(self):
        self._each(metrics._jsonable)

    def test_rollup_jsonable(self):
        self._each(metrics_rollup._jsonable)

    def test_docker_cli_jsonable(self):
        self._each(docker_cli._jsonable)

    def test_alerts_jsonable_alert_and_utf8_text(self):
        self._each(alerts._jsonable_alert)
        for v in ("", "abc", "<X object at 0x1f>", "a at 0xAB> b", "at 0x", "caf\u00e9", "\ud800", "x" * 500):
            self.assertEqual(alerts._utf8_text(v), alerts._utf8_text(_S(v)), v)

    def test_utf8_text(self):
        for mod in (metrics, metrics_rollup, adaptive, freshness_svc, group_rules, service_signatures):
            for v in ("", "abc", "caf\u00e9", "\ud800", "a\udfffb", "x" * 500, "\u2028"):
                self.assertEqual(mod._utf8_text(v), mod._utf8_text(_S(v)))
                self.assertIs(type(mod._utf8_text(v)), str)

    def test_as_text_copies(self):
        for fn in (docker_cli._utf8_text, proc_cache._as_text, launchd_cache._as_text):
            for v in ("", "abc", "caf\u00e9", "\ud800", "a\udfffb", "x" * 500, "line\nbreak"):
                self.assertEqual(fn(v), fn(_S(v)))
                self.assertIs(type(fn(v)), str)

    def test_finite_num_and_round(self):
        raw = [None, True, False, 0, 3, -3, 10**30, 10**400, 0.0, -0.0, 2.5, float("nan"), _INF, -_INF,
               "", " ", "12", " 1.5 ", "nan", "inf", "x", [], {}]
        for v in raw:
            sub = _I(v) if type(v) is int else _F(v) if type(v) is float else _S(v) if type(v) is str else v
            got, want = metrics_rollup._finite_num(v), metrics_rollup._finite_num(sub)
            self.assertEqual(repr(got), repr(want), repr(v)[:40])
        for v in (0.0, 1.5, 999.994, 999.995, 1000.0, 12345.678, -5000.5, float("nan"), _INF, -_INF, 5):
            self.assertEqual(repr(metrics_rollup._round(v)),
                             repr(metrics_rollup._round(_F(v)) if type(v) is float else metrics_rollup._round(v)))


class FastJsonEncoderTests(unittest.TestCase):
    """The shortcut returns what ``jsonable_encoder`` would, byte for byte once rendered."""

    @staticmethod
    def _render(value, encoder=None):
        from starlette.responses import JSONResponse
        try:
            return JSONResponse(value if encoder is None else encoder(value)).body
        except Exception as exc:  # NaN / unserialisable: the same failure either way
            return type(exc).__name__

    def _corpus(self):
        import datetime
        import enum
        import pathlib

        class Color(enum.Enum):
            RED = "red"

        class StrEnum(str, enum.Enum):
            A = "a"

        return [
            {}, [], None, True, 3, 1.5, "s", "caf\u00e9", "\ud800",
            {"a": 1, "b": [1, 2, {"c": None}], "d": {"e": "f", "g": 1.25}},
            {"_sa_instance_state": 1, "k": 2}, {"k": {"_sa": 1, "z": [1]}},
            {"k": (1, 2)}, {"k": {1, 2}}, {1: "a"}, {None: 1}, {True: 1}, {1.5: 1},
            {"k": b"bytes"}, {"k": bytearray(b"x")}, {"k": Color.RED}, {"k": StrEnum.A},
            {"k": datetime.datetime(2026, 1, 2, 3, 4, 5)}, {"k": pathlib.Path("/tmp/x")},
            {"k": float("nan")}, {"k": float("inf")}, {"k": 10**400},
            {"k": _S("sub")}, {"k": _I(5)}, {"k": _F(2.5)}, {"k": _L([1])}, _D(a=1), _L([1, {"a": 2}]),
            {_S("key"): 1}, [{"a": [{"b": [{"c": 1}]}]}] * 3,
            [1, [2, [3, [4, [5, [6]]]]]], _nested_dict(30), _nested_dict(45), _nested_list(60),
        ]

    def test_same_rendered_bytes_as_the_original_encoder(self):
        for value in self._corpus():
            want = self._render(value, fast_json._original)
            got = self._render(value, fast_json.jsonable_encoder)
            self.assertEqual(got, want, repr(value)[:80])

    def test_plain_tree_is_returned_as_is_and_others_are_converted(self):
        plain = {"a": [1, 2.5, "x", None, True, {"b": []}]}
        self.assertIs(fast_json.jsonable_encoder(plain), plain)
        self.assertTrue(fast_json.is_plain_json(plain))
        for odd in ({"k": (1, 2)}, {"_sa_x": 1}, {1: 2}, _D(a=1), {"k": _S("v")}, _nested_dict(45)):
            self.assertFalse(fast_json.is_plain_json(odd), repr(odd)[:50])
        self.assertEqual(fast_json.jsonable_encoder({"k": (1, 2)}), {"k": [1, 2]})
        self.assertEqual(fast_json.jsonable_encoder({"_sa_x": 1, "y": 2}), {"y": 2})

    def test_extra_arguments_use_the_original(self):
        self.assertEqual(fast_json.jsonable_encoder({"a": None, "b": 1}, exclude_none=True), {"b": 1})

    def test_install_is_idempotent_and_routes_answer_the_same(self):
        from fastapi import FastAPI
        from fastapi import routing
        from fastapi.testclient import TestClient

        fast_json.install()
        fast_json.install()
        self.assertIs(routing.jsonable_encoder, fast_json.jsonable_encoder)
        app = FastAPI()
        bodies = {i: v for i, v in enumerate(self._corpus())
                  if isinstance(self._render(v, fast_json._original), bytes)}

        @app.get("/v/{i}")
        def get(i: int):
            return bodies[i]

        client = TestClient(app)
        for i, value in bodies.items():
            r = client.get(f"/v/{i}")
            self.assertEqual(r.content, self._render(value, fast_json._original), repr(value)[:80])


def _nested_dict(n):
    v = {"leaf": 1}
    for _ in range(n):
        v = {"k": v}
    return v


def _nested_list(n):
    v = [1]
    for _ in range(n):
        v = [v]
    return v


def _reference_history(minutes):
    """``metrics.history`` as it was before the older-row skip (file part only)."""
    now = metrics.sample_ts(time.time()) or 0
    cutoff = now - int(minutes) * 60
    out = []
    for line in util.tail_file_lines(metrics.METRICS_FILE, metrics.MAX_POINTS, max_bytes=4 * 1024 * 1024):
        if not line.strip():
            continue
        try:
            o = util.safe_json_loads(line)
        except (ValueError, RecursionError):
            continue
        t = metrics.sample_ts(o.get("t") if isinstance(o, dict) else None)
        if t is not None and t >= cutoff:
            o = metrics._jsonable(o) if isinstance(o, dict) else None
            if not isinstance(o, dict):
                continue
            o["t"] = t
            out.append(o)
    return out


class HistoryOlderRowSkipTests(unittest.TestCase):
    def _lines(self, now):
        rows = []
        for i in range(300):
            t = now - (300 - i) * 90
            rows.append(json.dumps({"t": t, "load1": 0.5, "cpu_used_pct": i % 50}))
            rows.append(json.dumps({"t": t, "k": "v"}, separators=(",", ":")))
        old = now - 3 * 3600
        rows += [
            '{"t":%d,"t":%d,"x":1}' % (old, now - 10),          # duplicate key: the last t wins
            '{"t":%d,"\\u0074":%d}' % (old, now - 10),          # escaped duplicate
            '{"t":%d,"note":"t"}' % old,                         # a second "t" token
            '{"t":%d,"nested":{"t":%d}}' % (old, now - 10),
            '{"t": %d, "a": [1,2' % old,                         # torn row
            '{"t":%d,"a":NaN}' % old, '{"t":%d,"a":Infinity}' % (now - 5),
            '{"t":"%d","a":1}' % old, '{"t":"%d","a":1}' % (now - 5),
            '{"t":%d000,"a":1}' % old,                           # milliseconds
            '{"t":%d.5,"a":1}' % old, '{"t":%d.5,"a":1}' % (now - 5),
            '{"t":-5,"a":1}', '{"t":0,"a":1}', '{"t":12345678,"a":1}',
            '  {"t":%d,"a":1}' % old, '{"a":1,"t":%d}' % old, '[%d]' % old, '"x"', "not json", "",
            '{"t":%d}' % old, '{"t":%d }' % old, '{ "t" : %d , "a":1}' % old,
            '{"t":%d,"a":1}' % (now - 2), '{"t":%d,"a":"\\ud800"}' % (now - 3),
            '{"t":%d,"a":1}' % (now + 500),
        ]
        return rows

    def test_every_window_matches_the_full_parse(self):
        now = int(time.time())
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "metrics.jsonl"
            path.write_text("\n".join(self._lines(now)) + "\n", encoding="utf-8", errors="surrogatepass")
            # The clock is pinned to ``now``: the 30/60/240-minute cutoffs land
            # exactly on rows (the fixture spaces rows 90 s apart, and 1800,
            # 3600 and 14400 are multiples of 90), and the cutoff is whole
            # seconds.  With the live clock, a second ticking over between the
            # reference read and the history read moved the cutoff by one and
            # the two answers differed by the boundary rows (2 of ~340).
            with (
                mock.patch.object(metrics, "METRICS_FILE", path),
                mock.patch.object(metrics, "_write_buf", []),
                mock.patch("time.time", return_value=float(now)),
            ):
                for minutes in (1, 5, 30, 60, 240, 1440, 48 * 60):
                    want = _reference_history(minutes)
                    got = metrics.history(minutes)
                    self.assertEqual(json.dumps(got, sort_keys=True), json.dumps(want, sort_keys=True), minutes)
                    if minutes in (30, 60, 240):
                        # the row exactly on the cutoff is kept by both reads
                        self.assertIn(now - minutes * 60, [r["t"] for r in got], minutes)
                self.assertTrue(metrics.history(60))

    def test_row_older_than_only_certain_rows(self):
        self.assertTrue(metrics._row_older_than('{"t":1000000000,"a":1}', 2000000000))
        self.assertFalse(metrics._row_older_than('{"t":1000000000,"t":3000000000}', 2000000000))
        self.assertFalse(metrics._row_older_than('{"t":2000000000,"a":1}', 2000000000))
        self.assertFalse(metrics._row_older_than('{"a":1,"t":1000000000}', 2000000000))


def _reference_aggregate_window(rows, window_start):
    """``metrics_rollup._aggregate_window`` before the inline number reads."""
    mr = metrics_rollup
    sums, weights, maxes = {}, {}, {}
    total_n = 0
    for row in rows:
        w = mr._finite_num(row.get("n", 1))
        w = int(w) if w is not None and w > 0 else 1
        total_n += w
        for key, val in row.items():
            if not mr._isinst(key, str):
                continue
            if type(key) is not str:
                try:
                    key = str(key)
                except BaseException:
                    continue
            if key in ("t", "n") or key.endswith("_max"):
                continue
            num = mr._finite_num(val)
            if num is None:
                continue
            sums[key] = sums.get(key, 0.0) + num * w
            weights[key] = weights.get(key, 0.0) + w
            peak = mr._finite_num(row.get(f"{key}_max", num))
            if peak is None:
                peak = num
            if key not in maxes or peak > maxes[key]:
                maxes[key] = peak
    out = {"t": int(window_start), "n": total_n}
    for key in sums:
        out[key] = mr._round(sums[key] / weights[key])
        out[f"{key}_max"] = mr._round(maxes[key])
    return out


class AggregateWindowTests(unittest.TestCase):
    def _rows(self):
        rng = random.Random(3)
        cells = [None, True, False, 0, 3, -2, 10**30, 10**400, 0.0, -0.0, 1.5, 999.994, 1234.5678, 5e9,
                 float("nan"), _INF, -_INF, "", "12", " 1.5 ", "x", [], {}, _I(4), _F(2.5), _S("7")]
        keys = ["load1", "cpu_used_pct", "net_rx_bps", "mem_free_pct", "x", "t", "n", "a_max", "gpu_util_pct"]
        rows = []
        for _ in range(120):
            row = {"t": 1767000000 + rng.randint(0, 1000)}
            for k in rng.sample(keys, rng.randint(0, len(keys))):
                row[k] = rng.choice(cells)
            for k in ("load1", "cpu_used_pct", "net_rx_bps"):
                if rng.random() < 0.5:
                    row[k + "_max"] = rng.choice(cells)
            if rng.random() < 0.4:
                row["n"] = rng.choice([1, 2, 5, 0, -3, 2.5, "4", None, True, float("nan")])
            if rng.random() < 0.05:
                row[_S("odd")] = 1.5
                row[7] = 2.5
            rows.append(row)
        return rows

    def test_matches_the_reference_for_every_grouping(self):
        rows = self._rows()
        for size in (1, 2, 3, 7, 40, 120):
            for start in range(0, len(rows), size):
                group = rows[start:start + size]
                got = metrics_rollup._aggregate_window(group, 1767000000)
                want = _reference_aggregate_window(group, 1767000000)
                self.assertEqual(repr(got), repr(want), (size, start))

    def test_decimate_unchanged(self):
        rows = [{"t": 1767000000 + i * 300, "load1": (i % 7) * 0.5, "net_rx_bps": i * 1000.5,
                 "load1_max": (i % 7) * 0.75, "n": 1} for i in range(2016)]
        got = metrics_rollup._decimate(rows, 1767000000, 1767000000 + 604800, 1500)
        by_ref = {}
        span = 604800
        bucket = -(-span // 1500)
        for r in rows:
            by_ref.setdefault((r["t"] - 1767000000) // bucket, []).append(r)
        want = [_reference_aggregate_window(g, 1767000000 + i * bucket) for i, g in sorted(by_ref.items())]
        self.assertEqual(json.dumps(got), json.dumps(want))


class GzipLevelTests(unittest.TestCase):
    def test_gzip_middleware_uses_level_6_and_bodies_decode_identically(self):
        import gzip
        import zlib
        from fastapi.testclient import TestClient
        from hub import app_factory

        app = app_factory.create_app()
        layer = [m for m in app.user_middleware if m.cls.__name__ == "GZipMiddleware"]
        self.assertEqual(len(layer), 1)
        self.assertEqual(layer[0].kwargs.get("compresslevel"), 6)
        self.assertEqual(layer[0].kwargs.get("minimum_size"), 1024)
        payload = {"points": [{"t": 1767000000 + i * 90, "load1": (i % 9) / 4, "net_rx_bps": i * 1013}
                              for i in range(3000)]}

        from fastapi import FastAPI
        from starlette.middleware.gzip import GZipMiddleware

        small = FastAPI()
        small.add_middleware(GZipMiddleware, **layer[0].kwargs)

        @small.get("/big")
        def big():
            return payload

        with TestClient(small) as client:
            r = client.get("/big", headers={"Accept-Encoding": "gzip"})
            raw = client.get("/big", headers={"Accept-Encoding": "identity"})
        self.assertEqual(r.headers.get("content-encoding"), "gzip")
        self.assertEqual(r.content, raw.content)  # httpx already inflated r
        self.assertEqual(raw.content, json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode())
        wire = gzip.compress(raw.content, 6)
        self.assertEqual(zlib.decompress(wire, 31), raw.content)


def _reference_identify(proc="", port=None, extras=None, image=""):
    """``service_signatures.identify`` before the pre-split built-in rows."""
    ss = service_signatures

    def iter_signatures(ex):
        seen = set()
        for sig in ex or []:
            if not isinstance(sig, dict):
                continue
            slug = sig.get("slug")
            if not slug or slug in seen:
                continue
            seen.add(slug)
            yield sig
        for sig in ss._SIGNATURES:
            if sig["slug"] not in seen:
                yield sig

    low = ss.unescape_proc_name(proc or "").strip().lower()
    img = ss.image_basename(image)
    port_only = image_hit = None
    for sig in iter_signatures(extras):
        tokens = tuple(sig.get("procs") or ())
        by_proc = any(ss._proc_matches(low, t) for t in tokens)
        by_image = bool(img) and (
            any(ss._proc_matches(img, t) for t in tokens) or ss._proc_matches(img, sig["slug"]))
        by_port = port is not None and port in (sig.get("ports") or ())
        if by_proc:
            return ss._hit(sig, "high")
        if by_image and image_hit is None:
            image_hit = ss._hit(sig, "high")
        if by_port and port_only is None:
            port_only = ss._hit(sig, "low")
    if image_hit:
        return image_hit
    if port_only:
        return port_only
    runtime = ss._RUNTIMES.get(low) or ss._RUNTIMES.get(img)
    if runtime:
        slug = low if low in ss._RUNTIMES else img
        return {"slug": slug, "name": runtime, "category": "Runtimes", "http": None, "confidence": "runtime"}
    return None


class IdentifyRowsTests(unittest.TestCase):
    def test_every_builtin_token_port_and_image_matches_the_reference(self):
        ss = service_signatures
        procs = {"", "x", "node", "nodered", "Python", "python3.12", "redis-server", "redis-serv", "redis-s",
                 "postgres", "com.docker.backend", "grafana", "grafana-server", "ollama", "\\x20sp", "plex media se"}
        ports = {None, 0, 22, 80, 443, 3000, 6379, 8080, 8096, 32400, 11434}
        images = {"", "redis:7", "grafana/grafana:latest", "ghcr.io/org/jellyfin:10", "sha256:abc", "nginx@sha256:aa",
                  "postgres:16", "unknown/thing"}
        for sig in ss._SIGNATURES:
            procs.update(sig.get("procs") or ())
            procs.update(t[:5] for t in sig.get("procs") or ())
            procs.add(sig["slug"])
            ports.update(sig.get("ports") or ())
            images.add(sig["slug"] + ":latest")
        extras_sets = [
            None, [],
            [{"slug": "redis", "name": "My Redis", "category": "X", "procs": ("redis-server",), "ports": (1,), "http": True}],
            [{"slug": "mine", "name": "Mine", "category": "X", "procs": ("minesrv",), "ports": (7777, 6379), "http": None},
             {"slug": "mine", "name": "dup", "category": "X", "procs": ("dup",)}, {"slug": ""}, "junk",
             {"slug": "grafana", "name": "G2", "category": "X", "procs": (), "ports": (3000,)}],
        ]
        count = 0
        procs = set(sorted(procs)[::2]) | {"", "redis-server", "grafana", "minesrv", "dup", "nodered"}
        for extras in extras_sets:
            for proc in sorted(procs):
                for port in sorted(ports, key=lambda p: (p is not None, p)):
                    for image in sorted(images) if port in (None, 6379) else ("",):
                        got = ss.identify(proc, port, extras=extras, image=image)
                        want = _reference_identify(proc, port, extras, image)
                        self.assertEqual(got, want, (proc, port, image, extras))
                        count += 1
        self.assertGreater(count, 1000)


if __name__ == "__main__":
    unittest.main()
