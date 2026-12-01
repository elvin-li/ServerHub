"""Hot-path shortcuts keep every answer byte-identical.

Each class pins one shortcut against a reference: either a verbatim copy of
the loop it replaced, or the same function fed the input in a form that
cannot take the shortcut (a subclass instance).
"""
from __future__ import annotations

import json
import random
import unittest

from hub import fast_json, metrics, metrics_rollup, util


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
    "", "abc", "t", "caf\u00e9", "\ud800", "a\udfffb", "\u4e2d\u6587", "x" * 300,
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
        for v in _VALUES + [_deep(30), _deep(40), {"k": _deep(35)}]:
            want = fn(_subclassed(v))
            got = fn(v)
            self.assertEqual(repr(got), repr(want), repr(v)[:80])
            self.assertIs(type(got), type(want))

    def test_metrics_jsonable(self):
        self._each(metrics._jsonable)

    def test_rollup_jsonable(self):
        self._each(metrics_rollup._jsonable)

    def test_utf8_text(self):
        for mod in (metrics, metrics_rollup):
            for v in ("", "abc", "caf\u00e9", "\ud800", "a\udfffb", "x" * 500, "\u2028"):
                self.assertEqual(mod._utf8_text(v), mod._utf8_text(_S(v)))
                self.assertIs(type(mod._utf8_text(v)), str)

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


if __name__ == "__main__":
    unittest.main()
