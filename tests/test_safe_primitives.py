"""Unit tests for shared fail-closed primitives in hub/_safe.py."""
from __future__ import annotations

import datetime
import math
import unittest

from hub import _safe


class _ClassBomb:
    @property
    def __class__(self):
        raise RuntimeError("boom")


class _StrSubclassBomb(str):
    def encode(self, *args, **kwargs):
        raise RuntimeError("encode boom")

    def __str__(self):
        raise RuntimeError("str boom")


class _DictSubclassBomb(dict):
    def get(self, *args, **kwargs):
        raise RuntimeError("get boom")

    def items(self):
        raise RuntimeError("items boom")


class _BoolBomb:
    def __bool__(self):
        raise RuntimeError("bool boom")


class _FloatSubclass(float):
    def __ne__(self, other):
        raise RuntimeError("ne boom")


class _PlainDefault:
    pass


class SafePrimitivesTests(unittest.TestCase):
    def test_safe_isinstance_and_real(self):
        self.assertTrue(_safe.safe_isinstance("x", str))
        self.assertFalse(_safe.safe_isinstance(_ClassBomb(), dict))
        self.assertFalse(_safe.safe_real("x", int))
        self.assertTrue(_safe.safe_real(_StrSubclassBomb("ok"), str))

    def test_truthy_and_mapping_getters(self):
        self.assertTrue(_safe.safe_truthy(True))
        self.assertFalse(_safe.safe_truthy(_BoolBomb()))
        d = _DictSubclassBomb(a=1)
        self.assertEqual(_safe.dict_get(d, "a"), 1)
        self.assertEqual(_safe.mapping_get(d, "a"), 1)
        self.assertEqual(_safe.dict_get(d, "missing", 9), 9)

    def test_text_and_bytes_helpers(self):
        self.assertEqual(_safe.as_text("hello"), "hello")
        self.assertEqual(_safe.as_text("a\ud800b"), "a?b")
        self.assertEqual(_safe.as_text(_StrSubclassBomb("ok")), "ok")
        self.assertEqual(_safe.as_text(b"hi\xff"), "hi\ufffd")
        self.assertEqual(_safe.as_text(_PlainDefault()), "")
        self.assertEqual(_safe.as_text_strict(123), "")
        self.assertEqual(_safe.as_text_strict("hi"), "hi")
        self.assertEqual(_safe.as_text_finite(float("nan")), "")
        self.assertEqual(_safe.as_text_finite(_FloatSubclass(1.5)), "1.5")

    def test_rc_int_and_sh_triple(self):
        self.assertEqual(_safe.rc_int(0), 0)
        self.assertEqual(_safe.rc_int(True), 1)
        self.assertEqual(_safe.rc_int("0", strict=True), -255)
        self.assertEqual(_safe.rc_int(True, strict=True), 1)
        self.assertEqual(_safe.rc_int(True, reject_bool=True), -255)
        self.assertEqual(_safe.rc_int(1 << 20000), -255)
        self.assertEqual(_safe.sh_triple((0, "ok", "")), (0, "ok", ""))
        self.assertEqual(_safe.sh_triple([1, "a", "b"]), (1, "a", "b"))
        self.assertEqual(_safe.sh_triple((1, 2)), (-255, "", ""))

    def test_jsonable_handles_edge_values(self):
        now = datetime.datetime(2026, 12, 6, 3, 0, 0)
        payload = {
            "ok": "abc",
            "sur": "x\ud800y",
            "bytes": b"hi",
            "nan": math.nan,
            "big": 1 << 20000,
            "dt": now,
            "sub": _DictSubclassBomb(k="v"),
            "obj": _PlainDefault(),
        }
        cleaned = _safe.jsonable(payload)
        self.assertEqual(cleaned["ok"], "abc")
        self.assertEqual(cleaned["sur"], "x?y")
        self.assertEqual(cleaned["bytes"], "hi")
        self.assertIsNone(cleaned["nan"])
        self.assertIsNone(cleaned["big"])
        self.assertEqual(cleaned["dt"], "2026-12-06T03:00:00")
        self.assertEqual(cleaned["sub"], {"k": "v"})
        self.assertEqual(cleaned["obj"], "")
        self.assertIsNone(_safe.jsonable(_PlainDefault(), unknown="none"))

    def test_jsonable_option_variants(self):
        now = datetime.datetime(2026, 12, 6, 3, 0, 0)
        self.assertIsNone(_safe.jsonable([1, 2], containers=False))
        self.assertIsNone(_safe.jsonable({"a": 1}, containers=False))
        self.assertEqual(_safe.jsonable("abcdefgh", str_cap=4), "abcd …[truncated]")
        self.assertEqual(_safe.jsonable({"abcdef": 1}, str_cap=3), {"abc …[truncated]": 1})
        self.assertEqual(_safe.jsonable(now, use_isoformat=False), "2026-12-06 03:00:00")
        self.assertIsNone(_safe.jsonable(_PlainDefault(), unknown="text_or_none"))
        nested = [[[[[[[[["x"]]]]]]]]]
        self.assertEqual(_safe.jsonable(nested, max_depth=8), [[[[[[[[[None]]]]]]]]])

        class _IntClaimsStr(int):
            @property
            def __class__(self):
                return str

        class _IntClaimsBool(int):
            @property
            def __class__(self):
                return bool

        self.assertEqual(_safe.key_text(_IntClaimsStr(7)), "7")
        self.assertEqual(_safe.jsonable(_IntClaimsBool(2)), 2)
        self.assertIs(_safe.jsonable(True), True)


if __name__ == "__main__":
    unittest.main()
