"""Hot-path shortcuts keep every answer byte-identical.

Each class pins one shortcut against a reference: either a verbatim copy of
the loop it replaced, or the same function fed the input in a form that
cannot take the shortcut (a subclass instance).
"""
from __future__ import annotations

import json
import random
import unittest

from hub import util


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


if __name__ == "__main__":
    unittest.main()
