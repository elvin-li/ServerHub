"""Service-signature categories carry a dictionary key beside the English name.

``category`` stays the English word (an operator's rule is filed under it and
services.yaml stores it); the rows the SPA reads also carry ``category_key`` so
the page shows "数据库" for "Databases".  Pinned here:

* every category of the built-in library, the runtimes and the ``Custom``
  default has a key, and each key exists in zh-CN, en and ja;
* the English dictionary text is the English category name (the English page
  does not change);
* a category an operator typed has no key, and nothing written to services.yaml
  gains one.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

from hub import service_signatures as sigs

I18N = Path(__file__).resolve().parent.parent / "web" / "src" / "i18n"
LOCALES = {"zh-CN": "zh-CN.js", "en": "en.js", "ja": "ja.js"}


def category_words(filename: str) -> dict[str, str]:
    """``svcsig.cat_*`` entries of one locale file."""
    text = (I18N / filename).read_text(encoding="utf-8")
    start = text.index("\n  svcsig: {\n")
    end = text.index("\n  },\n", start)
    out = {}
    for m in re.finditer(r"^    (cat_\w+): '((?:[^'\\]|\\.)*)',$", text[start:end], re.M):
        out["svcsig." + m.group(1)] = re.sub(r"\\(.)", r"\1", m.group(2))
    return out


WORDS = {name: category_words(f) for name, f in LOCALES.items()}


class CategoryKeyTests(unittest.TestCase):
    def test_every_shipped_category_has_a_key_and_a_word_in_each_locale(self):
        shipped = {s["category"] for s in sigs._SIGNATURES} | {"Runtimes", "Custom"}
        self.assertGreaterEqual(len(shipped), 14)
        for category in shipped:
            key = sigs.category_key(category)
            self.assertIsNotNone(key, category)
            for locale, words in WORDS.items():
                self.assertIn(key, words, f"{locale} lacks {key}")
            self.assertEqual(WORDS["en"][key], category)

    def test_dictionary_has_no_unused_category_entry(self):
        self.assertEqual(set(WORDS["en"]), set(sigs._CATEGORY_KEYS.values()))
        for name in ("zh-CN", "ja"):
            self.assertEqual(set(WORDS[name]), set(WORDS["en"]))

    def test_identify_adds_the_key(self):
        hit = sigs.identify("postgres", 5432)
        self.assertEqual(hit["category"], "Databases")
        self.assertEqual(hit["category_key"], "svcsig.cat_databases")
        self.assertEqual(sigs.identify("node")["category_key"], "svcsig.cat_runtimes")
        by_port = sigs.identify("unknown-daemon", 3306)
        self.assertEqual(by_port["confidence"], "low")
        self.assertIn("category_key", by_port)

    def test_an_operator_rule_in_a_built_in_category_gets_the_key_a_custom_one_does_not(self):
        extras = [
            sigs.parse_signature({"slug": "mine", "name": "Mine", "procs": ["mydaemon"], "category": "Media"}),
            sigs.parse_signature({"slug": "other", "name": "Other", "procs": ["otherd"], "category": "Lab gear"}),
            sigs.parse_signature({"slug": "bare", "name": "Bare", "procs": ["bared"]}),
        ]
        self.assertEqual(sigs.identify("mydaemon", extras=extras)["category_key"], "svcsig.cat_media")
        other = sigs.identify("otherd", extras=extras)
        self.assertEqual(other["category"], "Lab gear")
        self.assertNotIn("category_key", other)
        bare = sigs.identify("bared", extras=extras)
        self.assertEqual((bare["category"], bare["category_key"]), ("Custom", "svcsig.cat_custom"))

    def test_the_key_is_never_written_to_services_yaml(self):
        sig = sigs.parse_signature({"slug": "mine", "name": "Mine", "procs": ["x"], "category": "Media"})
        self.assertNotIn("category_key", sigs.yaml_signature(sig))
        data: dict = {}
        stored = sigs.remember_into(data, {**sig, "category_key": "svcsig.cat_media"})
        self.assertNotIn("category_key", stored)
        self.assertNotIn("category_key", data["service_signatures"][0])

    def test_non_text_category_has_no_key(self):
        for value in (None, 7, ["Media"], {"Media": 1}):
            self.assertIsNone(sigs.category_key(value))
        row = sigs.with_category_key({"category": None})
        self.assertNotIn("category_key", row)

    def test_the_listing_route_rows_carry_the_key(self):
        from unittest import mock
        from hub import services_manage_svc
        rules = [
            sigs.parse_signature({"slug": "mine", "name": "Mine", "procs": ["x"], "category": "Media"}),
            sigs.parse_signature({"slug": "lab", "name": "Lab", "procs": ["y"], "category": "Lab gear"}),
        ]
        with mock.patch.object(services_manage_svc, "configured_signatures", return_value=rules):
            rows = services_manage_svc.list_signatures()["signatures"]
        self.assertEqual([r.get("category_key") for r in rows], ["svcsig.cat_media", None])


if __name__ == "__main__":
    unittest.main()
