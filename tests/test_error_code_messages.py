"""Every coded API error must have a message in all three SPA dictionaries.

The backend answers ``api_error("area.reason", **params)``; the SPA looks up
``err.area.reason`` in zh-CN / en / ja and, when the key is missing, shows the
server's English fallback (or the bare code).  That is a silent regression for a
Chinese-speaking user, so this module fails the suite when

* a code is raised or registered in ``hub/`` but one dictionary has no message,
* a dictionary message carries a ``{placeholder}`` the English template of the
  code does not have (the backend never sends it),
* the three dictionaries disagree on the placeholders of a code,
* a dictionary key under ``err`` belongs to no registered code (a leftover),
* a handler raises ``HTTPException`` with prose instead of ``api_error``.

It is static on purpose (AST of ``hub/`` and a line parser for the dictionary
files), so it runs on the CI interpreter too, where importing every hub module
needs packages that are not installed.
"""
from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
HUB = BASE / "hub"
I18N = BASE / "web" / "src" / "i18n"
LOCALE_FILES = {"zh-CN": "zh-CN.js", "en": "en.js", "ja": "ja.js"}

#: Functions whose first positional argument is an error code.
CODE_CALLS = {"api_error", "soft_fail", "error_payload"}

#: ``err.*`` keys that are not backend codes: the SPA raises them itself
#: (client.js, appError, chunk recovery) or an inspector reads them from a
#: payload that is not an HTTP error body.
CLIENT_ONLY_KEYS = {
    "cancelled",
    "invalid_input",
    "offline",
    "page_error",
    "request_failed",
    "session_expired",
    "timeout",
    # hub/immich_svc.py puts this code in a health row, not in an HTTP error.
    "immich.worker_running_while_quarantined",
}

PLACEHOLDER = re.compile(r"\{(\w+)\}")


def _hub_files():
    return sorted(p for p in HUB.rglob("*.py") if "__pycache__" not in p.parts)


def _const_str(node):
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def registered_codes() -> dict[str, str]:
    """code -> English template, from the CODES literal and every
    ``CODES.setdefault("code", (status, "template"))`` in hub/."""
    out: dict[str, str] = {}
    for path in _hub_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.AnnAssign) and getattr(node.target, "id", "") == "CODES":
                if isinstance(node.value, ast.Dict):
                    for key, value in zip(node.value.keys, node.value.values):
                        code = _const_str(key)
                        if code is not None and isinstance(value, ast.Tuple) and len(value.elts) == 2:
                            out[code] = _const_str(value.elts[1]) or ""
            elif isinstance(node, ast.Call):
                fn = node.func
                if (isinstance(fn, ast.Attribute) and fn.attr == "setdefault"
                        and isinstance(fn.value, ast.Name) and fn.value.id == "CODES"
                        and len(node.args) == 2):
                    code = _const_str(node.args[0])
                    value = node.args[1]
                    if code is not None and isinstance(value, ast.Tuple) and len(value.elts) == 2:
                        out.setdefault(code, _const_str(value.elts[1]) or "")
    return out


def raised_codes() -> dict[str, list[str]]:
    """code -> call sites, for every literal first argument of api_error & co."""
    out: dict[str, list[str]] = {}
    for path in _hub_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not node.args:
                continue
            fn = node.func
            name = fn.id if isinstance(fn, ast.Name) else fn.attr if isinstance(fn, ast.Attribute) else None
            code = _const_str(node.args[0])
            if name in CODE_CALLS and code is not None:
                out.setdefault(code, []).append(f"{path.relative_to(BASE)}:{node.lineno}")
    return out


def _unquote(raw: str) -> str:
    raw = raw.strip()
    if raw.endswith(","):
        raw = raw[:-1].rstrip()
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "'\"`":
        body = raw[1:-1]
        return re.sub(r"\\(.)", r"\1", body)
    raise ValueError(f"not a one-line string literal: {raw[:60]}")


def dictionary_err(filename: str) -> dict[str, str]:
    """Flat ``group.leaf`` -> text for the ``err`` block of one locale file.

    The block is regular (``  err: {`` / ``    group: {`` / ``      leaf: 'text',``),
    which the strict indentation checks below enforce: a shape this parser does
    not understand fails loudly instead of silently skipping keys.
    """
    lines = (I18N / filename).read_text(encoding="utf-8").split("\n")
    start = lines.index("  err: {")
    out: dict[str, str] = {}
    group = None
    for line in lines[start + 1:]:
        if line == "  },":
            return out
        m = re.fullmatch(r"    (\w+): \{", line)
        if m:
            group = m.group(1)
            continue
        if line == "    },":
            group = None
            continue
        m = re.fullmatch(r"    (\w+): (.+)", line)
        if m and group is None:
            out[m.group(1)] = _unquote(m.group(2))
            continue
        m = re.fullmatch(r"      (\w+): (.+)", line)
        if m and group is not None:
            out[f"{group}.{m.group(1)}"] = _unquote(m.group(2))
            continue
        if line.strip() and not line.lstrip().startswith("//"):
            raise AssertionError(f"{filename}: unparsed line in err block: {line!r}")
    raise AssertionError(f"{filename}: err block is not closed")


class ErrorCodeMessageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.codes = registered_codes()
        cls.raised = raised_codes()
        cls.dicts = {loc: dictionary_err(name) for loc, name in LOCALE_FILES.items()}

    def test_parsers_see_the_real_data(self):
        # A parser that silently returns nothing would make every check below pass.
        self.assertGreater(len(self.codes), 400)
        self.assertGreater(len(self.raised), 300)
        for loc, d in self.dicts.items():
            self.assertGreater(len(d), 400, loc)

    def test_every_raised_code_is_registered(self):
        # An unregistered code answers HTTP 500 with the code as its message.
        missing = sorted(c for c in self.raised if c not in self.codes)
        self.assertEqual(missing, [], "raised but missing from errors.CODES: "
                         + ", ".join(f"{c} ({self.raised[c][0]})" for c in missing))

    def test_every_code_has_a_message_in_every_locale(self):
        for loc, d in self.dicts.items():
            missing = sorted(c for c in self.codes if c not in d)
            self.assertEqual(
                missing, [],
                f"{loc} has no err.<code> message for {len(missing)} code(s); add them to "
                f"web/src/i18n/{LOCALE_FILES[loc]} (group = text before the first dot): "
                + ", ".join(missing),
            )

    def test_messages_are_not_blank(self):
        for loc, d in self.dicts.items():
            blank = sorted(k for k, v in d.items() if not v.strip())
            self.assertEqual(blank, [], loc)

    def test_dictionary_keys_belong_to_a_code(self):
        for loc, d in self.dicts.items():
            stray = sorted(k for k in d if k not in self.codes and k not in CLIENT_ONLY_KEYS)
            self.assertEqual(
                stray, [],
                f"{loc} has err.* messages for codes the backend never registers: "
                + ", ".join(stray),
            )

    def test_placeholders_are_ones_the_backend_template_has(self):
        for loc, d in self.dicts.items():
            bad = []
            for code, template in self.codes.items():
                if code not in d:
                    continue
                extra = set(PLACEHOLDER.findall(d[code])) - set(PLACEHOLDER.findall(template))
                if extra:
                    bad.append(f"{code}: {sorted(extra)}")
            self.assertEqual(bad, [], f"{loc}: placeholders the backend template does not have")

    def test_locales_agree_on_placeholders(self):
        base = self.dicts["en"]
        for loc in ("zh-CN", "ja"):
            bad = []
            for code in self.codes:
                if code in base and code in self.dicts[loc]:
                    a = set(PLACEHOLDER.findall(base[code]))
                    b = set(PLACEHOLDER.findall(self.dicts[loc][code]))
                    if a != b:
                        bad.append(f"{code}: en={sorted(a)} {loc}={sorted(b)}")
            self.assertEqual(bad, [], f"{loc} placeholders differ from en")

    def test_translations_are_not_copies_of_english(self):
        # zh-CN and ja must carry CJK text; a pasted English string would pass
        # every check above and still read as English to the user.
        cjk = re.compile(r"[぀-ヿ一-鿿]")
        for loc in ("zh-CN", "ja"):
            copies = sorted(c for c in self.codes
                            if c in self.dicts[loc] and not cjk.search(self.dicts[loc][c]))
            self.assertEqual(copies, [], f"{loc} messages without any CJK text")

    def test_handlers_do_not_raise_prose_http_exceptions(self):
        # ``HTTPException(status, "English")`` cannot be translated by the SPA.
        offenders = []
        for path in _hub_files():
            if path.name == "errors.py":
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    fn = node.func
                    name = fn.id if isinstance(fn, ast.Name) else fn.attr if isinstance(fn, ast.Attribute) else None
                    if name == "HTTPException":
                        offenders.append(f"{path.relative_to(BASE)}:{node.lineno}")
        self.assertEqual(offenders, [], "use api_error(\"area.reason\") instead of HTTPException")


class ParserSelfTests(unittest.TestCase):
    def test_unquote_handles_escapes_and_trailing_comma(self):
        self.assertEqual(_unquote(r"'it\'s {n}',"), "it's {n}")
        self.assertEqual(_unquote('"a b"'), "a b")
        with self.assertRaises(ValueError):
            _unquote("'unterminated")

    def test_dictionary_parser_rejects_unknown_shapes(self):
        # A multi-line value must fail loudly rather than drop the key.
        with self.assertRaises(ValueError):
            _unquote("`line one")


if __name__ == "__main__":
    unittest.main()
