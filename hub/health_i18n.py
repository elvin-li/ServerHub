"""Dictionary keys for the prose of a health row.

A health row has always carried English ``name`` / ``detail`` / ``fix`` text.
That text stays: an older SPA, the diagnostics bundle and every test read it.
This module adds the *keys* beside it, so the current SPA can show the same row
in its own language:

    {"name": "System disk space", "name_key": "healthchk.disk_root_name",
     "detail": "used 41% (190/460 GB)", "detail_key": "healthchk.disk_root_used",
     "params": {"pct": "41", "used": "190", "total": "460"}, ...}

The SPA calls ``t(detail_key, params)`` when the key exists in its dictionary and
falls back to ``detail`` otherwise.  The English dictionary text is the English
fallback word for word (tests/test_health_i18n_keys.py renders both and compares),
so the English page does not change.

Only prose gets a key.  Shell commands, file paths, product names and text that
comes straight from a tool (smartctl output, an exception message) stay as they
are, because there is nothing to translate.

``params`` is one dict shared by the three fields of a row.  Values are text:
the SPA only substitutes them into ``{name}`` placeholders.
"""
from __future__ import annotations

_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)

#: Keys the SPA dictionaries define under this namespace.
PREFIX = "healthchk."


def _param(value) -> str:
    """Text of one parameter; a value that cannot be rendered reads as ''.

    The callers do not own the values (listing rows, exception text, plist
    labels), and a poisoned one must cost its own placeholder, not the row.
    """
    try:
        if isinstance(value, str):
            text = str.__str__(value)
        else:
            text = str(value)
        return str.encode(text, "utf-8", "replace").decode("utf-8")
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return ""


def keys(name: str | None = None, detail: str | None = None, fix: str | None = None,
         **params) -> dict:
    """The key fields of a row, ready to ``**``-spread into it.

    *name*, *detail* and *fix* are the suffix after ``healthchk.`` (``None`` =
    no key for that field).  Returns only the fields that carry something, so a
    row without keys looks exactly as it did before.
    """
    out: dict = {}
    if name:
        out["name_key"] = PREFIX + name
    if detail:
        out["detail_key"] = PREFIX + detail
    if fix:
        out["fix_key"] = PREFIX + fix
    if out and params:
        out["params"] = {str(k): _param(v) for k, v in params.items()}
    return out
