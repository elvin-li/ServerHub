"""Shared fail-closed type, text, subprocess, and JSON coercion helpers.

All helpers read exact C-level types first via ``type(value)`` fast paths so
normal payloads allocate minimally and raise zero fallback exceptions, while
broken ``__class__`` descriptors, overriding subclasses, lone UTF-16 surrogates,
non-finite floats, and over-cap integers still degrade safely.
"""
from __future__ import annotations

import math
import re
import sys
from pathlib import Path

CONTROL_FLOW = (KeyboardInterrupt, SystemExit)
ADDR_REPR_RE = re.compile(r" at 0x[0-9a-fA-F]+>")
#: Exact ints within this bound (~309 digits) always fit CPython's str() limit.
RENDERABLE_INT = 1 << 1024
PLIST_CAP = 256 * 1024
ON_MACOS = sys.platform == "darwin"
VANISH_MARKERS = ("no such file", "vanished", "disappeared")

_INF = float("inf")
_NEG_INF = float("-inf")
_JSON_CONTAINER_TYPES = (dict, list, tuple, set, frozenset)
_JSON_SEQ_BASES = (list, tuple, set, frozenset)
_BYTES_BASES = (bytes, bytearray)
_ISO_FALLTHROUGH = object()


def safe_isinstance(value, kinds) -> bool:
    """Return ``isinstance(value, kinds)``, or False if ``__class__`` raises."""
    try:
        return isinstance(value, kinds)
    except CONTROL_FLOW:
        raise
    except BaseException:
        return False


def safe_real(value, types) -> bool:
    """Return True only when the real C-level ``type(value)`` inherits *types*."""
    try:
        return issubclass(type(value), types)
    except CONTROL_FLOW:
        raise
    except BaseException:
        return False


def safe_truthy(value) -> bool:
    """Coerce *value* to bool without letting a broken ``__bool__`` raise."""
    if type(value) is bool:
        return value
    try:
        return bool(value)
    except CONTROL_FLOW:
        raise
    except BaseException:
        return False


def dict_get(mapping, key, default=None):
    """Read *key* directly from ``dict`` storage, bypassing subclass overrides."""
    if not safe_isinstance(mapping, dict):
        return default
    try:
        return dict.get(mapping, key, default)
    except CONTROL_FLOW:
        raise
    except BaseException:
        return default


def mapping_get(mapping, key, default=None):
    """Read *key* via bound ``mapping.get`` with unbound ``dict.get`` fallback."""
    if not safe_isinstance(mapping, dict):
        return default
    try:
        return mapping.get(key, default)
    except CONTROL_FLOW:
        raise
    except BaseException:
        pass
    try:
        return dict.get(mapping, key, default)
    except CONTROL_FLOW:
        raise
    except BaseException:
        return default


def capped_json_int(text: str) -> int | None:
    """Parse base-10 *text* into an int, returning None if CPython rejects it."""
    try:
        return int(text)
    except ValueError:
        return None


def capped_json_int_inf(text: str) -> int | float:
    """Parse base-10 *text* into an int, returning ``inf`` if CPython rejects it."""
    try:
        return int(text)
    except ValueError:
        return _INF


def safe_exists(path: Path) -> bool:
    try:
        return path.exists()
    except OSError:
        return False


def safe_is_dir(path: Path) -> bool:
    try:
        return path.is_dir()
    except OSError:
        return False


def safe_is_file(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError:
        return False


def scrub_str(text: str) -> str:
    """Replace lone surrogates in *text* with U+FFFD via unbound ``str.encode``."""
    if type(text) is str and text.isascii():
        return text
    return str.encode(text, "utf-8", "replace").decode("utf-8")


def str_text(value) -> str | None:
    """Extract UTF-8-clean text from real ``str`` storage, or None on mismatch."""
    if type(value) is str:
        return value if value.isascii() else str.encode(value, "utf-8", "replace").decode("utf-8")
    try:
        return str.encode(str.__str__(value), "utf-8", "replace").decode("utf-8")
    except CONTROL_FLOW:
        raise
    except BaseException:
        return None


def decode_bytes_or_none(value) -> str | None:
    """Decode real ``bytes``/``bytearray`` storage to UTF-8 text, or None."""
    kind = type(value)
    if kind is bytes:
        return value.decode("utf-8", "replace")
    if kind is bytearray:
        return value.decode("utf-8", "replace")
    for base in _BYTES_BASES:
        try:
            return base.decode(value, "utf-8", "replace")
        except CONTROL_FLOW:
            raise
        except BaseException:
            continue
    return None


def decode_bytes(value) -> str:
    """Decode ``bytes``/``bytearray`` to UTF-8 text; return ``""`` on non-bytes."""
    decoded = decode_bytes_or_none(value)
    return "" if decoded is None else decoded


def decode_bytes_or_str(value) -> str:
    """Decode ``bytes``/``bytearray`` to UTF-8 text, or fall back to ``str.__str__``."""
    decoded = decode_bytes_or_none(value)
    if decoded is not None:
        return decoded
    text = str_text(value)
    return "" if text is None else text


def default_repr(value) -> bool:
    """True when ``type(value)`` inherits both ``object.__str__`` and ``__repr__``."""
    try:
        cls = type(value)
        return cls.__str__ is object.__str__ and cls.__repr__ is object.__repr__
    except CONTROL_FLOW:
        raise
    except BaseException:
        return True


def _clean_fallback_text(
    value,
    *,
    recursion_as_none: bool = False,
    allow_default_repr: bool = False,
) -> str | None:
    """Render arbitrary non-str/non-bytes *value*, returning None for default repr."""
    if not allow_default_repr and default_repr(value):
        return None
    try:
        text = str(value)
    except RecursionError:
        if recursion_as_none:
            return None
        try:
            return type(value).__name__
        except CONTROL_FLOW:
            raise
        except BaseException:
            return None
    except CONTROL_FLOW:
        raise
    except BaseException:
        return None
    if not safe_isinstance(text, str):
        return None
    cleaned = str_text(text)
    if cleaned is None:
        return None
    if not allow_default_repr and ADDR_REPR_RE.search(cleaned):
        return None
    return cleaned


def as_text(
    value,
    *,
    allow_default_repr: bool = False,
    use_str_direct: bool = False,
) -> str:
    """Coerce *value* into UTF-8-clean str; returns ``""`` on None or broken objects."""
    kind = type(value)
    if kind is str:
        return value if value.isascii() else str.encode(value, "utf-8", "replace").decode("utf-8")
    if value is None:
        return ""
    if kind is bytes or kind is bytearray:
        return value.decode("utf-8", "replace")
    if kind is int:
        try:
            return str(value)
        except ValueError:
            return ""
    if safe_isinstance(value, _BYTES_BASES):
        decoded = decode_bytes_or_none(value)
        if decoded is not None:
            return decoded
    if safe_isinstance(value, str) or safe_real(value, str):
        if use_str_direct and safe_real(value, str):
            rendered = _clean_fallback_text(value, allow_default_repr=allow_default_repr)
            return "" if rendered is None else rendered
        cleaned = str_text(value)
        if cleaned is not None:
            return cleaned
    if safe_real(value, _BYTES_BASES):
        decoded = decode_bytes_or_none(value)
        if decoded is not None:
            return decoded
    rendered = _clean_fallback_text(value, allow_default_repr=allow_default_repr)
    return "" if rendered is None else rendered


def as_text_strict(value) -> str:
    """Coerce only ``str``/``bytes``/``bytearray`` to UTF-8 text; return ``""`` otherwise."""
    kind = type(value)
    if kind is str:
        return value if value.isascii() else str.encode(value, "utf-8", "replace").decode("utf-8")
    if kind is bytes or kind is bytearray:
        return value.decode("utf-8", "replace")
    if safe_isinstance(value, _BYTES_BASES):
        decoded = decode_bytes_or_none(value)
        if decoded is not None:
            return decoded
    if safe_isinstance(value, str):
        cleaned = str_text(value)
        if cleaned is not None:
            return cleaned
    return ""


def as_text_finite(value) -> str:
    """Coerce *value* via :func:`as_text`, returning ``""`` for non-finite floats."""
    if safe_isinstance(value, float):
        try:
            probe = float.__float__(value)
        except CONTROL_FLOW:
            raise
        except BaseException:
            probe = None
        if probe is not None:
            return "" if not math.isfinite(probe) else as_text(probe)
    return as_text(value)


def key_text(
    k,
    *,
    drop_liars: bool = False,
    allow_default_repr: bool = False,
) -> str | None:
    """Coerce a mapping key to UTF-8-clean str, or None to drop the entry."""
    kind = type(k)
    if kind is str:
        return k if k.isascii() else str.encode(k, "utf-8", "replace").decode("utf-8")
    if kind is bytes or kind is bytearray:
        return k.decode("utf-8", "replace")
    if safe_real(k, str):
        cleaned = str_text(k)
        if cleaned is not None:
            return cleaned
    if safe_real(k, _BYTES_BASES):
        decoded = decode_bytes_or_none(k)
        if decoded is not None:
            return decoded
    if drop_liars and safe_isinstance(k, (str, bytes, bytearray)):
        return None
    return _clean_fallback_text(k, allow_default_repr=allow_default_repr)


def rc_int(
    rc,
    *,
    strict: bool = False,
    reject_bool: bool = False,
    allow_huge: bool = False,
) -> int:
    """Normalize subprocess/probe return code to a renderable exact int; ``-255`` on junk.

    When *strict* is True, accept only integer inputs (rejecting string/custom ``__int__``).
    When *reject_bool* is True, reject real ``True``/``False`` singletons as well.
    When *allow_huge* is True, skip CPython's ``str(val)`` digit-cap check.
    """
    kind = type(rc)
    if kind is int:
        if allow_huge or -RENDERABLE_INT < rc < RENDERABLE_INT:
            return rc
        try:
            str(rc)
            return rc
        except ValueError:
            return -255
    if reject_bool:
        if kind is bool:
            return -255
    else:
        if rc is True:
            return 1
        if rc is False:
            return 0
    try:
        is_bool_claim = isinstance(rc, bool)
    except CONTROL_FLOW:
        raise
    except BaseException:
        return -255
    if is_bool_claim and not safe_real(rc, int):
        return -255
    if strict:
        if safe_isinstance(rc, int):
            try:
                val = int.__index__(rc)
                if type(val) is not int:
                    return -255
                if not allow_huge:
                    str(val)
                return val
            except CONTROL_FLOW:
                raise
            except BaseException:
                return -255
        return -255
    if safe_isinstance(rc, int):
        try:
            val = int.__index__(rc)
        except CONTROL_FLOW:
            raise
        except BaseException:
            try:
                val = int(rc)
            except CONTROL_FLOW:
                raise
            except BaseException:
                return -255
    else:
        try:
            val = int(rc)
        except CONTROL_FLOW:
            raise
        except BaseException:
            return -255
    if allow_huge or -RENDERABLE_INT < val < RENDERABLE_INT:
        return val
    try:
        str(val)
        return val
    except CONTROL_FLOW:
        raise
    except BaseException:
        return -255


def sh_triple(
    value,
    default: tuple = (-255, "", ""),
    *,
    bound_unpack: bool = False,
) -> tuple:
    """Extract an exact 3-tuple ``(rc, out, err)`` from a runner result."""
    if type(value) is tuple:
        items = value
    elif bound_unpack:
        if not safe_isinstance(value, (tuple, list)):
            return default
        try:
            items = tuple(value)
        except CONTROL_FLOW:
            raise
        except BaseException:
            return default
    else:
        items = None
        if safe_isinstance(value, tuple):
            try:
                items = tuple(tuple.__iter__(value))
            except CONTROL_FLOW:
                raise
            except BaseException:
                items = None
        if items is None and safe_isinstance(value, list):
            try:
                items = tuple(list.__getitem__(value, slice(None)))
            except CONTROL_FLOW:
                raise
            except BaseException:
                return default
        if items is None:
            return default
    return items if len(items) == 3 else default


def safe_sh_call(
    runner,
    argv,
    timeout: float,
    *,
    default: tuple = (-255, "", ""),
    coerce_rc: bool = False,
    strict_rc: bool = False,
    error_rc: int | None = None,
    bound_unpack: bool = False,
) -> tuple:
    """Run *runner(argv, timeout=timeout)* and return a shaped 3-tuple."""
    try:
        answer = runner(argv, timeout=timeout)
    except CONTROL_FLOW:
        raise
    except BaseException as exc:
        if error_rc is not None:
            return error_rc, "", as_text(exc)
        return default
    rc, out, err = sh_triple(answer, default=default, bound_unpack=bound_unpack)
    if coerce_rc:
        rc = rc_int(rc, strict=strict_rc)
    return rc, out, err


def plain_dict(
    value,
    *,
    copy_exact: bool = False,
    empty_on_invalid: bool = False,
    mode: str = "base",
) -> dict | None:
    """Return *value* as a plain ``dict``, copying subclasses according to *mode*."""
    if type(value) is dict:
        return dict(value) if copy_exact else value
    if not safe_isinstance(value, dict):
        return {} if empty_on_invalid else None
    try:
        if mode == "bound":
            return dict(value.items())
        if mode == "copy":
            return dict(value)
        return dict(dict.items(value))
    except CONTROL_FLOW:
        raise
    except BaseException:
        return {} if empty_on_invalid else None


def _renderable_exact_int(num: int) -> int | None:
    if -RENDERABLE_INT < num < RENDERABLE_INT:
        return num
    try:
        str(num)
        return num
    except ValueError:
        return None


def _unknown_fallback(
    value,
    unknown: str,
    str_cap: int | None = None,
    *,
    recursion_as_none: bool = False,
):
    if unknown == "none":
        return None
    if unknown == "text_or_none":
        text = _clean_fallback_text(value, recursion_as_none=recursion_as_none)
        return _cap_str(text, str_cap) if text is not None else None
    text = _clean_fallback_text(value, recursion_as_none=recursion_as_none)
    return _cap_str("" if text is None else text, str_cap)


def _cap_str(text: str, str_cap: int | None) -> str:
    if str_cap is not None and len(text) > str_cap:
        return text[:str_cap] + " …[truncated]"
    return text


def jsonable(
    value,
    depth: int = 0,
    *,
    max_depth: int = 32,
    unknown: str = "text",
    containers: bool = True,
    str_cap: int | None = None,
    use_isoformat: bool = True,
    iso_fallback: bool = True,
    bool_coerce: bool = False,
    recursion_as_none: bool = False,
    str_liar_as_text: bool = False,
    base_iter: bool = True,
    dict_mode: str = "base",
    impostor: str = "empty",
    drop_liar_keys: bool = False,
    allow_default_repr_keys: bool = False,
):
    """Coerce *value* into JSON-safe native primitives for Starlette ``allow_nan=False``."""
    if depth > max_depth:
        return None
    kind = type(value)
    if kind is str:
        text = value if value.isascii() else str.encode(value, "utf-8", "replace").decode("utf-8")
        return _cap_str(text, str_cap)
    if kind is int:
        return _renderable_exact_int(value)
    if kind is float:
        return value if math.isfinite(value) else None
    if kind is bool or value is None:
        return value

    def _coerce_key(k):
        if type(k) is str:
            return k if k.isascii() else str.encode(k, "utf-8", "replace").decode("utf-8")
        return key_text(k, drop_liars=drop_liar_keys, allow_default_repr=allow_default_repr_keys)

    def _walk(node, d: int):
        if d > max_depth:
            return None
        node_kind = type(node)
        if node_kind is str:
            text = node if node.isascii() else str.encode(node, "utf-8", "replace").decode("utf-8")
            return _cap_str(text, str_cap)
        if node_kind is int:
            return _renderable_exact_int(node)
        if node_kind is float:
            return node if math.isfinite(node) else None
        if node_kind is bool or node is None:
            return node

        next_d = d + 1
        if node_kind is dict:
            if not containers:
                return None
            out = {}
            for k, v in list(node.items()):
                key = _coerce_key(k)
                if key is None:
                    continue
                out[_cap_str(key, str_cap)] = _walk(v, next_d)
            return out
        if node_kind is list or node_kind is tuple:
            if not containers:
                return None
            rows = node.copy() if node_kind is list else node
            return [_walk(v, next_d) for v in rows]

        if bool_coerce and safe_isinstance(node, bool):
            try:
                return bool(node)
            except CONTROL_FLOW:
                raise
            except BaseException:
                return None

        if safe_isinstance(node, int):
            num = None
            try:
                num = int.__index__(node)
            except CONTROL_FLOW:
                raise
            except BaseException:
                num = None
            if num is not None:
                return _renderable_exact_int(num)
            if not safe_real(node, (float, str, bytes, bytearray, *_JSON_CONTAINER_TYPES)):
                return None

        if safe_isinstance(node, float):
            num = None
            try:
                num = float.__float__(node)
            except CONTROL_FLOW:
                raise
            except BaseException:
                num = None
            if num is not None:
                return num if math.isfinite(num) else None
            if not safe_real(node, (str, bytes, bytearray, *_JSON_CONTAINER_TYPES)):
                return None

        if safe_isinstance(node, str):
            text = str_text(node)
            if text is not None:
                return _cap_str(text, str_cap)
            if not safe_real(node, (_BYTES_BASES[0], _BYTES_BASES[1], *_JSON_CONTAINER_TYPES)):
                if str_liar_as_text:
                    return _cap_str(as_text(node), str_cap)
                if impostor == "none":
                    return None
                return _unknown_fallback(
                    node,
                    unknown,
                    str_cap,
                    recursion_as_none=recursion_as_none,
                )

        if safe_isinstance(node, _BYTES_BASES):
            decoded = decode_bytes_or_none(node)
            if decoded is not None:
                return _cap_str(decoded, str_cap)
            if not safe_real(node, _JSON_CONTAINER_TYPES):
                if impostor == "none" or unknown == "none":
                    return None
                if impostor == "text":
                    return _unknown_fallback(
                        node,
                        unknown,
                        str_cap,
                        recursion_as_none=recursion_as_none,
                    )
                return ""

        if safe_isinstance(node, dict):
            if not containers:
                return None
            try:
                if dict_mode == "copy":
                    items = list(dict.items(dict(node)))
                elif dict_mode == "bound":
                    items = list(node.items())
                    for entry in items:
                        _, _ = entry
                elif dict_mode == "bound_per_pair":
                    items = list(node.items())
                else:
                    items = list(dict.items(node))
            except CONTROL_FLOW:
                raise
            except BaseException:
                if not safe_real(node, _JSON_SEQ_BASES):
                    if impostor == "text" and not safe_real(node, dict):
                        return _unknown_fallback(
                            node,
                            unknown,
                            str_cap,
                            recursion_as_none=recursion_as_none,
                        )
                    return None
                items = None
            if items is not None:
                out = {}
                for entry in items:
                    try:
                        k, v = entry
                        key = _coerce_key(k)
                        if key is None:
                            continue
                        out[_cap_str(key, str_cap)] = _walk(v, next_d)
                    except CONTROL_FLOW:
                        raise
                    except BaseException:
                        continue
                return out

        if safe_isinstance(node, _JSON_SEQ_BASES):
            if not containers:
                return None
            if not base_iter:
                try:
                    rows = list(node)
                except CONTROL_FLOW:
                    raise
                except BaseException:
                    if impostor == "text" and not safe_real(node, _JSON_SEQ_BASES):
                        return _unknown_fallback(
                            node,
                            unknown,
                            str_cap,
                            recursion_as_none=recursion_as_none,
                        )
                    return None
                return [_walk(v, next_d) for v in rows]
            for base in _JSON_SEQ_BASES:
                try:
                    rows = list(base.__iter__(node))
                except CONTROL_FLOW:
                    raise
                except BaseException:
                    continue
                return [_walk(v, next_d) for v in rows]
            if impostor == "text" and not safe_real(node, _JSON_SEQ_BASES):
                return _unknown_fallback(
                    node,
                    unknown,
                    str_cap,
                    recursion_as_none=recursion_as_none,
                )
            return None

        if use_isoformat:
            try:
                iso = getattr(node, "isoformat", None)
            except CONTROL_FLOW:
                raise
            except BaseException:
                iso = None
            if callable(iso):
                try:
                    stamped = iso()
                except CONTROL_FLOW:
                    raise
                except BaseException:
                    if not iso_fallback:
                        return None
                    stamped = _ISO_FALLTHROUGH  # fall through to _unknown_fallback
                if stamped is not _ISO_FALLTHROUGH:
                    if stamped is node:
                        return None
                    return _walk(stamped, next_d)

        return _unknown_fallback(
            node,
            unknown,
            str_cap,
            recursion_as_none=recursion_as_none,
        )

    return _walk(value, depth)
