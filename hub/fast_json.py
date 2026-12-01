"""Skip FastAPI's ``jsonable_encoder`` walk for responses that need none.

Most routes return a dict the panel built itself and already sanitised: only
``dict`` / ``list`` / ``str`` / ``int`` / ``float`` / ``bool`` / ``None``.  For
such a tree ``jsonable_encoder`` rebuilds an equal copy node by node (about
2.5 us a node; a 20 KB /api/status body is 2500 nodes).  Any other value --
a subclass, tuple, set, bytes, datetime, Enum, model, a key that is not an
exact ``str``, a ``_sa*`` key (which the encoder drops) or a tree deeper than
:data:`_MAX_DEPTH` -- takes the original encoder untouched, so every answer
is the one it always gave.
"""
from __future__ import annotations

from fastapi import routing as _routing
from fastapi.encoders import jsonable_encoder as _original

_MAX_DEPTH = 40


def _plain(obj, depth: int) -> bool:
    kind = type(obj)
    if kind is dict:
        if depth > _MAX_DEPTH:
            return False
        depth += 1
        for key, value in obj.items():
            if type(key) is not str or key.startswith("_sa"):
                return False
            vk = type(value)
            if vk is str or vk is int or vk is float or vk is bool or value is None:
                continue
            if not _plain(value, depth):
                return False
        return True
    if kind is list:
        if depth > _MAX_DEPTH:
            return False
        depth += 1
        for value in obj:
            vk = type(value)
            if vk is str or vk is int or vk is float or vk is bool or value is None:
                continue
            if not _plain(value, depth):
                return False
        return True
    return kind is str or kind is int or kind is float or kind is bool or obj is None


def is_plain_json(obj) -> bool:
    """True when the encoder would return an equal copy of *obj*."""
    return _plain(obj, 0)


def jsonable_encoder(obj, *args, **kwargs):
    if not args and not kwargs and _plain(obj, 0):
        return obj
    return _original(obj, *args, **kwargs)


def install() -> None:
    """Point FastAPI's response serialiser at the shortcut (idempotent)."""
    if getattr(_routing, "jsonable_encoder", None) is _original:
        _routing.jsonable_encoder = jsonable_encoder
