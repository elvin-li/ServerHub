"""Dictionary key for the English ``message`` of a soft-fail / result dict.

Some routes answer ``{"ok": false, "message": "No Wi-Fi adapter found"}`` instead
of raising a coded error.  The message stays (an older SPA, scripts and the audit
trail read it); this module returns the fields to add beside it, so the current
SPA can show ``t(message_key, params)`` and fall back to the English text:

    {**result, **message_keys("no_wifi")}
    -> {"message_key": "netmsg.no_wifi"}

``params`` is only present when the text has placeholders.  Text a tool printed
(networksetup, ifconfig, an exception) has nothing to translate and gets no key.
The helper shares its value rendering with :mod:`hub.health_i18n`.
"""
from __future__ import annotations

from hub.health_i18n import _param

#: Namespace of these keys in the SPA dictionaries.
PREFIX = "netmsg."
#: Namespace of :func:`text_keys` (messages and details of other pages).
TEXT_PREFIX = "bemsg."


def message_keys(key: str, **params) -> dict:
    out = {"message_key": PREFIX + key}
    if params:
        out["params"] = {str(k): _param(v) for k, v in params.items()}
    return out


def text_keys(key: str, *, field: str = "message", **params) -> dict:
    """Key fields for the English *field* (``message``, ``detail``) of a row.

    ``text_keys("port_up", field="detail", port=8125)`` ->
    ``{"detail_key": "bemsg.port_up", "params": {"port": "8125"}}``.  Same
    contract as :func:`message_keys`; only the field and the dictionary group
    (``bemsg``) differ.
    """
    out = {f"{field}_key": TEXT_PREFIX + key}
    if params:
        out["params"] = {str(k): _param(v) for k, v in params.items()}
    return out
