#!/bin/bash
# Repair the machine-side WireGuard state this host was found in.
#
# Five separate faults, each of which alone is enough to make the tunnel useless:
#
#  1. /etc/pf.conf had the NAT anchor wired in twice, the second copy appended
#     after Apple's filter anchors.  pf enforces an order on rule classes, so
#     `pfctl -f /etc/pf.conf` failed outright -- not just "NAT missing" but every
#     pf rule on the machine unloadable.  The panel meanwhile reported NAT as
#     installed, because the anchor file and the reference were both present.
#  2. The sudoers policy pinned `wg show wg0 dump`, an invocation that cannot
#     succeed on macOS: the tunnel runs as a kernel-assigned utun and `wg` has to
#     be given that name.  Hence "not running" beside a live tunnel, and a
#     `wg syncconf` that failed on every peer change.
#  3. /Library/LaunchDaemons/com.wireguard.wg0.plist ran `wg-quick up` under
#     KeepAlive.  `wg-quick up` exits as soon as the interface is configured, so
#     launchd restarted it forever; /var/log/wireguard-wg0.log is a wall of
#     "`wg0' already exists as `utun8'".
#  4. A leftover /var/run/wireguard/wg0.name from a teardown that was killed
#     part-way leaves the interface permanently unstartable.
#
#  5. The panel's own WireGuard settings (public endpoint, LAN CIDR, egress
#     interface) live in services.yaml and were lost when that file was reset to
#     defaults.  Without the endpoint, every client config the panel generates
#     carries a placeholder instead of an address to dial.
#
# Everything here is idempotent and every replaced file is backed up first.
# Rendering is delegated to hub/wireguard_net_svc.py so this script and the panel
# cannot disagree about what a correct pf.conf or plist looks like.
#
# Usage:
#     deploy/repair-wireguard.sh                      # repair, keep endpoint
#     deploy/repair-wireguard.sh --endpoint vpn.foo   # repair and set endpoint
#     deploy/repair-wireguard.sh --lan 192.168.1.0/24
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
PY="$ROOT/.venv/bin/python"
STAMP="$(date +%Y%m%d-%H%M%S)"

ENDPOINT=""
LAN=""
while [ $# -gt 0 ]; do
  case "$1" in
    --endpoint) shift; ENDPOINT="${1:?--endpoint needs a value}" ;;
    --lan) shift; LAN="${1:?--lan needs a value}" ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

[ -x "$PY" ] || { echo "no interpreter at $PY" >&2; exit 1; }

say() { printf '\n\033[1m== %s\033[0m\n' "$1"; }

# The UDP port wg0 was configured to listen on, read from its conf (empty when
# the file is unreadable or has no ListenPort).  The verification step used to
# grep for a hard-coded 51821, so any other port printed an empty "listening"
# line next to a perfectly healthy tunnel.
conf_listen_port() {
  [ -r "$1" ] || return 0
  awk -F= '{ k = $1; gsub(/[ \t\r]/, "", k)
            if (tolower(k) == "listenport") { v = $2; gsub(/[ \t\r]/, "", v); print v; exit } }' "$1"
}

# True for a decimal UDP port number (1-65535, no sign or leading junk).
valid_port() {
  case "$1" in ''|*[!0-9]*) return 1 ;; esac
  [ "${#1}" -le 5 ] && [ "$((10#$1))" -ge 1 ] && [ "$((10#$1))" -le 65535 ]
}

# "<proto> <local address>" for every UDP socket bound to port $1.
udp_listeners() {
  netstat -an -p udp | awk -v port="$1" '{ n = split($4, a, "."); if (a[n] == port) print $1 " " $4 }'
}

# ── 0. panel settings ────────────────────────────────────────────────────────
# wg0.conf is the one source of truth that survived, so the port, MTU and DNS are
# read back from it rather than guessed.  Idempotent: re-run this after anything
# resets services.yaml.
say "0/5  panel settings"
cd "$ROOT"
SERVERHUB_WG_ENDPOINT="$ENDPOINT" SERVERHUB_WG_LAN="$LAN" "$PY" - <<'PYEOF'
import os, sys
sys.path.insert(0, ".")
from hub import wireguard_svc as w

iface = w.read_conf()["interface"]
current = w.settings()
patch = {
    "listen_port": int(iface.get("ListenPort") or current["listen_port"]),
    "mtu": int(iface.get("MTU") or current["mtu"]),
    "dns": str(iface.get("DNS") or current["dns"]),
}
endpoint = (os.environ.get("SERVERHUB_WG_ENDPOINT") or "").strip() or current["endpoint"]
lan = (os.environ.get("SERVERHUB_WG_LAN") or "").strip() or current["lan_cidr"]
if endpoint:
    patch["endpoint"] = endpoint
if lan:
    patch["lan_cidr"] = lan
if not current["wan_interface"]:
    from hub import wireguard_net_svc as n
    egress = n._default_wan_interface()
    if egress:
        patch["wan_interface"] = egress
w.save_settings(patch)

s = w.settings()
for key in ("listen_port", "mtu", "dns", "endpoint", "lan_cidr", "wan_interface"):
    print(f"    {key:<15} {s[key] or '(unset)'}")
if not s["endpoint"]:
    print("    WARNING: no public endpoint set -- generated client configs will")
    print("             carry a placeholder and cannot connect.  Re-run with")
    print("             --endpoint <host you dial from outside>.")
PYEOF

# ── 1. sudoers ───────────────────────────────────────────────────────────────
# Refuse to install a policy that pins a `wg` the running code does not call, or
# one that is not on disk.  sudo matches the whole argv, so a rule naming a
# different (or absent) binary does not merely fail to help: `sudo -n` is refused,
# every status poll falls back to asking for a password, and the page returns to
# reporting "not running" against a live tunnel -- which is the exact fault this
# script exists to have fixed.  Cheaper to catch here than to debug there.
say "1/5  sudoers policy"
"$PY" - "$HERE/sudoers.d/serverhub" <<'PYEOF'
import pathlib
import re
import shutil
import sys

sys.path.insert(0, ".")
from hub import wireguard_svc as w
from hub.paths import PINNED_BIN_DIR

template = pathlib.Path(sys.argv[1]).read_text()
granted = sorted({
    match.group(1)
    for match in re.finditer(r"^\s+(\S+)/wg (?:show|syncconf) ", template, re.M)
})
if not granted:
    sys.exit("the template grants no `wg` read at all; the page cannot work")

# The root-owned copy the template names is created by install-sudoers.sh, which
# runs right after this check.  On a host where it was never installed (first
# repair, or an Intel Mac whose Homebrew prefix is /usr/local) the code still
# resolves `wg` to the Homebrew path, so insisting on the pinned copy HERE would
# refuse exactly the host that needs the install.  What has to hold is that the
# installer will find a `wg` to pin.
pinned_dir = str(PINNED_BIN_DIR)
source = shutil.which("wg") or next(
    (c for c in ("/opt/homebrew/bin/wg", "/usr/local/bin/wg") if pathlib.Path(c).exists()),
    "",
)
resolved = str(pathlib.Path(w.WG).parent)
print(f"    代码调用   {w.WG}")
for directory in granted:
    binary = pathlib.Path(directory) / "wg"
    print(f"    模板授权   {binary}  {'(存在)' if binary.exists() else '(不存在)'}")

will_pin = pinned_dir in granted and bool(source)
if resolved not in granted and not will_pin:
    sys.exit(
        f"REFUSING: the template grants {granted} but hub/wireguard_svc.py calls "
        f"{w.WG}. sudo matches the full argv, so installing this would make every "
        "status read fall back to a password prompt and the page would report "
        '"not running" against a live tunnel.'
    )
missing = [
    d for d in granted
    if not (pathlib.Path(d) / "wg").exists() and not (d == pinned_dir and source)
]
if missing:
    sys.exit(f"REFUSING: granted `wg` does not exist in {missing} (and there is no `wg` to pin)")
if resolved not in granted:
    print(f"    ok  {source} will be pinned into {pinned_dir} by install-sudoers.sh")
else:
    print("    ok  授权的二进制与代码调用一致且存在")
PYEOF
"$HERE/install-sudoers.sh"

# ── 2. /etc/pf.conf ──────────────────────────────────────────────────────────
say "2/5  /etc/pf.conf"
STAGED_CONF="$(mktemp "${TMPDIR:-/tmp}/serverhub-pf-conf.XXXXXXXX")"
STAGED_ANCHOR="$(mktemp "${TMPDIR:-/tmp}/serverhub-pf-anchor.XXXXXXXX")"
trap 'rm -f "$STAGED_CONF" "$STAGED_ANCHOR"' EXIT

cd "$ROOT"
"$PY" - "$STAGED_CONF" "$STAGED_ANCHOR" <<'PYEOF'
import pathlib, sys
sys.path.insert(0, ".")
from hub import wireguard_net_svc as n

out_conf, out_anchor = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
egress = n.wan_interface()
if not egress:
    sys.exit("could not determine the NAT egress interface")
subnet = n.wireguard_svc.settings()["subnet"]
out_anchor.write_text(n.render_anchor(subnet, egress))

current = pathlib.Path("/etc/pf.conf").read_text(errors="replace")
desired = n.render_pf_conf(current)
check = n._validate_pf_conf(desired, out_anchor)
if not check["ok"]:
    sys.exit(f"generated pf.conf is invalid, refusing to install: {check['message']}")
out_conf.write_text(desired)
print(f"    egress {egress}, subnet {subnet}")
print("    generated pf.conf passes `pfctl -n -f`")
PYEOF

if diff -q "$STAGED_CONF" /etc/pf.conf >/dev/null 2>&1; then
  echo "    already correct, left alone"
else
  sudo cp -p /etc/pf.conf "/etc/pf.conf.serverhub-$STAMP.bak"
  sudo install -m 0644 -o root -g wheel "$STAGED_CONF" /etc/pf.conf
  echo "    rewritten (backup: /etc/pf.conf.serverhub-$STAMP.bak)"
fi
sudo mkdir -p /etc/pf.anchors
sudo install -m 0644 -o root -g wheel "$STAGED_ANCHOR" /etc/pf.anchors/serverhub-wireguard
sudo /sbin/pfctl -f /etc/pf.conf
# -E enables pf and bumps its reference count, so this does not fight another
# tool that also wants pf on.
sudo /sbin/pfctl -E 2>&1 | tail -2

# ── 3. LaunchDaemon ──────────────────────────────────────────────────────────
say "3/5  boot LaunchDaemon"
STAGED_PLIST="$(mktemp "${TMPDIR:-/tmp}/serverhub-wg-plist.XXXXXXXX")"
trap 'rm -f "$STAGED_CONF" "$STAGED_ANCHOR" "$STAGED_PLIST"' EXIT
"$PY" - "$STAGED_PLIST" <<'PYEOF'
import pathlib, sys
sys.path.insert(0, ".")
from hub import wireguard_net_svc as n
pathlib.Path(sys.argv[1]).write_text(n._daemon_plist_body())
print("    generated RunAtLoad + KeepAlive job (sleep wrapper prevents respawn loop)")
PYEOF
TARGET=/Library/LaunchDaemons/com.wireguard.wg0.plist
if [ -f "$TARGET" ]; then
  sudo cp -p "$TARGET" "$TARGET.serverhub-$STAMP.bak"
  sudo launchctl bootout system/com.wireguard.wg0 2>/dev/null || true
fi
sudo install -m 0644 -o root -g wheel "$STAGED_PLIST" "$TARGET"
echo "    installed $TARGET"

# ── 4. restart the tunnel ────────────────────────────────────────────────────
say "4/5  tunnel"
# Homebrew's prefix is /opt/homebrew on Apple silicon and /usr/local on Intel
# (install.sh and hub/wireguard_svc.py probe both).
# SERVERHUB_BREW_PREFIX pins the prefix (the behaviour tests point it at a scratch
# directory); unset, probe the two real ones.
if [ -n "${SERVERHUB_BREW_PREFIX:-}" ]; then
  BREW_PREFIX="$SERVERHUB_BREW_PREFIX"
else
  BREW_PREFIX=/opt/homebrew
  [ -x "$BREW_PREFIX/bin/wg-quick" ] || BREW_PREFIX=/usr/local
fi
CONF="$BREW_PREFIX/etc/wireguard/wg0.conf"
sudo "$BREW_PREFIX/bin/bash" "$BREW_PREFIX/bin/wg-quick" down "$CONF" 2>&1 | tail -2 || true
# wg-quick does not clean up after a teardown that was interrupted, and the
# leftover record makes every subsequent `up` abort with "already exists".
sudo rm -f /var/run/wireguard/wg0.name
sudo "$BREW_PREFIX/bin/bash" "$BREW_PREFIX/bin/wg-quick" up "$CONF" 2>&1 | tail -3

# ── 5. verify ────────────────────────────────────────────────────────────────
say "5/5  verification"
# Through sudo like every other wg read here (the interface sockets are root's),
# and tolerant: under `set -e` + pipefail a refused `wg show` ended the script
# silently right before the verification it exists to print.
DEV="$(sudo "$BREW_PREFIX/bin/wg" show interfaces 2>/dev/null | tr ' ' '\n' | tail -n 1 || true)"
echo "    device                : ${DEV:-none}"
echo "    ip forwarding         : $(sysctl -n net.inet.ip.forwarding)"
printf '    pf                    : '; { sudo /sbin/pfctl -s info 2>/dev/null | head -n 1; } || true
printf '    NAT rule loaded       : '
{ sudo /sbin/pfctl -a serverhub-wireguard -s nat 2>/dev/null | head -n 1; } || echo "(none)"
LISTEN_PORT="$(conf_listen_port "$CONF")"
if ! valid_port "$LISTEN_PORT"; then
  LISTEN_PORT="$(sudo "$BREW_PREFIX/bin/wg" show "$DEV" listen-port 2>/dev/null || true)"
fi
if valid_port "$LISTEN_PORT"; then
  echo "    listening (udp $LISTEN_PORT) : $(udp_listeners "$LISTEN_PORT" | tr '\n' ' ')"
else
  echo "    listening             : (listen port unknown: no ListenPort in $CONF)"
fi
echo
echo "    peers (handshake = a client actually reached this server):"
# A failed read must not skip the closing line (set -e + pipefail).
sudo "$BREW_PREFIX/bin/wg" show "$DEV" 2>/dev/null | sed 's/^/      /' || true
echo
echo "done."
