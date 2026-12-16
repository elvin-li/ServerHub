#!/usr/bin/env bash
#
# ServerHub installer (macOS, pure Rust + SwiftUI).
#
# Installs into whatever directory this script lives in. Safe to re-run: it
# upgrades an existing install in place and never overwrites services.yaml.
#
#   ./install.sh                 install / upgrade
#   ./install.sh --no-menubar    panel only, skip ServerHub.app build
#   ./install.sh --port 9000     serve on a different port
#
set -euo pipefail

BASE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT=8086
WITH_MENUBAR=1

LABEL_PANEL="local.serverhub.panel"
LABEL_WATCHDOG="local.serverhub.watchdog"
AGENTS="$HOME/Library/LaunchAgents"
LOGS="$HOME/Library/Logs"
BIN="$BASE/rust/target/release/serverhub-rs"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --no-menubar|--no-app) WITH_MENUBAR=0; shift ;;
    --port) PORT="${2:?--port needs a value}"; shift 2 ;;
    -h|--help) sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

say()  { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m warn\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31merror\033[0m %s\n' "$*" >&2; exit 1; }

if ! [[ "$PORT" =~ ^[0-9]+$ ]] || ((10#$PORT < 1 || 10#$PORT > 65535)); then
  die "--port must be an integer between 1 and 65535"
fi
PORT=$((10#$PORT))

xml_escape() {
  printf '%s' "$1" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g'
}
sed_replacement_escape() {
  printf '%s' "$1" | sed -e 's/[\\|&]/\\&/g'
}

STATIC_DIR="$BASE/static"
STATIC_NEXT="$BASE/static.next"
STATIC_PREV="$BASE/static.prev"
STATIC_PENDING="$BASE/.static-deploy-pending"
web_deployed=0
web_had_previous=0

validate_web_bundle() {
  local directory="$1" js_asset css_asset
  [[ -f "$directory/index.html" && -s "$directory/sw.js" && -d "$directory/assets" ]] || return 1
  js_asset="$(find "$directory/assets" -type f -name '*.js' -print -quit 2>/dev/null)"
  css_asset="$(find "$directory/assets" -type f -name '*.css' -print -quit 2>/dev/null)"
  [[ -n "$js_asset" && -n "$css_asset" ]] || return 1
  ! grep -Fq '__SERVERHUB_CACHE_FINGERPRINT__' "$directory/sw.js" || return 1
  grep -Eq "const CACHE_NAME = 'serverhub-[[:xdigit:]]{16}'" "$directory/sw.js"
}

TMP_PLIST=""
PF_STAGED=""

finish_install() {
  local status=$?
  set +e
  if [[ "$status" -ne 0 && "$web_deployed" == "1" ]]; then
    if [[ "$web_had_previous" == "1" ]] && validate_web_bundle "$STATIC_PREV"; then
      warn "Install failed after publishing the web UI; restoring static.prev."
      rm -rf "$STATIC_DIR"
      mv "$STATIC_PREV" "$STATIC_DIR" || warn "Could not restore static.prev automatically."
    else
      warn "Install failed after the first web publish; no static.prev is available."
    fi
    rm -f "$STATIC_PENDING"
  fi
  rm -rf "$STATIC_NEXT"
  [[ -n "$TMP_PLIST" ]] && rm -f "$TMP_PLIST"
  [[ -n "$PF_STAGED" ]] && rm -f "$PF_STAGED"
  trap - EXIT
  exit "$status"
}
trap finish_install EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# ── preflight ────────────────────────────────────────────────────────────────
[[ "$(uname -s)" == "Darwin" ]] || die "ServerHub targets macOS (found $(uname -s))."

# Reuse whichever panel label is already active on this Mac so we upgrade in
# place instead of spawning a second KeepAlive daemon on the same port.
ACTIVE_LABEL="$LABEL_PANEL"
for candidate in com.elvin.serverhub local.serverhub local.serverhub.panel; do
  if [[ -f "$AGENTS/$candidate.plist" ]] || launchctl print "gui/$(id -u)/$candidate" >/dev/null 2>&1; then
    ACTIVE_LABEL="$candidate"
    break
  fi
done

if lsof -nP -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1; then
  if ! launchctl print "gui/$(id -u)/$ACTIVE_LABEL" >/dev/null 2>&1; then
    die "port $PORT is already in use by another process. Re-run with --port <n>."
  fi
fi

say "Installing ServerHub (Rust) from $BASE (label $ACTIVE_LABEL, port $PORT)"

# ── build Rust backend ───────────────────────────────────────────────────────
export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
if command -v cargo >/dev/null 2>&1; then
  say "Building serverhub-rs (release)"
  cargo build --release --manifest-path "$BASE/rust/Cargo.toml"
elif [[ ! -x "$BIN" ]]; then
  die "cargo not found and prebuilt $BIN is missing. Install Rust via https://rustup.rs first."
fi
[[ -x "$BIN" ]] || die "serverhub-rs binary missing after build: $BIN"
xattr -c "$BIN" 2>/dev/null || true
codesign --force --sign - "$BIN" 2>/dev/null || true

# ── frontend ─────────────────────────────────────────────────────────────────
if [[ -e "$STATIC_PENDING" ]]; then
  warn "Recovering an interrupted web UI deployment."
  if validate_web_bundle "$STATIC_PREV"; then
    rm -rf "$STATIC_DIR"
    mv "$STATIC_PREV" "$STATIC_DIR"
  elif ! validate_web_bundle "$STATIC_DIR" && validate_web_bundle "$STATIC_NEXT"; then
    rm -rf "$STATIC_DIR"
    mv "$STATIC_NEXT" "$STATIC_DIR"
  fi
  rm -f "$STATIC_PENDING"
fi
if ! validate_web_bundle "$STATIC_DIR" && validate_web_bundle "$STATIC_PREV"; then
  warn "Restoring the last known-good web UI from static.prev."
  rm -rf "$STATIC_DIR"
  mv "$STATIC_PREV" "$STATIC_DIR"
fi
rm -rf "$STATIC_NEXT"

if [[ -d "$BASE/web" ]]; then
  rebuild_web=0
  if ! validate_web_bundle "$STATIC_DIR"; then
    rebuild_web=1
  elif find "$BASE/web/src" "$BASE/web/public" \
      "$BASE/web/package.json" "$BASE/web/package-lock.json" \
      "$BASE/web/vite.config.js" \
      -type f -newer "$STATIC_DIR/index.html" -print -quit 2>/dev/null \
      | grep -q .; then
    rebuild_web=1
  fi

  if [[ "$rebuild_web" == "1" ]] && command -v npm >/dev/null 2>&1; then
    say "Building web UI in static.next"
    (
      cd "$BASE/web"
      npm ci --silent
      SERVERHUB_WEB_OUT_DIR="$STATIC_NEXT" npm run build --silent
    )
    validate_web_bundle "$STATIC_NEXT" \
      || die "web build is incomplete (need index.html, sw.js, and JS/CSS assets)."
    web_had_previous=0
    validate_web_bundle "$STATIC_DIR" && web_had_previous=1
    rm -rf "$STATIC_PREV"
    : > "$STATIC_PENDING"
    web_deployed=1
    [[ -e "$STATIC_DIR" || -L "$STATIC_DIR" ]] && mv "$STATIC_DIR" "$STATIC_PREV"
    mv "$STATIC_NEXT" "$STATIC_DIR"
  elif ! validate_web_bundle "$STATIC_DIR"; then
    die "web bundle static/ is missing or invalid and npm is not installed."
  fi
fi

# ── config & secrets ─────────────────────────────────────────────────────────
mkdir -p "$BASE/data" "$LOGS"
xattr -d com.apple.provenance "$BASE/data" 2>/dev/null || true
chmod 700 "$BASE/data" 2>/dev/null || true

if [[ ! -s "$BASE/data/.local-client-token" ]]; then
  (
    umask 077
    openssl rand -hex 32 > "$BASE/data/.local-client-token"
  )
fi
chmod 600 "$BASE/data/.local-client-token"

if [[ ! -s "$BASE/data/.setup-token" ]] && ! grep -q 'password_hash:' "$BASE/services.yaml" 2>/dev/null; then
  (
    umask 077
    openssl rand -hex 32 > "$BASE/data/.setup-token"
  )
fi
[[ ! -e "$BASE/data/.setup-token" ]] || chmod 600 "$BASE/data/.setup-token"

if [[ -f "$BASE/services.yaml" ]]; then
  say "Keeping existing services.yaml"
else
  say "Creating services.yaml from services.yaml.example"
  install -m 600 "$BASE/services.yaml.example" "$BASE/services.yaml"
fi

# ── launch agents ────────────────────────────────────────────────────────────
mkdir -p "$AGENTS"

write_panel_plist() {
  local label="$1" x_bin x_base x_logs
  x_bin="$(xml_escape "$BIN")"
  x_base="$(xml_escape "$BASE")"
  x_logs="$(xml_escape "$LOGS")"
  cat > "$AGENTS/$label.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key><string>$label</string>
	<key>ProgramArguments</key>
	<array>
		<string>$x_bin</string>
	</array>
	<key>WorkingDirectory</key><string>$x_base</string>
	<key>EnvironmentVariables</key>
	<dict>
		<key>PATH</key><string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
		<key>SERVERHUB_PORT</key><string>$PORT</string>
		<key>SERVERHUB_HOST</key><string>127.0.0.1</string>
		<key>SERVERHUB_RUNTIME_DIR</key><string>$x_base</string>
		<key>SERVERHUB_STATE_DIR</key><string>$x_base</string>
	</dict>
	<key>RunAtLoad</key><true/>
	<key>KeepAlive</key><true/>
	<key>ProcessType</key><string>Interactive</string>
	<key>StandardOutPath</key><string>$x_logs/serverhub.out.log</string>
	<key>StandardErrorPath</key><string>$x_logs/serverhub.err.log</string>
</dict>
</plist>
PLIST
}

reload_agent() {
  local label="$1" uid domain target out rc=0
  uid="$(id -u)"
  domain="gui/$uid"
  target="$domain/$label"
  launchctl bootout "$target" 2>/dev/null || true
  sleep 1
  launchctl enable "$target" 2>/dev/null || true
  out="$(launchctl bootstrap "$domain" "$AGENTS/$label.plist" 2>&1)" || rc=$?
  if [[ "$rc" -ne 0 ]] && ! launchctl print "$target" >/dev/null 2>&1; then
    warn "launchctl bootstrap $label failed (exit $rc): ${out:-no output}"
    die "could not load launch agent $label — it will not start at login."
  fi
}

say "Installing launch agent: $ACTIVE_LABEL"
write_panel_plist "$ACTIVE_LABEL"
reload_agent "$ACTIVE_LABEL"

say "Installing launch agent: $LABEL_WATCHDOG"
sed -e "s|__WATCHDOG__|$(sed_replacement_escape "$(xml_escape "$BASE/deploy/panel-watchdog.sh")")|" \
    -e "s|__LOG__|$(sed_replacement_escape "$(xml_escape "$LOGS/serverhub-watchdog.err.log")")|" \
    -e "s|__PORT__|$PORT|" \
    "$BASE/deploy/local.serverhub.watchdog.plist" > "$AGENTS/$LABEL_WATCHDOG.plist"
chmod +x "$BASE/deploy/panel-watchdog.sh" 2>/dev/null || true
reload_agent "$LABEL_WATCHDOG"

if [[ "$WITH_MENUBAR" == "1" ]] && [[ -x "$BASE/macos/build_app.sh" ]] && command -v swiftc >/dev/null 2>&1; then
  say "Building native macOS ServerHub.app"
  APP_DST="/Applications/ServerHub.app"
  [[ -w /Applications ]] || APP_DST="$HOME/Applications/ServerHub.app"
  "$BASE/macos/build_app.sh" "$APP_DST"
fi

# ── WireGuard system integration ────────────────────────────────────────────
if command -v wg-quick >/dev/null 2>&1; then
  say "Setting up WireGuard system integration"
  WG_LABEL="com.wireguard.wg0"
  WG_PLIST_DST="/Library/LaunchDaemons/$WG_LABEL.plist"
  WG_CONF=""
  for candidate in /opt/homebrew/etc/wireguard/wg0.conf /usr/local/etc/wireguard/wg0.conf; do
    [[ -f "$candidate" ]] || continue
    WG_CONF="$candidate"
    break
  done
  WG_BASH="/bin/bash"
  for candidate in /opt/homebrew/bin/bash /usr/local/bin/bash; do
    [[ -x "$candidate" ]] || continue
    WG_BASH="$candidate"
    break
  done
  WG_QUICK_BIN=""
  for candidate in /opt/homebrew/bin/wg-quick /usr/local/bin/wg-quick; do
    [[ -x "$candidate" ]] || continue
    WG_QUICK_BIN="$candidate"
    break
  done
  [[ -n "$WG_QUICK_BIN" ]] || WG_QUICK_BIN="$(command -v wg-quick)"

  if [[ -n "$WG_CONF" ]]; then
    TMP_PLIST="$(mktemp "${TMPDIR:-/tmp}/serverhub-wg-launchd.XXXXXXXX")"
    cat > "$TMP_PLIST" <<WGPLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
    <key>Label</key><string>$WG_LABEL</string>
    <key>ProgramArguments</key><array>
        <string>$WG_BASH</string>
        <string>-c</string>
        <string>/usr/sbin/sysctl -w net.inet.ip.forwarding=1; [ -e /var/run/wireguard/wg0.name ] &amp;&amp; $WG_QUICK_BIN down $WG_CONF; $WG_QUICK_BIN up $WG_CONF &amp;&amp; exec sleep 864000000</string>
    </array>
    <key>RunAtLoad</key><true/>
    <key>KeepAlive</key><true/>
    <key>UserName</key><string>root</string>
    <key>GroupName</key><string>wheel</string>
    <key>EnvironmentVariables</key><dict>
        <key>PATH</key><string>/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
    </dict>
    <key>StandardErrorPath</key><string>/var/log/wireguard-wg0.log</string>
    <key>StandardOutPath</key><string>/var/log/wireguard-wg0.log</string>
</dict></plist>
WGPLIST
    if plutil -lint "$TMP_PLIST" >/dev/null 2>&1 \
        && sudo install -m 0644 -o root -g wheel "$TMP_PLIST" "$WG_PLIST_DST"; then
      sudo launchctl bootout "system/$WG_LABEL" 2>/dev/null || true
      sudo launchctl bootstrap system "$WG_PLIST_DST" 2>/dev/null || warn "WireGuard LaunchDaemon bootstrap returned non-zero"
    fi
    rm -f "$TMP_PLIST"
  fi

  if [[ -f "$BASE/data/pf-anchor-wireguard" ]] && [[ -x "$BASE/deploy/render-pf-conf.py" ]]; then
    PF_STAGED="$(mktemp "${TMPDIR:-/tmp}/serverhub-pf-conf.XXXXXXXX")"
    if /usr/bin/python3 "$BASE/deploy/render-pf-conf.py" "$BASE/data/pf-anchor-wireguard" "$PF_STAGED"; then
      sudo mkdir -p /etc/pf.anchors
      sudo install -m 0644 -o root -g wheel "$BASE/data/pf-anchor-wireguard" /etc/pf.anchors/serverhub-wireguard
      if ! cmp -s "$PF_STAGED" /etc/pf.conf; then
        sudo cp -p /etc/pf.conf "/etc/pf.conf.serverhub-$(date +%Y%m%d-%H%M%S).bak"
        sudo install -m 0644 -o root -g wheel "$PF_STAGED" /etc/pf.conf
      fi
      sudo pfctl -f /etc/pf.conf 2>/dev/null && sudo pfctl -E 2>/dev/null || true
    fi
    rm -f "$PF_STAGED"
  fi
fi

if [[ -x "$BASE/deploy/install-sudoers.sh" ]]; then
  say "Installing sudoers rules"
  "$BASE/deploy/install-sudoers.sh" || warn "sudoers rules were not installed"
fi

# ── verify ───────────────────────────────────────────────────────────────────
say "Waiting for the panel to answer on :$PORT"
ok=0
for _ in $(seq 1 30); do
  if {
    printf 'X-ServerHub-Local-Token: '
    tr -d '\r\n' < "$BASE/data/.local-client-token"
    printf '\n'
  } | curl -fsS -m 2 -H @- "http://127.0.0.1:$PORT/api/health" >/dev/null 2>&1; then
    ok=1
    break
  fi
  sleep 1
done
[[ "$ok" == "1" ]] || die "The panel did not answer within 30s. Check $LOGS/serverhub.err.log"

rm -f "$STATIC_PENDING"
web_deployed=0

say "ServerHub is running: http://localhost:$PORT"
