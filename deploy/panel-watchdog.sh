#!/bin/bash
# Recover the ServerHub panel when launchd believes it is running but nothing
# is answering on its port.
#
# KeepAlive already covers the ordinary case: the panel exits, launchd starts a
# replacement.  It does not cover the failure this script exists for, which has
# been observed on this host -- `launchctl kickstart -k` tears the old process
# down, and the replacement wedges in xpcproxy: spinning on CPU, never exec'ing
# python, never listening, and never exiting.  launchd considers the job alive
# (state = running, a pid is assigned), so KeepAlive never fires and the panel
# stays down until someone kills the stuck process by hand.  That is the
# "panel does not come back after a reboot" symptom.
#
# Conservative by construction, because a watchdog that restarts too eagerly is
# worse than the fault it fixes:
#   * It only ever acts on a label that is currently loaded.  If you booted the
#     job out on purpose, this stays out of the way.
#   * It requires FAIL_THRESHOLD consecutive unreachable probes (~3 minutes at
#     the default 60s interval) before touching anything, so a slow boot, a
#     deliberate restart, or a long GC pause is never mistaken for a hang.
#   * Any HTTP response at all counts as healthy, including 401.  The panel
#     requires authentication, so "refused sign-in" still proves it is serving.
set -u

# BSD ``stat -f`` is Darwin/launchd PATH; GNU ``stat -c`` is Linux CI.
# Prefer BSD, then GNU, and reject a non-numeric hit so GNU's ``stat -f``
# (``--file-system``) cannot steal a fresh lock or skip log rotation.
_stat_int() {
  # $1 = BSD format, $2 = GNU format, $3 = path
  n=$(stat -f "$1" "$3" 2>/dev/null) || n=""
  case "$n" in
    ''|*[!0-9]*) n=$(stat -c "$2" "$3" 2>/dev/null) || n=0 ;;
  esac
  case "$n" in
    ''|*[!0-9]*) n=0 ;;
  esac
  printf '%s\n' "$n"
}

_stat_file_size() {
  # Follow symlinks (-L) so logs symlinked onto external volumes still rotate.
  n=$(stat -Lf %z "$1" 2>/dev/null) || n=""
  case "$n" in
    ''|*[!0-9]*) n=$(stat -Lc %s "$1" 2>/dev/null) || n=0 ;;
  esac
  case "$n" in
    ''|*[!0-9]*) n=0 ;;
  esac
  printf '%s\n' "$n"
}

PORT="${SERVERHUB_PORT:-8086}"
# A port that is not a number cannot be probed, only miscounted: curl fails on
# the garbage URL, lsof matches nothing, and three ticks later the real panel
# gets kickstarted over an env typo.  Refuse to run instead (stderr lands in
# serverhub-watchdog.err.log, so the misconfiguration is visible).
case "$PORT" in ''|*[!0-9]*)
  printf 'panel-watchdog: SERVERHUB_PORT=%s is not a port; nothing probed\n' "$PORT" >&2
  exit 0 ;;
esac
FAIL_THRESHOLD="${SERVERHUB_WATCHDOG_THRESHOLD:-3}"
# A non-integer or zero threshold makes `[ "$fails" -lt "$FAIL_THRESHOLD" ]`
# either error (status 2, so the `&& exit 0` is skipped) or never true —
# kickstart on the first miss.  Fall back to the same default as an unset var.
case "$FAIL_THRESHOLD" in ''|*[!0-9]*|0) FAIL_THRESHOLD=3 ;; esac
# The failure counter is scoped to the probed port.  It used to be one shared
# file, and on 2026-08-13 03:49 a manual test run with SERVERHUB_PORT=59999
# fed its misses into the same counter the production 8086 probe reads: the
# production 8086 tick jumped straight to 3/3 on counts it never took and
# kickstarted a healthy panel.  Per-port state keeps a test's arithmetic out
# of production's.
#
# launchd always sets TMPDIR to the per-user 0700 directory.  Without it (a
# hand run from a bare environment) the old code fell back to a predictable name
# directly under the world-writable /tmp: another local account could pre-create
# the lock directory (silencing the watchdog) or plant a symlink at the state
# path (the counter is written with `printf >`).  Fall back to a directory that
# is private to this uid, and refuse when it is not ours.
# (SERVERHUB_WATCHDOG_FALLBACK_DIR only exists so the behaviour suite can point
# the fallback away from the real /tmp.)
STATE_DIR="${TMPDIR:-}"
if [ -z "$STATE_DIR" ] || [ ! -d "$STATE_DIR" ]; then
  STATE_DIR="${SERVERHUB_WATCHDOG_FALLBACK_DIR:-/tmp}/serverhub-watchdog-$(id -u)"
  (umask 077; mkdir "$STATE_DIR") 2>/dev/null
  if [ -L "$STATE_DIR" ] || [ ! -d "$STATE_DIR" ] || [ ! -O "$STATE_DIR" ]; then
    printf 'panel-watchdog: TMPDIR is unset and %s is not a private directory of this user; nothing probed\n' "$STATE_DIR" >&2
    exit 0
  fi
  chmod 700 "$STATE_DIR" 2>/dev/null || true
fi
STATE_DIR="${STATE_DIR%/}"
STATE_FILE="$STATE_DIR/serverhub-watchdog.${PORT}.state"
# One-shot migration: a counter left at the pre-scoping path would otherwise
# sit in /tmp unread forever, and a stale shared count is exactly what this
# change removes.
[ -e "$STATE_DIR/serverhub-watchdog.state" ] && rm -f "$STATE_DIR/serverhub-watchdog.state"
LOG="$HOME/Library/Logs/serverhub-watchdog.log"
DOMAIN="gui/$(id -u)"

# StartInterval + a slow probe can overlap. Two writers racing the fail
# counter reached the threshold in one second and kickstarted a live panel.
# launchd PATH is /usr/bin:/bin — no util-linux `flock` on macOS. mkdir is
# atomic on APFS and is held for the life of this process via EXIT trap.
LOCK_DIR="${STATE_FILE}.lck"
if ! mkdir "$LOCK_DIR" 2>/dev/null; then
  # Stale leftover from a SIGKILL'd tick (trap never ran).
  age=$(( $(date +%s) - $(_stat_int %m %Y "$LOCK_DIR") ))
  if [ "$age" -le 180 ]; then
    exit 0
  fi
  rmdir "$LOCK_DIR" 2>/dev/null || rm -rf "$LOCK_DIR"
  mkdir "$LOCK_DIR" 2>/dev/null || exit 0
fi
# The EXIT trap releases the lock.  INT/TERM/HUP must also END the script: a
# handler that only cleans up lets bash carry on after it, so launchd's SIGTERM
# on unload would resume mid-tick and count (or act on) a probe nobody finished.
trap 'rmdir "$LOCK_DIR" 2>/dev/null' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

log() { printf '%s %s\n' "$(date '+%Y-%m-%dT%H:%M:%S')" "$*" >> "$LOG"; }

# Keep the log from growing without bound; this runs every minute forever.
if [ -f "$LOG" ] && [ "$(_stat_file_size "$LOG")" -gt 262144 ]; then
  tmp="$LOG.$$.tmp"
  tail -n 500 "$LOG" > "$tmp" 2>/dev/null && mv "$tmp" "$LOG"
  rm -f "$tmp"
fi

# Backstop rotation for the panel's launchd logs.  launchd appends to
# StandardOut/ErrorPath forever and macOS rotates neither; on this host a
# host agent (local.services-logrotate) truncates them at 1-8 MiB, but that
# automation is host infrastructure, not part of ServerHub -- an install
# without it grows these files without bound.  10 MiB sits above the host
# job's thresholds, so wherever that job exists it acts first and this never
# fires.  Copy-then-truncate, never rename: launchd holds the files open with
# O_APPEND, so a rename would leave it writing to the unlinked inode until
# the next panel restart.  gzip first and truncate only on its success, so
# the tail that explains a crash always survives, in <log>.0.gz -- a name the
# logrotate agent's .1.gz..5.gz chain never touches.
PANEL_LOG_MAX=$((10 * 1024 * 1024))
for panel_log in "$HOME/Library/Logs/serverhub.out.log" \
                 "$HOME/Library/Logs/serverhub.err.log" \
                 "$HOME/Library/Logs/serverhub-watchdog.err.log"; do
  [ -f "$panel_log" ] || continue
  [ "$(_stat_file_size "$panel_log")" -gt "$PANEL_LOG_MAX" ] || continue
  if gzip -c "$panel_log" > "$panel_log.0.gz" 2>/dev/null; then
    : > "$panel_log"
    log "rotated $(basename "$panel_log") past $PANEL_LOG_MAX bytes into $(basename "$panel_log").0.gz"
  else
    # Failed compress (full disk, most likely): keep the original intact and
    # drop the partial archive rather than truncating data away.
    rm -f "$panel_log.0.gz"
  fi
done

# Prefer the lineage that actually owns this host (com.elvin.serverhub).
# The app still knows how to bootstrap local.serverhub; if that label is
# listed first, a kickstart restarts the loser of the bind race.
LABEL=""
LABEL_PRINT=""
for candidate in com.elvin.serverhub local.serverhub.panel local.serverhub; do
  if LABEL_PRINT="$(launchctl print "$DOMAIN/$candidate" 2>/dev/null)"; then
    LABEL="$candidate"
    break
  fi
done

if [ -z "$LABEL" ]; then
  # Nothing loaded: the panel was intentionally removed or booted out.
  [ -e "$STATE_FILE" ] && rm -f "$STATE_FILE"
  exit 0
fi

# Which port that label serves is recorded in its plist environment --
# install.sh, the native launcher and the legacy install all set
# SERVERHUB_PORT there.  A watchdog probing any *other* port has found a
# label, not its panel: the 2026-08-13 test run above also kickstarted the
# live panel on its own third miss, because three misses on 59999 said
# nothing about the panel serving 8086.  When no port can be read from the
# label, assume it matches (the pre-guard behaviour): keep covering an
# oddly-registered panel rather than letting this guard fail closed and
# never restart anything.
label_port="$(printf '%s\n' "$LABEL_PRINT" \
  | sed -n 's/.*SERVERHUB_PORT => *//p' | head -n 1)"
case "$label_port" in ''|*[!0-9]*) label_port="$PORT" ;; esac
if [ "$label_port" != "$PORT" ]; then
  log "label $LABEL serves port $label_port, not $PORT; leaving it alone"
  exit 0
fi

# A listener on the panel port is enough: do not kickstart a serving process
# just because /api/health was slow. curl -f treats 401 as failure, so use -sS.
if curl -sS -o /dev/null --max-time 3 "http://127.0.0.1:$PORT/api/health" 2>/dev/null \
   || lsof -nP -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1; then
  if [ -f "$STATE_FILE" ]; then
    log "panel healthy again on port $PORT ($LABEL)"
    rm -f "$STATE_FILE"
  fi
  exit 0
fi

fails=0
[ -f "$STATE_FILE" ] && fails="$(cat "$STATE_FILE" 2>/dev/null || echo 0)"
case "$fails" in ''|*[!0-9]*) fails=0 ;; esac
fails=$((fails + 1))
printf '%s' "$fails" > "$STATE_FILE"
log "port $PORT unreachable ($fails/$FAIL_THRESHOLD) label=$LABEL"

[ "$fails" -lt "$FAIL_THRESHOLD" ] && exit 0

# Threshold reached.  Clear a wedged xpcproxy first: while it holds the job's
# pid, launchd reports the job as running and kickstart cannot make progress.
# pgrep -f "xpcproxy $LABEL" also matches this script, a log tail, and any
# diagnostic whose argv merely contains the pair.  Match argv0 ending in
# xpcproxy and the next argument equal to the label.
# PATH-relative so the behaviour suite can shim ps/kill.  launchd's PATH is
# /usr/bin:/bin.  Restrict to this uid so we never SIGKILL another user's
# xpcproxy with the same label string.
stuck="$(ps -u "$(id -u)" -o pid=,command= | awk -v label="$LABEL" '
  $2 ~ /(^|\/)xpcproxy$/ && $3 == label { print $1; exit }
')"
if [ -n "$stuck" ]; then
  log "killing wedged xpcproxy pid=$stuck"
  kill -9 "$stuck" 2>/dev/null
  sleep 2
fi

log "restarting $LABEL"
if launchctl kickstart -k "$DOMAIN/$LABEL" >/dev/null 2>&1; then
  log "kickstart issued for $LABEL"
else
  log "kickstart FAILED for $LABEL"
fi

# Reset the counter so the next run starts a fresh window rather than
# restarting again on the very next tick while the panel is still booting.
rm -f "$STATE_FILE"
exit 0
