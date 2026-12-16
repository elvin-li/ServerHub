#!/usr/bin/env bash
#
# Run every quality gate and report each exit code accurately.
# Usage:  scripts/gates.sh [--quiet]
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WEB="$REPO/web"
RUST="$REPO/rust"
LOGS="$(mktemp -d)"
trap 'rm -rf "$LOGS"' EXIT

QUIET=0
[ "${1:-}" = "--quiet" ] && QUIET=1

GATE_NAMES=()
GATE_CODES=()
GATE_NOTES=()

run() {
  local name="$1" dir="$2"; shift 2
  local log="$LOGS/$name.log"
  ( cd "$dir" && "$@" ) >"$log" 2>&1
  local rc=$?
  GATE_NAMES+=("$name")
  GATE_CODES+=("$rc")
  GATE_NOTES+=("")
  if [ "$QUIET" -eq 0 ]; then
    printf '=== %s (rc=%d) ===\n' "$name" "$rc"
    tail -6 "$log"
    printf '\n'
  fi
  return $rc
}

note() {
  GATE_NOTES[${#GATE_NOTES[@]}-1]="$1"
}

log_of() { printf '%s/%s.log' "$LOGS" "$1"; }

# -------------------------------------------------------------------- rust ----
run rust-clippy "$RUST" cargo clippy --all-targets -- -D warnings
note "$(grep -c 'warning:' "$(log_of rust-clippy)" | tr -d ' ') warning(s)"

run rust-test "$RUST" cargo test
note "$(grep -Eo '[0-9]+ passed' "$(log_of rust-test)" | paste -sd ',' -)"

# ------------------------------------------------------------------- macOS ----
if [ "$(uname -s)" = "Darwin" ] && [ -x "$REPO/macos/build_app.sh" ]; then
  mkdir -p "$REPO/.build/gates-check"
  run macos-app "$REPO" "$REPO/macos/build_app.sh" "$REPO/.build/gates-check/ServerHub.app"
  note "swiftc -warnings-as-errors"
  rm -rf "$REPO/.build/gates-check"
fi

# ---------------------------------------------------------------- frontend ----
run frontend-test "$WEB" npm test --silent
note "$(grep -Eo 'Tests +[0-9]+ passed \([0-9]+\)' "$(log_of frontend-test)" | tail -1 | tr -s ' ')"

NOISE=$(grep -cE 'ExperimentalWarning|\[Vue warn\]|Not implemented' "$(log_of frontend-test)" | tr -d ' ')
GATE_NAMES+=("frontend-stderr-clean"); GATE_CODES+=("$([ "$NOISE" -eq 0 ] && echo 0 || echo 1)")
GATE_NOTES+=("$NOISE warning line(s)")

run frontend-build "$WEB" npm run build --silent
note "$(grep -Eo 'index-[A-Za-z0-9_-]+\.js +[0-9.]+ kB' "$(log_of frontend-build)" | tail -1 | tr -s ' ')"

run knip "$WEB" npm run check:dead-code --silent
note "$(grep -vcE '^$|^>' "$(log_of knip)" | tr -d ' ') report line(s)"

# ----------------------------------------------------------------- summary ----
printf '\n══ GATE SUMMARY ══\n'
FAILED=0
i=0
while [ $i -lt ${#GATE_NAMES[@]} ]; do
  rc="${GATE_CODES[$i]}"
  if [ "$rc" -eq 0 ]; then mark="PASS"; else mark="FAIL"; FAILED=1; fi
  printf '%-24s %s  rc=%-3s %s\n' "${GATE_NAMES[$i]}" "$mark" "$rc" "${GATE_NOTES[$i]}"
  i=$((i + 1))
done

if [ "$FAILED" -ne 0 ]; then
  printf '\nFailing gate logs:\n'
  i=0
  while [ $i -lt ${#GATE_NAMES[@]} ]; do
    if [ "${GATE_CODES[$i]}" -ne 0 ] && [ -f "$(log_of "${GATE_NAMES[$i]}")" ]; then
      printf -- '--- %s ---\n' "${GATE_NAMES[$i]}"
      tail -25 "$(log_of "${GATE_NAMES[$i]}")"
    fi
    i=$((i + 1))
  done
fi

exit "$FAILED"
