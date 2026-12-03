#!/bin/bash
# Install ServerHub's sudoers rules for the account that actually runs the panel.
#
# Why a script instead of `install -m 0440 ...`:
#
#  1. The template cannot hardcode an account. The previously installed copy
#     granted its rules to a user named "serverhub" while the panel ran as
#     someone else, so every narrowed rule silently missed. Features that needed
#     them either prompted for a password (impossible from a web request) or
#     leaned on a separate, far broader grant.
#  2. A malformed sudoers file breaks sudo for everyone. `visudo -cf` validates
#     the generated file BEFORE it is put in place, and the previous file is
#     backed up so a bad outcome is recoverable.
#  3. Mode and owner must be exactly 0440 root:wheel. Two of the files found on
#     this machine were 0644, which sudo tolerates but which lets any local
#     account read the policy.
#
#  4. `visudo -cf` checks grammar, not whether a rule can ever match. 32 rules
#     once shipped as `smartctl -a ^/dev/[A-Za-z0-9]+$`, which is valid syntax
#     and is listed by `sudo -l`, but sudo only enters regex mode when the
#     argument list BEGINS with `^` -- so those rules were glob-matched against a
#     literal `^`, matched nothing, and SMART reads quietly asked for a password
#     for as long as they were installed. `--verify` catches that class of bug by
#     asking sudo what it will actually allow; see deploy/verify-sudoers.py.
#
# Usage:
#     deploy/install-sudoers.sh            # install for the current user
#     deploy/install-sudoers.sh --check    # validate only, change nothing
#     deploy/install-sudoers.sh --verify   # audit the policy sudo has loaded
#     deploy/install-sudoers.sh --user bob # install for a specific account
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEMPLATE="$HERE/sudoers.d/serverhub"
TARGET="/etc/sudoers.d/serverhub"
STATE_ROOT="$(cd "$HERE/.." && pwd)"

CHECK_ONLY=0
VERIFY_ONLY=0
RUN_USER="$(id -un)"
while [ $# -gt 0 ]; do
  case "$1" in
    --check) CHECK_ONLY=1 ;;
    --verify) VERIFY_ONLY=1 ;;
    --user) shift; RUN_USER="${1:?--user needs a value}" ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

if [ "$VERIFY_ONLY" -eq 1 ]; then
  exec python3 "$HERE/verify-sudoers.py"
fi

if [ ! -f "$TEMPLATE" ]; then
  echo "template missing: $TEMPLATE" >&2
  exit 1
fi
if ! id -u "$RUN_USER" >/dev/null 2>&1; then
  echo "no such account: $RUN_USER" >&2
  exit 1
fi

# The two substituted values end up inside sudoers command specs, where a
# space, comma, colon, equals sign or backslash changes what the rule means
# (and `&`, `|` or a backslash would corrupt the sed replacement below).  A
# state root such as "/Users/me/My Services/serverhub" used to produce a file
# that passed `visudo -c` yet granted a different command line than intended.
# Refuse instead of guessing at the escaping.
case "$RUN_USER" in
  ''|*[!A-Za-z0-9_.-]*)
    echo "refusing: account name '$RUN_USER' has characters that are not safe in a sudoers rule" >&2
    exit 1 ;;
esac
case "$STATE_ROOT" in
  *[!A-Za-z0-9_./+-]*)
    echo "refusing: the install path '$STATE_ROOT' has characters (space, comma, colon, =, \\, & ...) that are not safe in a sudoers rule" >&2
    echo "         move the checkout to a path made of letters, digits and _ . / + -" >&2
    exit 1 ;;
esac

STAGED="$(mktemp "${TMPDIR:-/tmp}/serverhub-sudoers.XXXXXXXX")"
# Do not leave the staged policy behind on any early exit; only a successful
# --check keeps it, because it tells the operator where to look.
KEEP_STAGED=0
trap '[ "$KEEP_STAGED" = 1 ] || rm -f "$STAGED"' EXIT
# The template is the single source of truth; only the two placeholders move.
sed -e "s|__SERVERHUB_USER__|$RUN_USER|g" \
    -e "s|__SERVERHUB_STATE__|$STATE_ROOT|g" \
    "$TEMPLATE" > "$STAGED"

if grep -q "__SERVERHUB_" "$STAGED"; then
  echo "unsubstituted placeholder left in the generated file:" >&2
  grep -n "__SERVERHUB_" "$STAGED" >&2
  rm -f "$STAGED"
  exit 1
fi

# Validate before going anywhere near /etc. visudo needs the file to be named
# after the target for its own sanity checks, so check the staged copy directly.
if ! visudo -cf "$STAGED" >/dev/null; then
  echo "generated sudoers file is INVALID; refusing to install" >&2
  visudo -cf "$STAGED" || true
  rm -f "$STAGED"
  exit 1
fi

echo "validated: rules for '$RUN_USER', state root '$STATE_ROOT'"
echo "commands granted:"
grep -cE '^\s+/' "$STAGED" | sed 's/^/  pinned rules: /'

if [ "$CHECK_ONLY" -eq 1 ]; then
  echo "--check given: nothing installed"
  echo "generated file left at: $STAGED"
  KEEP_STAGED=1
  exit 0
fi

# --- root-owned copies of the granted binaries -------------------------------
# The policy names /usr/local/libexec/serverhub/<tool>, not /opt/homebrew/bin,
# because Homebrew's prefix is owned by the account being granted: whoever can
# rewrite the binary can run their own code as root through the rule, however
# tightly the arguments are pinned. See the "PINNED BINARIES" note in the
# template.
#
# The copies go in BEFORE the policy on purpose. The reverse order leaves a
# window where the rules name files that do not exist, and in that window every
# privileged read fails by asking for a password no web request can answer --
# which is indistinguishable from the feature being broken.
PINNED_DIR="/usr/local/libexec/serverhub"
PINNED_TOOLS="smartctl wg"

echo
echo "pinning binaries into $PINNED_DIR:"
sudo /bin/mkdir -p "$PINNED_DIR"
sudo /usr/sbin/chown root:wheel "$PINNED_DIR"
sudo /bin/chmod 0755 "$PINNED_DIR"

for tool in $PINNED_TOOLS; do
  src="$(command -v "$tool" || true)"
  if [ -z "$src" ]; then
    echo "  $tool: NOT FOUND on PATH; rules naming it will not match" >&2
    echo "  install it first (brew install smartmontools wireguard-tools)" >&2
    exit 1
  fi
  # -L so the Homebrew symlink is dereferenced and the real executable is copied;
  # a copied symlink would still point back into the writable prefix.
  #
  # Copy beside the final name, set owner and mode, then rename over it.  The
  # rule names the final path, and a privileged `wg`/`smartctl` run that lands
  # while a copy is still being written would execute a truncated binary (and,
  # on a refresh, replace a working one with half a file if the copy dies).
  # rename(2) in one directory is atomic, so the path always holds either the
  # old complete file or the new complete file, already root:wheel 0755.
  pin_tmp="$PINNED_DIR/.$tool.new.$$"
  if ! { sudo /bin/cp -L "$src" "$pin_tmp" \
         && sudo /usr/sbin/chown root:wheel "$pin_tmp" \
         && sudo /bin/chmod 0755 "$pin_tmp" \
         && sudo /bin/mv -f "$pin_tmp" "$PINNED_DIR/$tool"; }; then
    sudo /bin/rm -f "$pin_tmp" || true
    echo "  $tool: could not install the pinned copy; the previous one (if any) is untouched" >&2
    exit 1
  fi
  echo "  $tool <- $src"
done

# Prove the result is actually pinned rather than assuming it: a "pinned" copy
# that is still writable by this account would be worse than none, because the
# policy names it and the argument narrowing would look meaningful.
for tool in $PINNED_TOOLS; do
  if [ -w "$PINNED_DIR/$tool" ] || [ -w "$PINNED_DIR" ]; then
    echo "REFUSING: $PINNED_DIR/$tool is writable by $RUN_USER" >&2
    exit 1
  fi
done
echo "  verified: not writable by $RUN_USER"

BACKUP=""
if [ -f "$TARGET" ]; then
  # The backup stays in /etc/sudoers.d, which sudo reads -- but sudo skips file
  # names containing a '.' or ending in '~' (sudoers(5)), so `serverhub.bak-...`
  # is inert. Do NOT rename a backup to something without a dot to "restore" it;
  # that loads it alongside the current policy instead of replacing it. Copy it
  # over $TARGET instead.
  BACKUP="$TARGET.bak-$(date +%Y%m%d-%H%M%S)"
  sudo cp -p "$TARGET" "$BACKUP"
  echo "backed up existing policy -> $BACKUP (inert: sudo skips names with a dot)"
fi

sudo install -m 0440 -o root -g wheel "$STAGED" "$TARGET"
rm -f "$STAGED"
echo "installed $TARGET"

# A final whole-policy check: an individual file can be valid while the combined
# policy is not (duplicate aliases across files, for example).
if sudo visudo -c >/dev/null; then
  echo "combined sudoers policy is valid"
else
  echo "WARNING: combined policy failed validation; putting the previous policy back" >&2
  # Best effort: a broken policy can stop sudo itself from running, in which
  # case the operator has to do this from a root shell.
  if [ -n "$BACKUP" ]; then
    restore=(cp -p "$BACKUP" "$TARGET")
  else
    restore=(rm -f "$TARGET")
  fi
  if sudo "${restore[@]}"; then
    echo "restored the previous state of $TARGET" >&2
  else
    echo "could not restore automatically; from a root shell run: ${restore[*]}" >&2
  fi
  exit 1
fi

# Grammar was valid and the file is in place; now check that the rules sudo
# loaded actually match the calls the panel makes. A rule that can never match is
# indistinguishable from a missing one at runtime, and `visudo` cannot see it.
echo
python3 "$HERE/verify-sudoers.py"
