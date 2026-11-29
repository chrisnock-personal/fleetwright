#!/bin/sh
# Install FleetWright's agentless pkgops copy on an SSH host. Run as root:
#
#   curl -fsSL -k --pinnedpubkey 'sha256//…' https://fleetwright:8443/agentless/install.sh \
#     | sudo sh -s -- fleetwright
#
# The FleetWright server fills in @@SERVER@@, @@PIN@@ and @@PKGOPS_SHA256@@.
# For a copy fetched another way, set FW_SERVER, FW_PIN and FW_SHA256 instead.
# FW_ALLOW_NONROOT=1 and the FW_*_DIR overrides are only for the unit tests.
set -eu

SERVER="${FW_SERVER:-@@SERVER@@}"
PIN="${FW_PIN:-@@PIN@@}"
SHA256="${FW_SHA256:-@@PKGOPS_SHA256@@}"
USER="${1:-fleetwright}"
INSECURE="${2:-}"
DIR="${FW_AGENTLESS_DIR:-/opt/fleetwright-agentless}"
SUDOERS_DIR="${FW_SUDOERS_DIR:-/etc/sudoers.d}"
SUDOERS="$SUDOERS_DIR/fleetwright"
TMP_PKG="$DIR/pkgops.py.new"
TMP_SUD="$SUDOERS.tmp"
TMP_SUD2="$SUDOERS.tmp2"
cleanup() { rm -f "$TMP_PKG" "$TMP_SUD" "$TMP_SUD2"; }
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

case "$SERVER" in
    ''|*@@*) echo "This installer must be served by FleetWright, or FW_SERVER must be set" >&2; exit 2 ;;
esac
case "$SHA256" in
    ''|*@@*) echo "This installer must be served by FleetWright, or FW_SHA256 must be set" >&2; exit 2 ;;
esac
case "$PIN" in *@@*) PIN="" ;; esac
case "$USER" in
    ''|*[!A-Za-z0-9_.-]*) echo "Invalid SSH user name: $USER" >&2; exit 2 ;;
esac
case "$SERVER" in
    http://*)
        if [ "$INSECURE" != "--insecure" ]; then
            echo "Refusing to fetch code over plain HTTP. Serve FleetWright over HTTPS, or add --insecure." >&2
            exit 1
        fi ;;
esac
if [ "${FW_ALLOW_NONROOT:-0}" != "1" ] && [ "$(id -u)" -ne 0 ]; then
    echo "run this as root (sudo)" >&2
    exit 1
fi
command -v python3 >/dev/null 2>&1 || { echo "python3 is needed on this host" >&2; exit 1; }

if [ -n "$PIN" ]; then
    fetch() { curl -fsSL -k --pinnedpubkey "sha256//$PIN" "$@"; }
else
    fetch() { curl -fsSL "$@"; }
fi

echo "Installing FleetWright's agentless pkgops copy in $DIR…"
install -d -m 755 "$DIR"
fetch "$SERVER/agentless/pkgops.py" -o "$TMP_PKG"
GOT=$(sha256sum "$TMP_PKG" | cut -d ' ' -f 1)
[ "$GOT" = "$SHA256" ] || { echo "pkgops.py doesn't match its SHA-256; nothing was changed" >&2; exit 1; }
python3 -c 'import sys; compile(open(sys.argv[1], encoding="utf-8").read(), sys.argv[1], "exec")' "$TMP_PKG"
chmod 755 "$TMP_PKG"
if [ "$(id -u)" -eq 0 ]; then
    chown root:root "$DIR" "$TMP_PKG"
fi
mv -f "$TMP_PKG" "$DIR/pkgops.py"

if [ "$USER" = "root" ]; then
    echo "Connecting as root: no sudo rule was installed."
    echo "Delete any old /etc/sudoers.d/fleetwright granting sudo for python3 if it is no longer needed."
    exit 0
fi

if ! id "$USER" >/dev/null 2>&1; then
    if command -v useradd >/dev/null 2>&1; then
        echo "Creating user $USER…"
        useradd -m -s /bin/bash "$USER"
    else
        echo "User $USER doesn't exist: create it and add the SSH public key before running this." >&2
        exit 1
    fi
fi
command -v sudo >/dev/null 2>&1 || { echo "sudo is needed for user $USER" >&2; exit 1; }

# Replace the old broad rule for this user, keeping any other rules in the file.
# Write to a temp file first: a failed visudo check leaves the old rule in place.
echo "Limiting sudo for $USER to $DIR/pkgops.py…"
install -d -m 755 "$SUDOERS_DIR"
LEGACY_RE="^[[:space:]]*${USER}[[:space:]]+ALL=\\(root\\)[[:space:]]+NOPASSWD:[[:space:]]+/usr/bin/python3([[:space:]]+#.*)?[[:space:]]*$"
# Drop narrow rules for any user: re-running with a different SSH user revokes the old one's access.
OWN_RE="^[[:space:]]*[^[:space:]]+[[:space:]]+ALL=\\(root\\)[[:space:]]+NOPASSWD:[[:space:]]+${DIR}/pkgops\\.py([[:space:]]+\\*)?([[:space:]]+#.*)?[[:space:]]*$"
: > "$TMP_SUD"
if [ -f "$SUDOERS" ]; then
    grep -Ev "$LEGACY_RE" "$SUDOERS" > "$TMP_SUD" || :
fi
grep -Ev "$OWN_RE" "$TMP_SUD" > "$TMP_SUD2" || :
mv -f "$TMP_SUD2" "$TMP_SUD"
grep -Ev '^[[:space:]]*$|^# FleetWright agentless:' "$TMP_SUD" > "$TMP_SUD2" || :
mv -f "$TMP_SUD2" "$TMP_SUD"
{
    cat "$TMP_SUD"
    printf '\n# FleetWright agentless: only its root-owned pkgops copy, never python3.\n'
    printf '%s ALL=(root) NOPASSWD: %s/pkgops.py\n' "$USER" "$DIR"
    printf '%s ALL=(root) NOPASSWD: %s/pkgops.py *\n' "$USER" "$DIR"
} > "$TMP_SUD2"
mv -f "$TMP_SUD2" "$TMP_SUD"
chmod 440 "$TMP_SUD"
if command -v visudo >/dev/null 2>&1 && ! visudo -cf "$TMP_SUD" >/dev/null; then
    echo "sudoers check failed; the old rule was left in place" >&2
    exit 1
fi
mv -f "$TMP_SUD" "$SUDOERS"

if grep -Eq 'NOPASSWD:[[:space:]]*(/usr/bin/)?python3([[:space:]]|$)' "$SUDOERS" 2>/dev/null; then
    echo "Warning: another broad python3 sudo rule remains in $SUDOERS; review it" >&2
fi
echo "Done. FleetWright can now run its installed pkgops copy as $USER."
