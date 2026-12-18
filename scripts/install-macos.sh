#!/bin/sh
# Installs PhoneKey on macOS (launchd service + PAM module + CLI). Does NOT touch any PAM configuration
# (use `sudo phonekey-pam enable sudo` afterwards, or ./scripts/setup.sh).
set -eu
cd "$(dirname "$0")/.."
die() { echo "error: $*" >&2; exit 1; }
[ "$(uname -s)" = Darwin ] || die "this installer is for macOS (Ubuntu: scripts/install.sh)"
[ "$(id -u)" -eq 0 ] || die "run as root: sudo make install"
[ -f build/pam_phonekey.so ] || die "build first: make build"

LIB=/usr/local/lib/phonekey; ETC=/usr/local/etc/phonekey; STATE=/var/db/phonekey; PAMDIR=/usr/local/lib/pam
LABEL=dev.phonekey.phonekeyd; PLIST=/Library/LaunchDaemons/$LABEL.plist; SVC=_phonekey

# ---- Python >= 3.10 with the 'cryptography' package, in a private venv (never touches the system Python)
pick_python() {
    for p in "${PHONEKEY_PYTHON:-}" /opt/homebrew/bin/python3 /usr/local/bin/python3 /usr/bin/python3; do
        [ -n "$p" ] && [ -x "$p" ] && "$p" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null && { echo "$p"; return 0; }
    done
    return 1
}
if ! "$LIB/venv/bin/python" -c "import cryptography" 2>/dev/null; then
    PY="$(pick_python)" || die "Python 3.10+ not found. Install it:  brew install python   (or set PHONEKEY_PYTHON=/path/to/python3)"
    echo "Creating a private Python environment with $PY ..."
    install -d -m 0755 "$LIB"
    "$PY" -m venv "$LIB/venv"
    "$LIB/venv/bin/pip" install --quiet --disable-pip-version-check "cryptography>=41" || die "could not install the 'cryptography' package (network?)"
fi
"$LIB/venv/bin/python" -c "import cryptography" || die "cryptography is not importable in $LIB/venv"

# ---- unprivileged service account (hidden, no shell, no home)
free_id() {   # first id in 300..399 unused by both users and groups
    used="$(dscl . -list /Users UniqueID | awk '{print $2}'; dscl . -list /Groups PrimaryGroupID | awk '{print $2}')"
    i=300; while [ $i -lt 400 ]; do echo "$used" | grep -qx "$i" || { echo $i; return 0; }; i=$((i+1)); done
    return 1
}
if ! dscl . -read /Users/$SVC >/dev/null 2>&1; then
    ID="$(free_id)" || die "no free service-account id in 300-399"
    dscl . -create /Groups/$SVC
    dscl . -create /Groups/$SVC PrimaryGroupID "$ID"
    dscl . -create /Groups/$SVC RealName "PhoneKey daemon"
    dscl . -create /Users/$SVC
    dscl . -create /Users/$SVC UserShell /usr/bin/false
    dscl . -create /Users/$SVC RealName "PhoneKey daemon"
    dscl . -create /Users/$SVC UniqueID "$ID"
    dscl . -create /Users/$SVC PrimaryGroupID "$ID"
    dscl . -create /Users/$SVC NFSHomeDirectory /var/empty
    dscl . -create /Users/$SVC IsHidden 1
    echo "Created service account $SVC (id $ID)."
fi

# ---- files
install -d -m 0755 -o root -g wheel "$LIB" "$LIB/phonekey" "$ETC" "$PAMDIR" /usr/local/bin /usr/local/sbin
install -m 0644 -o root -g wheel linux/daemon/phonekey/*.py "$LIB/phonekey/"
install -m 0755 -o root -g wheel linux/daemon/phonekeyd "$LIB/phonekeyd"
install -m 0755 -o root -g wheel linux/cli/phonekey "$LIB/phonekey-cli"
install -m 0755 -o root -g wheel scripts/pam-config.sh "$LIB/pam-config.sh"
printf '#!/bin/sh\nexec "%s/venv/bin/python" -I -u "%s/phonekey-cli" "$@"\n' "$LIB" "$LIB" > /usr/local/bin/phonekey
chown root:wheel /usr/local/bin/phonekey; chmod 0755 /usr/local/bin/phonekey
ln -sf "$LIB/pam-config.sh" /usr/local/bin/phonekey-pam      # /usr/local/bin is on every default PATH (sbin is not)
install -m 0755 -o root -g wheel build/pam_phonekey.so "$PAMDIR/pam_phonekey.so"
codesign --force --sign - "$PAMDIR/pam_phonekey.so" 2>/dev/null || echo "note: could not ad-hoc sign the PAM module (continuing)"
[ -f "$ETC/config.json" ] || install -m 0644 -o root -g wheel macos/config.json "$ETC/config.json"
install -d -m 0700 -o $SVC -g $SVC "$STATE" "$STATE/run"
install -m 0644 -o root -g wheel macos/$LABEL.plist "$PLIST"
plutil -lint "$PLIST" >/dev/null || die "invalid $PLIST"

# ---- macOS application firewall: allow the daemon's Python to accept connections from the phone
FW=/usr/libexec/ApplicationFirewall/socketfilterfw
if [ -x "$FW" ] && "$FW" --getglobalstate 2>/dev/null | grep -qi "enabled"; then
    REAL="$("$LIB/venv/bin/python" -c 'import os,sys; print(os.path.realpath(sys.executable))')"
    "$FW" --add "$REAL" >/dev/null 2>&1 && "$FW" --unblockapp "$REAL" >/dev/null 2>&1 &&
        echo "Firewall: allowed incoming connections for $REAL" || echo "note: could not add a firewall exception; if pairing times out, allow it in System Settings > Network > Firewall"
fi

# ---- (re)start the service
launchctl bootout "system/$LABEL" >/dev/null 2>&1 || true
launchctl bootstrap system "$PLIST" || die "launchctl bootstrap failed"
launchctl kickstart -k "system/$LABEL" >/dev/null 2>&1 || true
i=0; while [ $i -lt 20 ] && [ ! -S "$STATE/run/admin.sock" ]; do sleep 1; i=$((i+1)); done
if [ -S "$STATE/run/admin.sock" ]; then echo "phonekeyd is running."
else echo "phonekeyd did not start; see $STATE/daemon.log" >&2; tail -20 "$STATE/daemon.log" >&2 2>/dev/null || true; exit 1; fi
cat <<MSG

PhoneKey installed. PAM was NOT modified, so password and Touch ID are unchanged.
Next:
  1. Pair your phone (same Wi-Fi):       sudo phonekey pair
  2. Test (no PAM involved):             sudo phonekey test
  3. KEEP A ROOT SHELL OPEN (sudo -s) in another Terminal window, then:   sudo phonekey-pam enable sudo
  4. In a NEW Terminal window:           sudo -k; sudo true        (approve on the phone, or wait and type password)
  Undo anytime:                          sudo phonekey-pam disable-all
MSG
