#!/bin/sh
# Removes PhoneKey from macOS. Restores PAM files first. Use --purge to also delete paired devices, keys, logs and the service account.
set -eu
die() { echo "error: $*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || die "run as root: sudo make uninstall"
PURGE=0; [ "${1:-}" = "--purge" ] && PURGE=1
LIB=/usr/local/lib/phonekey; LABEL=dev.phonekey.phonekeyd; SVC=_phonekey

# 1. PAM first, so no config references a module we are about to delete
if [ -x "$LIB/pam-config.sh" ]; then "$LIB/pam-config.sh" disable-all; fi
for f in /etc/pam.d/*; do
    if grep -q "pam_phonekey" "$f" 2>/dev/null; then
        die "$f still references pam_phonekey; leaving the module in place. Remove that line, then re-run."
    fi
done
# 2. service, files
launchctl bootout "system/$LABEL" >/dev/null 2>&1 || true
rm -f "/Library/LaunchDaemons/$LABEL.plist" /usr/local/bin/phonekey /usr/local/bin/phonekey-pam /usr/local/lib/pam/pam_phonekey.so
rm -rf "$LIB"
rmdir /usr/local/lib/pam 2>/dev/null || true
# 3. data
if [ "$PURGE" -eq 1 ]; then
    rm -rf /var/db/phonekey /usr/local/etc/phonekey /usr/local/var/phonekey-backups
    dscl . -read /Users/$SVC >/dev/null 2>&1 && dscl . -delete /Users/$SVC || true
    dscl . -read /Groups/$SVC >/dev/null 2>&1 && dscl . -delete /Groups/$SVC || true
    echo "PhoneKey removed, including paired devices, logs and the $SVC account."
else
    echo "PhoneKey removed. Kept /var/db/phonekey, /usr/local/etc/phonekey and backups (use --purge to delete)."
fi
