#!/bin/sh
# Removes PhoneKey. Restores PAM files first. Use --purge to also delete paired devices, keys, logs and the user.
set -eu
[ "$(id -u)" -eq 0 ] || { echo "run as root: sudo make uninstall" >&2; exit 1; }
PURGE=0; [ "${1:-}" = "--purge" ] && PURGE=1

# 1. PAM first, so no config references a module we are about to delete
if [ -x /usr/lib/phonekey/pam-config.sh ]; then /usr/lib/phonekey/pam-config.sh disable-all; fi
for f in /etc/pam.d/*; do
    if grep -q "pam_phonekey" "$f" 2>/dev/null; then
        echo "WARNING: $f still references pam_phonekey; leaving the module in place. Remove that line, then re-run." >&2; exit 1
    fi
done
# 2. service, files
systemctl disable --now phonekeyd 2>/dev/null || true
rm -f /etc/polkit-1/rules.d/60-phonekey-lock.rules /etc/systemd/system/phonekeyd.service /usr/bin/phonekey /usr/sbin/phonekey-pam
rm -f /usr/lib/*/security/pam_phonekey.so
rm -rf /usr/lib/phonekey
systemctl daemon-reload
# 3. data
if [ "$PURGE" -eq 1 ]; then
    rm -rf /var/lib/phonekey /etc/phonekey /var/backups/phonekey
    id phonekey >/dev/null 2>&1 && userdel phonekey || true
    echo "PhoneKey removed, including paired devices and logs."
else
    echo "PhoneKey removed. Kept /var/lib/phonekey, /etc/phonekey, /var/backups/phonekey (use --purge to delete)."
fi
