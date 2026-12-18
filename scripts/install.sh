#!/bin/sh
# Installs PhoneKey on Ubuntu. Does NOT touch any PAM configuration (use `phonekey-pam enable sudo` afterwards).
set -eu
cd "$(dirname "$0")/.."
[ "$(id -u)" -eq 0 ] || { echo "run as root: sudo make install" >&2; exit 1; }

command -v python3 >/dev/null || { echo "python3 missing" >&2; exit 1; }
python3 -c "import cryptography" 2>/dev/null || { echo "missing dependency: sudo apt install python3-cryptography" >&2; exit 1; }
python3 -c "import dbus, gi" 2>/dev/null || echo "note: Bluetooth transport needs: sudo apt install python3-dbus python3-gi (Wi-Fi works without)"
command -v systemctl >/dev/null || { echo "systemd required" >&2; exit 1; }

SECDIR="$(dirname "$(ls /usr/lib/*/security/pam_unix.so /lib/security/pam_unix.so 2>/dev/null | head -1)")"
[ -d "$SECDIR" ] || { echo "cannot locate PAM module directory" >&2; exit 1; }
[ -f build/pam_phonekey.so ] || { echo "build first: make build" >&2; exit 1; }

id phonekey >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin phonekey

install -d -m 0755 /usr/lib/phonekey /usr/lib/phonekey/phonekey /etc/phonekey
install -m 0644 linux/daemon/phonekey/*.py /usr/lib/phonekey/phonekey/
install -m 0755 linux/daemon/phonekeyd /usr/lib/phonekey/phonekeyd
install -m 0755 scripts/pam-config.sh /usr/lib/phonekey/pam-config.sh
install -m 0755 linux/cli/phonekey /usr/bin/phonekey
ln -sf /usr/lib/phonekey/pam-config.sh /usr/sbin/phonekey-pam
install -m 0644 build/pam_phonekey.so "$SECDIR/pam_phonekey.so"
[ -f /etc/phonekey/config.json ] || install -m 0644 linux/systemd/config.json /etc/phonekey/config.json
install -m 0644 linux/systemd/phonekeyd.service /etc/systemd/system/phonekeyd.service
install -d -m 0755 /etc/polkit-1/rules.d && install -m 0644 linux/polkit/60-phonekey-lock.rules /etc/polkit-1/rules.d/60-phonekey-lock.rules

systemctl daemon-reload
systemctl enable phonekeyd
systemctl restart phonekeyd     # also picks up updates on re-install
sleep 2
systemctl is-active --quiet phonekeyd && echo "phonekeyd is running." || { echo "phonekeyd failed to start: journalctl -u phonekeyd" >&2; exit 1; }
cat <<MSG

PhoneKey installed. PAM was NOT modified, so password login is unchanged.
Next:
  1. Allow phones to reach the laptop:   sudo ufw allow 47821/tcp     (if ufw is active; same Wi-Fi network)
  2. Pair your phone:                    sudo phonekey pair
  3. Test (no PAM involved):             sudo phonekey test
  4. KEEP A ROOT SHELL OPEN (sudo -s) in another terminal, then:   sudo phonekey-pam enable sudo
  5. Open a NEW terminal and run:        sudo -k; sudo true        (approve on the phone, or wait and type password)
  Undo anytime:                          sudo phonekey-pam disable-all
MSG
