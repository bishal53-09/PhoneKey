# Installation (Ubuntu 24.04+; developed on 26.04)

## Requirements
- Ubuntu with systemd, Python 3.10+, gcc
- `sudo apt install python3-cryptography build-essential qrencode`   (`qrencode` is optional; shows the QR in the terminal)
- Android 11+ phone with an enrolled fingerprint (strong biometric); phone and laptop on the same network
- To build the app: Android SDK (`ANDROID_HOME`), **JDK 17 or 21** (Gradle 8.13 does not run on JDK 25), network access for Gradle dependencies

## Steps (or just run `./scripts/setup.sh`, which does all of this interactively)
1. `make check-deps && make test` — optional sanity check; needs no root and changes nothing.
2. `make install` — compiles `pam_phonekey.so`, creates the `phonekey` system user, installs to `/usr/lib/phonekey`,
   `/usr/bin/phonekey`, `/usr/sbin/phonekey-pam`, the PAM module directory, `/etc/phonekey/config.json` and
   `phonekeyd.service`, then starts the service. **No PAM file is modified.**
3. Open the port if you use ufw: `sudo ufw allow from 192.168.0.0/16 to any port 47821 proto tcp` (adjust to your LAN).
4. Install the app: `make apk && make apk-install` (USB debugging on), or copy `android/app/build/outputs/apk/debug/app-debug.apk` to the phone.
5. Pair: `sudo phonekey pair` (see [pairing.md](pairing.md)). Then `sudo phonekey test`.
6. Enable sudo integration, **with a second root shell already open** (`sudo -s` in another terminal; leave it):
   `make pam-sudo`. Then in a *new* terminal: `sudo -k; sudo true`. The phone prompts; if you ignore it, after the timeout
   (35 s) you get the normal password prompt.
7. GNOME "Authentication Required" dialogs (Software, Settings, pkexec) use a different PAM service: `make pam-polkit`. On Ubuntu 26.04 that service's config lives in `/usr/lib/pam.d`, so PhoneKey creates an override in `/etc/pam.d` and removes it again on disable.
8. Optional graphical login: `make pam-gdm` (see limits in security.md). Test by locking the session first; keep a TTY (Ctrl+Alt+F3) logged in.

## How PAM is edited
`phonekey-pam enable SERVICE` backs the file up to `/var/backups/phonekey/`, inserts
`auth sufficient pam_phonekey.so` just before `@include common-auth` between marker comments, verifies the result, and
atomically replaces the file. `sufficient` means PhoneKey can only add a way in: failure, denial, timeout, or a dead daemon
all continue to the password module.

## Recovery
- `sudo phonekey-pam disable-all` or `make pam-off`.
- If sudo itself is unusable: `su -` (root password) or boot to recovery, then run the command above, or restore
  `/var/backups/phonekey/<service>.<timestamp>.orig` over `/etc/pam.d/<service>`.
- Stop PhoneKey entirely: `sudo systemctl stop phonekeyd` — PAM then falls through to the password instantly.

## Uninstall
`make uninstall` (keeps paired devices/logs) or `make purge`. PAM lines are removed first; uninstall aborts if any
PAM file still references the module.

## Compatibility
Developed and automated-tested on Ubuntu 26.04 (Python 3.14, Linux-PAM 1.7). Other Ubuntu releases are expected to work but are **not tested**.
Wayland/X11 are irrelevant to PAM; GDM is the only display manager considered. Android: minSdk 30.
