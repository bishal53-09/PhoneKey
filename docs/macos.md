# macOS

PhoneKey on a Mac: approve `sudo` in Terminal with your Android phone's fingerprint, over Wi-Fi. Same protocol, same phone app,
same security model as on Ubuntu (see [security.md](security.md)).

## What works / what does not (yet)

| | macOS |
|---|---|
| `sudo` approved by phone fingerprint | yes (PAM `auth sufficient`, in `/etc/pam.d/sudo_local`) |
| Wi-Fi link (phone and Mac on the same network) | yes |
| Bluetooth link | **no** (Linux only for now) |
| Lock the Mac from the phone / "screen locked" status | **no** (the phone hides these for a Mac) |
| Unlock screen / login window / System Settings prompts | **no** (macOS does not let third-party PAM modules into those) |
| Password and Touch ID | unchanged: they still work, PhoneKey only *adds* a way in |

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/bishal53-09/PhoneKey/main/get.sh | bash
```
The script detects macOS and runs the guided setup: Xcode command line tools, Python 3.10+ (Homebrew), `adb` and `qrencode`
(optional, Homebrew), build, launchd service, pairing, test, and — only after you confirm — the `sudo` integration.
Everything the installer creates:

| What | Where |
|---|---|
| launchd service | `/Library/LaunchDaemons/dev.phonekey.phonekeyd.plist` (label `dev.phonekey.phonekeyd`) |
| Daemon code + private Python venv | `/usr/local/lib/phonekey/` |
| `phonekey`, `phonekey-pam` commands | `/usr/local/bin/` |
| PAM module (universal arm64 + x86_64, ad-hoc signed) | `/usr/local/lib/pam/pam_phonekey.so` |
| Config (root-owned) | `/usr/local/etc/phonekey/config.json` |
| Keys, paired devices, audit log, sockets (0700) | `/var/db/phonekey/` |
| Service account | `_phonekey` (hidden, no shell, no home); the daemon runs as it, not as root |
| PAM change (only if you enable it) | `/etc/pam.d/sudo_local`, a drop-in Apple provides so updates do not overwrite it |

On macOS older than Sonoma (no `sudo_local`) it edits `/etc/pam.d/sudo` instead (backed up first; a macOS update may undo it).

## Safety

- The PhoneKey line is `auth sufficient`: it can only add a way in. If the phone is off, denies, or does not answer in about 35 s,
  `sudo` asks for your password (or Touch ID) as usual. A crashed or stopped daemon falls through instantly.
- Before enabling, open a second Terminal and run `sudo -s`; keep it open until you have tested.
- Undo: `sudo phonekey-pam disable-all` (removes only our lines, and deletes `sudo_local` if we created it). Full removal:
  `make uninstall` (keeps pairings) or `make purge` (deletes everything, including the `_phonekey` account).
- Recovery if Terminal is somehow unusable: boot to Recovery, open Terminal, and delete `/etc/pam.d/sudo_local`.

## How it was verified

Automated, on a real macOS runner in CI (GitHub Actions): the module builds for arm64 and x86_64; the daemon, CLI and protocol tests
pass; the PAM module is exercised through the real OpenPAM library against a daemon and a simulated phone (approve, deny, bad
signature, replay, timeout, daemon down, wrong server uid, unsupported service); the installer creates the service account and the
launchd service, the PAM drop-in is added and removed cleanly, and `uninstall --purge` leaves nothing behind.

**Not verified yet (needs a human with a Mac and a phone):** the real Android phone talking to a Mac, the macOS firewall prompt,
and the system `sudo` (an Apple-signed binary) loading the module on your macOS version. See the checklist in the pull request.

## Troubleshooting

- **Pairing times out**: System Settings → Network → Firewall → Options → allow incoming connections for Python (the installer
  adds the exception when the firewall is on). The phone and Mac must be on the same Wi-Fi (guest/"client isolation" networks block it).
- **`phonekeyd is not running`**: `sudo tail -30 /var/db/phonekey/daemon.log`, then `sudo launchctl kickstart -k system/dev.phonekey.phonekeyd`.
- **`sudo` never asks the phone**: `sudo phonekey status` must show your phone as connected; `cat /etc/pam.d/sudo_local` must show
  the PhoneKey block; `sudo phonekey logs -n 20` shows each request the module sent.
- **No Python 3.10+**: `brew install python`, or set `PHONEKEY_PYTHON=/path/to/python3`.
