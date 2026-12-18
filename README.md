# PhoneKey

Approve Ubuntu `sudo` (and optionally the GDM login screen) with your Android phone's fingerprint.

The fingerprint never leaves the phone. Android's Keystore releases one signature over a challenge only after BiometricPrompt
succeeds; the laptop verifies it against the public key stored at pairing. Your password always keeps working.

```
android/    Android app (Kotlin, Compose, BiometricPrompt, Keystore)
linux/      Ubuntu side: daemon (Python), pam/ (C PAM module), cli/, systemd/
protocol/   Specification + shared test vector both sides must reproduce
scripts/    install, uninstall, safe PAM enable/disable, dev daemon
tests/      protocol, integration (simulated phone + real libpam)
docs/       installation, pairing, security, architecture, troubleshooting
```

## Install (Ubuntu with systemd, or macOS; Android 11+ phone)

```bash
curl -fsSL https://raw.githubusercontent.com/bishal53-09/PhoneKey/main/get.sh | bash
```
The script detects your OS (Ubuntu / macOS — see [docs/macos.md](docs/macos.md) for what the Mac version covers). It downloads PhoneKey to `~/.local/share/phonekey` and starts a guided setup (it never runs anything privileged without asking).
Prefer to read it first: `curl -fsSL .../get.sh | less`, or `git clone https://github.com/bishal53-09/PhoneKey && cd PhoneKey && ./scripts/setup.sh`.

## Quick start (details: [docs/installation.md](docs/installation.md))

```sh
./scripts/setup.sh      # or: make setup
```
The guided script installs missing packages, builds and installs the Android app on your USB-connected phone (it walks you through
enabling USB debugging if needed and grants the app's permissions over adb), installs the daemon, opens the firewall for your LAN
(asks first), pairs the phone, tests an approval, and finally — only if you confirm — enables it for `sudo`. Re-run it any time; use
`--only phone` (or `deps,build,apk,phone,daemon,firewall,pair,test,sudo`) to repeat just some steps.

Then: `sudo -k; sudo apt update` → the fingerprint prompt opens on the phone. Undo: `make pam-off`. `make help` lists every target.

**Transports:** Wi-Fi (same network) and Bluetooth (RFCOMM, no shared network needed). The app tries Wi-Fi first and falls back to
Bluetooth; both carry the same pinned TLS 1.3 session, so Bluetooth is no less secure and needs no OS-level Bluetooth pairing.

## Status — read this before trusting it

| Area | State |
|---|---|
| Protocol, daemon, CLI, PAM module | Implemented; **53 automated tests pass** (simulated phone, real libpam). Daemon is Python, not Rust (Rust could not be installed in the build environment). |
| Android app | Implemented. Builds, 7 JVM unit tests pass. **Verified on one physical phone (Samsung SM-S948B, Android 17 / SDK 37):** pairing via QR, fingerprint approval, `sudo` approval. Three real-device bugs were found and fixed that the simulator could not catch (startup crash from an old `fragment` dependency, mobile-data routing, network write on the UI thread). Other phones, the reject/cancel/timeout paths on-device, and the screen-off notification are untested. |
| Installer / systemd unit | `make install` ran as root on Ubuntu 26.04; daemon runs hardened as user `phonekey`. Uninstall not yet exercised. |
| macOS | Wi-Fi + `sudo` only (no Bluetooth, no lock/unlock). Verified in CI on a real macOS runner (build for arm64 + x86_64, tests, real OpenPAM, launchd install/uninstall). **Not yet tested with a real phone on a Mac.** See [docs/macos.md](docs/macos.md). |
| sudo integration | `make pam-sudo` verified with real `sudo`. |
| Graphical auth dialogs (polkit) | `make pam-polkit`; PAM-file handling tested in a sandbox. **Real-dialog test pending.** |
| Lock-screen unlock | `make pam-gdm`: when you already have a session, the `gdm-password` prompt asks the phone (purpose `unlock`). Logic tested with simulated phone + real libpam; **not yet tested on a real lock screen**. The boot login screen stays password-only by default (`allow_login` opt-in) because it cannot unlock the keyring. |
| Lock from phone | "Lock this computer" button plus live "Screen locked/unlocked" status on the Computers screen (from logind `LockedHint`); fixed command, rate limited, tested with simulated phone. **Needs `make install` (polkit rule) and a real-laptop test.** |
| Rich prompts | `sudo` approvals show the command line on the phone (signed into the request, `AUTH-V2`). Verified by tests; on-device look not yet confirmed. polkit dialogs show no command (polkit does not pass one). |
| Bluetooth | Verified on hardware: with the phone's Wi-Fi off, the app connects to the laptop over RFCOMM and establishes the authenticated TLS session ("Connected via Bluetooth"). A full fingerprint approval over Bluetooth is pending the user's test. |
| mDNS discovery | Not implemented; the QR carries the laptop's address (edit it in the app if the IP changes). |

Do the first sudo test with a spare root shell open. See [docs/security.md](docs/security.md) for the threat model and known limits.

License: not chosen yet (`LICENSE` is a placeholder).

## License

Apache-2.0 — see [LICENSE](LICENSE). Copyright 2026 Bishal Adhikari.
