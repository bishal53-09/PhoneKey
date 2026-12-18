# Architecture

```
 Android phone                                   Ubuntu laptop
┌───────────────────────────┐   TLS 1.3 mTLS    ┌─────────────────────────────────────────┐
│ android/ (Kotlin/Compose) │◄─────────────────►│ linux/daemon  phonekeyd (root, systemd) │
│  • Keystore: transport key│  pinned certs     │  • transport + pairing                  │
│  • Keystore: approval key │                   │  • challenge gen / signature verify     │
│    (biometric-bound)      │                   │  • device store, audit log, rate limit  │
│  • BiometricPrompt+Crypto │                   └───────▲───────────────▲─────────────────┘
└───────────────────────────┘          auth.sock (uid 0)│               │admin.sock (root 0600)
                                          ┌─────────────┴───┐     ┌─────┴──────────┐
                                          │ linux/pam       │     │ linux/cli      │
                                          │ pam_phonekey.so │     │ phonekey ...   │
                                          └─────────────────┘     └────────────────┘
```

## Repository layout (decision: two self-contained subprojects)

| Path | What | Build |
|---|---|---|
| `android/` | Android app (own Gradle project) | Gradle / Android SDK |
| `linux/` | Ubuntu side: `daemon/`, `pam/`, `cli/`, `systemd/` | Cargo workspace (daemon, cli, pam as `cdylib`) |
| `protocol/` | Spec + shared test vectors both sides must pass | — |
| `tests/` | Cross-component protocol/security/integration tests incl. simulated phone | pytest + cargo |

The only coupling between `android/` and `linux/` is `protocol/`.

## Decisions

- **Python daemon** (the brief allows Python for prototypes). Rust/Cargo could not be installed in the build environment, and
  the daemon needs only `ssl`, `asyncio` and `cryptography`. It runs as the unprivileged `phonekey` user under a hardened
  systemd unit. The protocol is language-neutral, so a Rust port can reuse `protocol/` and `tests/`.
- **PAM module in C** (~200 lines): connects to the Unix socket, checks the peer is the `phonekey` uid, sends user+service,
  accepts only the exact reply `{"result":"ok"}`. No crypto, no networking. Builds without `libpam0g-dev` using the bundled ABI header.
- **Wi-Fi first, BLE later.** Standard TLS 1.3 with certificate pinning; phone connects out and holds the session from a foreground service.
- **Daemon decides everything**: it maps PAM service→purpose, checks which phones may approve which Linux user, rebuilds the signed payload from its own state.
- **Fail-open to password, never fail-closed**: PAM module is `sufficient`; every error returns an "unavailable"/ignore code.

## Milestones and status

| # | Milestone | Status |
|---|---|---|
| 1 | Architecture, threat model, protocol spec | Done |
| 2 | Android biometric signing | Done in code; builds; unit-tested on JVM; **not run on a device** |
| 3 | Daemon + verification | Done, tested |
| 4 | Pairing + transport | Done, tested with simulated phone |
| 5 | CLI | Done, tested |
| 6 | PAM for sudo | Module done, tested through real libpam; **real `sudo` not exercised** |
| 7 | GDM | PAM enable script only; untested |
| 8 | Tests, docs, installer | Tests + docs done; installer unexecuted as root |
