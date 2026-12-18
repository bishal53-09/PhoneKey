# Security model and threat model

Implemented as described unless listed under *Known limitations*. No independent security review has been done; the automated
tests cover the daemon and PAM paths (`tests/`), not the Android app on real hardware.

## Assets
1. Ability to obtain root / log in as the user on the laptop.
2. Phone approval private key (never exportable; biometric-gated).
3. The user's fingerprint — **never read, stored or transmitted by PhoneKey**; only Android's BiometricPrompt reports pass/fail
   to the Keystore, which then permits one signature.
4. Host identity key and device registry (root-owned files).

## Trust assumptions
Laptop kernel/root is not already compromised. Android OS and TEE/StrongBox enforce Keystore auth-binding. The user pairs in
person, in a trusted place. Out of scope: a compromised laptop root, a compromised phone OS/TEE, coercion.

## Threats and mitigations

| Threat | Mitigation |
|---|---|
| Attacker nearby on Bluetooth/Wi-Fi tries to log in | Proximity grants nothing; a fresh signature from a registered approval key is required |
| MITM during pairing | Cert fingerprint in QR (out-of-band), proof HMAC bound to TLS exporter, SAS confirmation, 120 s one-use session |
| Stolen/unlocked phone, no fingerprint | Key use needs a fresh strong-biometric auth per signature (`setUserAuthenticationRequired`, timeout 0, `CryptoObject`); PIN fallback **disabled** for this key |
| Attacker enrolls own fingerprint on stolen phone | `setInvalidatedByBiometricEnrollment(true)`: key becomes unusable; user must re-pair |
| Replay of a captured response | Single-use `request_id`, atomic consume before success, 30 s expiry, response bound to originating device connection |
| Response for a different action (e.g. login vs sudo, other host/user) | Signed payload binds purpose, host_id, host_name, target_user, device_id, nonce, request_id with domain separation |
| Malicious phone sends crafted data | Daemon rebuilds the payload from its own state; strict length-limited parsing; phone never supplies commands |
| Prompt fatigue / "approve without reading" | Phone UI shows host, purpose, user prominently; rate limits; denial backoff; no silent approvals |
| Local unprivileged user abusing the daemon | auth.sock only honors uid 0 via `SO_PEERCRED`; admin.sock 0600 root; systemd hardening (no new privs, private tmp, restricted syscalls/addresses) |
| Daemon crash locks user out | PAM treats daemon errors as "unavailable" → falls through to password; module is `sufficient` only |
| Revoked/lost phone | `phonekey revoke` takes effect immediately; connection dropped |
| Log leakage | Audit log records ids, outcome, timestamps — never nonces, signatures, or secrets |
| Weak randomness | OS CSPRNG only (`getrandom`; Android `SecureRandom`) |
| Downgrade | Fixed algorithms, `v:1` only; no negotiation in v1 |

## Verified by automated tests
Invalid/other-key/transport-key signatures, wrong purpose, wrong user, expired and late responses, replayed responses and
captured signatures, revoked devices (also mid-request), unenrolled user, unsupported services (never prompt), network drop and
recovery, multiple phones, rate limiting, pairing with wrong secret / declined SAS / reused session / wrong pinned certificate,
untrusted peer uid on both sockets, garbage/oversized frames, socket and key file modes, audit log free of nonces/signatures,
PAM fallback when the daemon is absent, crashes mid-request, or the phone is silent, PAM rejecting a socket served by an unexpected uid.

## Known limitations
- Wi-Fi LAN only; no BLE; both devices must reach each other on the network.
- Devices without hardware-backed Keystore are accepted only if policy allows; attestation result is recorded and shown.
- GDM/screen-lock integration with the GNOME keyring: a fingerprint login does not unlock the login keyring (no password is available).
  Documented as a limitation at Milestone 7.
- Android BiometricPrompt may be unavailable when the phone is locked or the app is killed; request then times out → password fallback.
- Strong attacker with root on the laptop can read the device registry (public keys only) and cannot forge signatures.
- The daemon is Python (a prototype language allowed by the project brief), run as the unprivileged `phonekey` user; a Rust rewrite is future work.
- `hardware_backed` is reported by the phone and not cryptographically attested (Keystore attestation is not verified).
- The host TLS private key and device registry are plain files readable only by the `phonekey` user (they hold no phone secrets; the host key is not a password-equivalent for sudo — approvals still need a phone signature — but it lets an attacker impersonate the laptop to the phone).
- No mDNS: if the laptop's IP changes, edit the address in the app.
- A second paired phone is a second way in: every phone enrolled for a user can approve that user's requests.
- Root on the laptop can add a device to the registry; this is inherent (root can also edit PAM).
- Android app untested on physical devices; installer and systemd hardening untested as root (see README).
