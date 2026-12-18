# Pairing

1. `sudo phonekey pair [--user alice ...]` — opens a 120-second, single-use pairing session. `--user` lists the Linux users this
   phone may approve (default: the user who ran sudo). A phone can never approve for a user not listed.
2. In the app: Computers → Pair new computer → scan the QR (or paste the `phonekey://pair?...` link; tapping such a link also works).
   The QR holds the laptop's address, the SHA-256 of its TLS certificate and a one-time secret.
3. The phone connects with TLS 1.3 and **accepts only the certificate whose hash is in the QR**, then proves knowledge of the
   secret (HMAC bound to a server nonce), generating two Keystore keys: a transport key and a fingerprint-bound approval key.
4. Both screens show a 6-digit code. If they are identical, tap "Codes match" on the phone and answer `y` on the laptop.
   If they differ, reject — someone else may have scanned your QR.
5. The laptop stores the two public keys. Check with `sudo phonekey devices` (HW-KEY should say yes).

Changing network/IP: the app stores the address from the QR; edit it under Computers → (computer) → Address.
Revoke: `sudo phonekey revoke <DEVICE_ID prefix>` on the laptop (authoritative), and Remove in the app to delete the phone's keys.
Adding or removing a fingerprint on the phone invalidates the approval key (by design): re-pair.
