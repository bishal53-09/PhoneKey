# PhoneKey Protocol Specification — v1 (draft, Milestone 1)

Status: **implemented** by `linux/daemon` (Python) and `android/` (Kotlin). The signed payload (§5), pairing proof and SAS are
checked byte-for-byte against each other by tests on both sides (`examples/auth-v2.json`; Python and Kotlin unit tests).
Changes from the first draft are marked *(v1 as built)*.

## 1. Roles and keys

| Key | Where | Algorithm | Purpose | User auth |
|---|---|---|---|---|
| Host identity | Laptop, `/var/lib/phonekey/` (root 0600) | ECDSA P-256, self-signed X.509 | TLS server identity | none |
| Phone **transport** key | Android Keystore | ECDSA P-256 | Authenticates the background session *(v1 as built: signed in-band proof, not a TLS client certificate)* | none |
| Phone **approval** key | Android Keystore (StrongBox if available, else TEE) | ECDSA P-256, SHA-256 | Signs challenges | **required per use**, biometric strong only, invalidated on new enrollment |

Why two phone keys: the transport channel must stay up in the background without a fingerprint, so its key cannot be
biometric-bound. Approvals must be, so they use a separate key. Both public keys are registered at pairing.

## 2. Transport

v1 transport: **TLS 1.3 over TCP (LAN/Wi-Fi)**, mutually authenticated by pinned self-signed certificates.
The phone dials the laptop (outbound from phone; works behind phone NAT) and keeps the connection open from a foreground
service; the daemon pushes challenges on it. Discovery: mDNS `_phonekey._tcp`, plus the address in the pairing QR.
mDNS/IP is a hint only; trust comes solely from pinned keys.

BLE is a later transport carrying the same framed messages inside an LE Secure Connections–encrypted link (not v1).

Framing: 4-byte big-endian length, then a UTF-8 JSON message, max 16 KiB. Unknown `type` → close connection.
Every message: `{"v":1,"type":"...", ...}`. Parsers must reject unknown fields in signed contexts and
oversized/malformed input before any allocation proportional to claimed length.

## 3. Pairing (QR + short authentication string)

1. `phonekey pair` asks the daemon to open a pairing session: 128-bit random `pairing_secret`, `session_id`,
   expiry 120 s, one use. The CLI renders a QR containing
   `phonekey://pair?v=1&host=<ip:port>&fp=<sha256 of host cert, hex>&sid=<hex>&sec=<base64url>&name=<host name>`.
2. Phone scans, opens TLS, **verifies the server cert SHA-256 equals `fp`** (the QR is the out-of-band channel).
   A passive or active network attacker cannot MITM because the fingerprint is not on the network.
3. Server → phone `hello{server_nonce (32B), host_id, host_name}`. Phone → `pair_request`:
   `{sid, device_name, transport_pub, approval_pub (SPKI DER, base64url), hardware_backed, proof}` where
   `proof = HMAC-SHA256(pairing_secret, "PHONEKEY-PAIR-V1" || server_nonce || host_cert_sha256 || lp(transport_pub) || lp(approval_pub))`.
   *(v1 as built: bound to a server nonce and the pinned certificate fingerprint instead of a TLS exporter, which Python's `ssl`
   module does not expose.)* The secret itself is never sent.
4. Daemon verifies `proof` (constant time), session unexpired and unused, then burns the session (success or fail; max 3 attempts → burn).
   `hardware_backed` is **self-reported** by the phone *(v1 as built: Keystore attestation chains are not verified yet, so a
   malicious paired app could lie about it; it is informational only)*.
5. **SAS confirmation**: both sides derive a 6-digit code from `HMAC-SHA256(pairing_secret, "PHONEKEY-SAS-V1" || server_nonce || lp(transport_pub) || lp(approval_pub))` (first 4 bytes, big-endian, mod 10^6)
   and display it. User confirms they match on both devices (`phonekey pair` prompt + phone button). This guards against a
   leaked/shoulder-surfed QR being scanned by someone else first.
6. On confirm (`pair_confirm{ok:true}` from the phone **and** `y` at the laptop prompt), daemon stores `{device_id (random 16B), name, transport_pub, approval_pub, users, hardware_backed, created_at}` — `users` is the list of Linux users this phone may approve (`phonekey pair --user`, default the invoking user) — and replies
   `pair_ok{device_id, host_id, host_name}`; phone stores `{host_id, host_name, cert fp}`. Either side can abort; no partial record persists.

### Session (after pairing) *(v1 as built)*
Phone opens TLS (pinned cert), receives `hello`, sends `session_proof{device_id, sig}` where `sig` is the transport key's ECDSA
signature over `"PHONEKEY-SESSION-V1" || server_nonce || host_cert_sha256 || device_id`. Server replies `session_ok`.
A new session for the same device replaces the old one. Idle limit 90 s; the phone sends `ping` every 30 s.
Server may send `auth_challenge`, `auth_cancel{request_id}` and `revoked`.

## 4. Authentication flow

1. PAM module → daemon (Unix socket): `{op:"auth", user, service, detail, session}` (`detail`: the PAM process's own command line, used only for `sudo`, sanitised and truncated by the daemon; `session`: the user has a live GNOME session). The **daemon** maps `service` to a purpose (`sudo`→sudo, `gdm-password`→**unlock** if `session` is true (the lock screen) else login — and login is `unsupported` (password) unless the admin sets `allow_login`, because a phone login cannot unlock the GNOME keyring; `gnome-screensaver`→unlock, `polkit-1`→polkit; anything else is `unsupported` and never prompts) and only considers phones whose `users` include `user`. For each such connected phone it creates a request:
   `request_id` (16B CSPRNG), `nonce` (32B CSPRNG), `host_id`, `host_name`, `purpose`, `target_user`,
   `issued_at`, `expires_at = issued_at + 30 s`, for each candidate device.
2. Daemon → phone (`auth_challenge`): all payload fields + `device_id`. Held in memory only, state `pending`.
3. Phone shows host name, purpose, target user, time; user taps Approve → `BiometricPrompt` with a `CryptoObject(Signature)`
   initialised with the approval key. Reject / cancel / lockout / timeout → `auth_response{result:"denied"}` (or nothing).
4. On success the phone signs the §5 payload and sends `auth_response{request_id, result:"approved", signature (DER b64)}`.
5. Daemon: looks up request by `request_id` **and** connection's `device_id` (a response from another device is rejected);
   requires state `pending`; requires `now < expires_at`; rebuilds the payload **from its own stored copy** (never from phone data);
   verifies ECDSA signature; atomically moves state to `consumed` (single-use) *before* replying success.
6. Daemon → PAM: `{"result":"ok"}` | `denied` | `timeout` | `unavailable` | `ratelimited` | `unsupported`. Anything but `ok` ⇒ PAM falls through to password. With several phones the first valid approval wins and the others receive `auth_cancel`; `denied` is returned only when every phone denied or failed.
Responses for unknown, expired, consumed, or cancelled requests are dropped and logged (no secrets).

Rate limiting *(as built)*: ≤ 10 requests/min per target user and per device; after 3 consecutive failures the user is blocked with exponential backoff (2 s … 60 s);
requests for a user with no enrolled device return `unavailable` immediately.

### Lock state and lock request
The daemon (while a phone is connected) polls systemd-logind and sends `lock_state{state}` — `locked`, `unlocked`, `none` (login screen) or `unknown` — right after `session_ok` and on every change.

#### Lock request
An authenticated session may send `{type:"lock"}`; the daemon runs a fixed, configured command (default `loginctl lock-sessions`) and replies
`lock_result{ok, reason?}`. No fingerprint is required (locking cannot grant access), nothing from the phone reaches the command line, it is
rate limited, audited (`lock_requested`/`lock_refused`) and can be turned off with `allow_phone_lock: false`. The phone can never *unlock* this way.

## 5. Signed payload encoding (`AUTH-V2`)

`msg = "PHONEKEY-AUTH-V2"` (16 ASCII bytes, no NUL) followed by fields in this fixed order. Variable fields are
`u32 big-endian length || bytes`; times are `u64` big-endian Unix seconds with no length prefix.

| # | Field | Encoding |
|---|---|---|
| 1 | request_id | lp, 16 bytes |
| 2 | nonce | lp, 32 bytes |
| 3 | host_id | lp, 16 bytes |
| 4 | host_name | lp, UTF-8, ≤ 64 bytes |
| 5 | device_id | lp, 16 bytes |
| 6 | purpose | lp, UTF-8, one of `sudo`, `login`, `unlock`, `polkit` |
| 7 | target_user | lp, UTF-8, ≤ 32 bytes |
| 8 | detail | lp, UTF-8, ≤ 160 bytes, **display-only** (may be empty) |
| 9 | issued_at | u64 |
| 10 | expires_at | u64 |

Signature: ECDSA P-256 over SHA-256(msg) (`SHA256withECDSA`), ASN.1 DER. Verifiers must check lengths of fixed fields,
accept any valid DER signature (no low-S requirement); replay safety comes from the single-use `request_id`, not signature uniqueness.
The domain prefix and length-prefixing prevent cross-protocol use and field-boundary ambiguity. The phone must
display exactly `host_name`, `purpose`, `target_user` and `detail` it signs. `detail` is context for the human (for `sudo`: the command line, e.g. `sudo apt update`); it is never interpreted or executed by anyone. Because it is inside the signature, the daemon can prove the phone approved exactly the text it showed.

Conformance: `examples/auth-v2.json` gives field values, expected `signed_payload_hex`, public key, and a valid signature.
Both the Rust and Kotlin implementations must reproduce the bytes and verify the signature.

## 6. Revocation

`phonekey revoke ID` deletes the device record (and closes its connection) atomically; later responses fail lookup.
The phone can also remove a host locally; this does not revoke on the laptop (laptop is authoritative for acceptance).

## 7. Local IPC (PAM ⇄ daemon)

Auth socket `/run/phonekey/auth.sock`: mode 0666 so any PAM service can connect, but the daemon reads `SO_PEERCRED`
and **only accepts auth requests from uid 0** (sudo, gdm and polkit helpers run PAM as root); everything else is closed
without a reply. Admin socket `/run/phonekey/admin.sock` (pair, devices, revoke, logs): owner root, mode 0600.
Messages are length-prefixed JSON, ≤ 4 KiB, 1 request per connection.
