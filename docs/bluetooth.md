# Bluetooth transport

- **Daemon** (`linux/daemon/phonekey/bt.py`): registers an RFCOMM service (UUID `7c3e2a10-4b1f-4f6e-9a55-0d6b6f1a9e42`) with BlueZ over
  D-Bus (`ProfileManager1.RegisterProfile`, no authentication/bonding required). BlueZ passes each accepted connection to the daemon as an
  fd, which then runs the normal pinned-TLS 1.3 server (`Daemon.accept_bt`). Needs `bluez`, `python3-dbus`, `python3-gi`; if absent, the daemon
  logs a warning and keeps serving Wi-Fi. `phonekey status` shows the adapter address or `unavailable`. Disable with `"bluetooth": false` in `/etc/phonekey/config.json`.
- **App** (`BtTransport` in `Net.kt`): connects with `createInsecureRfcommSocketToServiceRecord`, relays the stream to a one-shot loopback port and runs the same
  pinned-TLS code over it. Order: last working transport first, then the other. The laptop's Bluetooth address arrives inside the authenticated session
  (and in the pairing QR); it is never taken from an unauthenticated source.
- **Security:** the Bluetooth link is not trusted and not encrypted at the link layer by us; confidentiality, authentication of the laptop (pinned
  certificate) and of the phone (session proof, approval signatures) all come from the TLS/application layer, identical to Wi-Fi. Anyone in Bluetooth
  range can open the RFCOMM channel, as anyone on the LAN can open the TCP port; they get only a TLS handshake that fails without the right keys.
- **Requirements:** laptop Bluetooth powered; phone Bluetooth on and in range (~10 m); BLUETOOTH_CONNECT permission granted on the phone.

## Lessons from the first hardware bring-up
- BlueZ registers a vendor-UUID profile but opens **no RFCOMM listener unless `Channel` is set** (we use 22). Symptom on Android: `read failed, socket might closed or timeout, read ret: -1`.
- Android: don't call `cancelDiscovery()` (needs `BLUETOOTH_SCAN`); bind the loopback relay to **127.0.0.1 explicitly** (`getLoopbackAddress()` can be `::1`).
- No OS-level Bluetooth pairing/bonding is needed.

## Testing
Automated: `tests/integration/test_bluetooth.py` (pairing, approval, bad signature, replacement of sessions, garbage and wrong pin over a stream handed to `accept_bt`).
Real hardware: see the status line in README.
