# PhoneKey Ubuntu component

- `daemon/phonekey/` – Python package: `protocol.py` (encodings), `core.py` (challenge lifecycle, rate limit), `store.py` (device registry, audit log, host cert), `server.py` (TLS + Unix sockets). `daemon/phonekeyd` launcher.
- `pam/pam_phonekey.c` – PAM module. Args: `socket=PATH server_uid=N timeout=SECS`.
- `cli/phonekey` – `status | pair | devices | revoke ID | test | logs`.
- `systemd/` – hardened unit and default config.

Config `/etc/phonekey/config.json` (root-owned, not group/world-writable): `port`, `challenge_ttl`, `bind`, `advertise_host`.
Dev run without root: `make dev`.
