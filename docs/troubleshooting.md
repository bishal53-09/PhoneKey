# Troubleshooting

| Symptom | Check |
|---|---|
| `phonekey: phonekeyd is not running` | `systemctl status phonekeyd`, `journalctl -u phonekeyd -e` |
| `permission denied: run with sudo` | The CLI only talks to the root-only admin socket; use `sudo phonekey ...` |
| App shows "Offline: failed to connect" | Same Wi-Fi? `sudo ufw status` (port 47821/tcp); laptop IP changed → edit the address in the app; `sudo phonekey status` shows port and certificate hash |
| App shows "session rejected" | The device was revoked on the laptop, or the laptop's state was reset: remove and re-pair |
| "certificate does not match" | Laptop host key regenerated (state deleted) or you are not talking to your laptop; re-pair |
| `sudo phonekey devices` says online but no prompt on sudo | `sudo phonekey logs`: `auth_unavailable` = phone not connected or not enrolled for that user; `rate_limited` = wait a minute |
| No prompt appears while screen is off | Disable battery optimisation for PhoneKey; allow notifications and full-screen intents |
| "key was invalidated" | A fingerprint was added/removed; re-pair |
| `sudo` hangs ~35 s then asks for password | Phone did not answer in time (expected fallback). Ensure the app is connected |
| Locked out of sudo | `su -` then `phonekey-pam disable-all`; or restore the backup in `/var/backups/phonekey/` |
| Daemon logs permission errors writing state | `/var/lib/phonekey` must belong to `phonekey` (systemd creates it); do not run the dev daemon as root against it |
| Gradle: "25.0.5.1" / unsupported Java | Use JDK 17/21: `make apk` already selects it |
