# Releasing

1. Make sure CI is green on `main`.
2. `git tag v0.1.0 && git push origin v0.1.0` — the **Release** workflow tests, builds the app and publishes `phonekey.apk` +
   `phonekey.apk.sha256` on the GitHub release. `scripts/setup.sh` downloads these (and verifies the checksum) for people who
   have no Android build tools, using `releases/latest/download/`.

## Signing (not set up yet)
The workflow currently publishes an APK signed with a throw-away CI **debug** key, which Android treats as a different app
author on every build: users must uninstall (losing their pairing) before installing the next release. Before promoting the app
to real users, create a release keystore **kept offline by the maintainer**, store it as repository secrets, and extend
`release.yml` to run `zipalign` + `apksigner` with it. Never commit a keystore (`*.keystore`/`*.jks` are git-ignored):
anyone holding the key could ship an "update" that reads the app's paired keys.

Integrity note: the checksum file lives in the same release as the APK, so it detects corruption, not a compromised release.
