# PhoneKey Android app

Kotlin, Jetpack Compose, `androidx.biometric` BiometricPrompt + CryptoObject, Android Keystore (StrongBox when available).

- `Keys.kt` – per-computer keys: transport (no auth) and approval (strong biometric every use, invalidated on enrollment change).
- `Protocol.kt` – wire encoding, byte-identical to the daemon (see `app/src/test`).
- `Net.kt` – pinned TLS 1.3, persistent session, pairing.
- `Approval.kt` – BiometricPrompt flow; cancel/error/expiry always means denial.
- `Hub.kt` – foreground service, notifications, request queue. `ui/Ui.kt` – all screens.

Build: `make apk` from the repo root (needs JDK 17/21 and the Android SDK) → `app/build/outputs/apk/debug/app-debug.apk`.
Tests: `make android-test`.
**Status:** compiles and passes JVM tests; not yet exercised on a device/emulator.
