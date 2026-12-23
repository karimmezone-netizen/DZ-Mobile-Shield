# DZ Mobile Shield

**Android local-first security assistant — Algeria / BaridiMob risk focus**

DZ Mobile Shield is a native Android project written in Kotlin and Jetpack Compose. It inventories installed applications, reviews selected high-risk Android capabilities, calculates transparent heuristic risk scores, stores scan history locally, imports offline signed threat feeds, and can optionally filter ordinary UDP DNS queries through Android `VpnService`.

> **Important status:** this repository is a development build. The source has not yet been built or tested on an Android SDK / physical device in the environment that prepared this ZIP. GitHub Actions is configured to perform the first reproducible Android build and test run. Do not treat this version as a certified antivirus or as a guarantee against financial fraud.

## Privacy and network behavior

- App inventory, APK hashing, risk scoring, threat matching, scan history and recovery guidance are processed locally.
- No project-owned server, account, analytics SDK, advertising SDK, telemetry or cloud upload is implemented.
- No SMS, OTP, contacts, passwords, keystrokes or banking screen contents are collected.
- Optional Network Guard is a **DNS filter**, not a full traffic firewall. It routes the virtual DNS endpoints through a local VPN interface. Permitted DNS queries are forwarded to the selected external DNS resolver (default `1.1.1.1`); blocked queries are answered locally. DNS names therefore become visible to that resolver.
- HTTPS/TLS is not decrypted. DoH, DoT, hard-coded IP connections and other bypass paths are outside the current DNS filter's visibility.
- The app does not silently uninstall or disable other apps. It guides the user to Android settings.

## Modules

- `:app` — Android entry point, app manifest, optional 12-hour WorkManager scan.
- `:core` — security models, hashing and device environment detection.
- `:database` — Room database and local persistence. No synthetic threat feed is seeded into production.
- `:security` — app scanner, permission analyzer, anti-stealth heuristics, risk engine and scan coordinator.
- `:network` — local DNS filtering and VPN service.
- `:threat-intelligence` — signed `.dzdb` importer and ECDSA verification.
- `:recovery` — recovery guides and Android settings shortcuts.
- `:ui` — Compose Material 3 screens, Arabic RTL / French / English.
- `:tests` — Robolectric and unit test sources.
- `:test-apps:harmless-simulator` — inert QA fixture; it does not hide itself, draw overlays or request sensitive privileges.

## Build

Requirements: JDK 17, Android SDK Platform 35 and Android Build Tools 35.0.0. The `gradlew` bootstrap script downloads the pinned Gradle 8.9 distribution from the official Gradle distribution host on first use.

```bash
./gradlew :app:assembleDebug
./gradlew :test-apps:harmless-simulator:assembleDebug
./gradlew testDebugUnitTest
./gradlew :app:lintDebug
```

The debug APK is expected at `app/build/outputs/apk/debug/app-debug.apk` after a successful build. This archive does not include a prebuilt APK.

## Threat feed

No fabricated Algerian malware indicators or unsigned sample feed is shipped. The local database starts empty until a valid `.dzdb` feed is imported. Feed signing keys must be controlled by the project maintainer; never put private signing keys in the APK or GitHub repository. The embedded public verification key is a development trust anchor and must be formally assigned/rotated before public release.

## Android permissions and Play policy

`QUERY_ALL_PACKAGES` is used for the app-inventory security feature. Google Play distribution requires policy eligibility and a declaration; sideloaded distribution does not remove the need to explain this permission to users. `INTERNET` is used only for the optional upstream DNS forwarding path. `VpnService` requires explicit Android system consent.

## Release checklist

See `docs/RELEASE_CHECKLIST.md`, `docs/IMPLEMENTATION_STATUS.md`, `LIMITATIONS.md`, `PERMISSIONS.md`, `PRIVACY.md` and `SECURITY.md`. GitHub Actions builds the debug app and inert fixture, runs unit tests and Android lint. Physical-device validation on Android 11–16, especially Xiaomi / Redmi HyperOS, remains required.
