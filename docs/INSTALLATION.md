# Installation and device validation

## Build the debug APK

1. Install JDK 17 and Android SDK Platform 35 / Build Tools 35.0.0.
2. Open this repository root in a recent Android Studio, or run:
   ```bash
   ./gradlew :app:assembleDebug
   ```
3. Install `app/build/outputs/apk/debug/app-debug.apk` only after the build succeeds. No APK is included in this source archive.
4. Review the permission prompts. `QUERY_ALL_PACKAGES` enables installed-app inventory; `VpnService` requires separate Android consent.

## Xiaomi / Redmi HyperOS

For reliable scheduled scans, review the app's Battery Saver / Background autostart settings. WorkManager is opportunistic and HyperOS may delay background work. Manual scans remain available.

## Network Guard

Network Guard is optional. When enabled, it uses a local Android VPN interface to filter UDP DNS only. Allowed DNS queries are forwarded to the configured resolver (default `1.1.1.1`), so DNS queries are visible to that resolver. It does not decrypt HTTPS, inspect passwords, or block every network channel. Stop it from the in-app control or Android VPN settings.

## Threat feed

The production database starts empty. Import only a `.dzdb` file from a trusted maintainer whose public signing key is pinned in the app. No sample database or private signing key is included.
