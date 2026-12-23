# Verification Report — DZ Mobile Shield Source Archive

## Checks actually executed while preparing this archive

- Parsed every XML file with Python's XML parser: passed.
- Parsed `gradle/libs.versions.toml` with Python `tomllib`: passed.
- Checked module build-file presence for all ten included Gradle modules: passed.
- Ran `bash -n gradlew`: passed.
- Compiled the standalone `DnsPacketCodec.kt` source with the installed Kotlin compiler: passed.
- Ran a standalone DNS codec smoke check for QNAME parsing and SERVFAIL response flags: passed.

## Checks not executed

- Full Android Gradle build: not executed. No Gradle distribution or Android SDK is installed in the preparation environment, and network access to download Gradle was unavailable.
- Android Lint: not executed.
- JUnit / Robolectric test suite: source tests are included but were not run here.
- APK installation, Android VPN routing, WorkManager scheduling, Android 11–16 behavior, and Xiaomi / Redmi HyperOS behavior: not tested on a device.
- Release signing and production threat-feed signing: not performed.

## Included automated test sources

- `network/src/test/.../DnsPacketCodecTest.kt` — DNS parsing and SERVFAIL response checks.
- `tests/src/test/.../RiskEngineTest.kt` — allowlist must not suppress a verified threat-feed package match.
- `tests/src/test/.../DzdbImporterAndCryptoTest.kt` — Robolectric / Room tests for signed import, rollback, tampered signature and interrupted import recovery.

GitHub Actions is configured to run debug builds, tests and Android lint. Its first run is the required next verification gate. A green CI run still does not replace physical-device VPN and HyperOS testing.
