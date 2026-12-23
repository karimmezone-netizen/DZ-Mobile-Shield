# Build Instructions

## Prerequisites
- JDK 17
- Android SDK Platform 35 and Build Tools 35.0.0
- Internet access for the first Gradle distribution and Maven dependency download

The repository pins Gradle 8.9 in `gradle/wrapper/gradle-wrapper.properties`. `gradlew` / `gradlew.bat` bootstrap that official distribution on first run.

## Build and verify

```bash
./gradlew :app:assembleDebug :test-apps:harmless-simulator:assembleDebug
./gradlew testDebugUnitTest
./gradlew :app:lintDebug
```

Debug APK output: `app/build/outputs/apk/debug/app-debug.apk`. Safe fixture APK output: `test-apps/harmless-simulator/build/outputs/apk/debug/harmless-simulator-debug.apk`.

## Release signing

Provide these environment variables locally (never commit a keystore or passwords):

```bash
export DZ_KEYSTORE_PATH=/secure/path/release.jks
export DZ_KEYSTORE_PASSWORD='...'
export DZ_KEY_ALIAS='...'
export DZ_KEY_PASSWORD='...'
./gradlew :app:assembleRelease
```

Without all four variables, the release variant is not signed by this project.

## Threat feed key management

`tools/sign_dzdb.py` can generate a keypair and sign a feed. Keep the private key offline and outside GitHub. Before public release, formally provision a production public key and update `EMBEDDED_PUBLIC_KEY_DER_BASE64`; test key rotation and rollback protections. Do not use a developer's ad-hoc key as a production trust root.
