# Independent Security and Engineering Audit — DZ Mobile Shield

This guide is for an independent review of the repository. Treat source claims as hypotheses to verify, not as proof of runtime behavior.

## 1. Architecture

- `:app`: Android application entry point, Manifest, release/debug configuration and periodic WorkManager scan.
- `:core`: security models, hashing and device environment detection.
- `:database`: Room persistence for threat intelligence, allowlist, scan history and DNS logs. Production DB starts empty; synthetic seed data was removed.
- `:security`: installed-app scanner, permission analyzer, anti-stealth heuristics, risk engine and scan coordinator.
- `:network`: DNS packet codec, local DNS filter and Android `VpnService`.
- `:threat-intelligence`: bounded `.dzdb` importer, SHA-256 and ECDSA verification, monotonic version checks and import journal.
- `:recovery`: recovery guidance and Android settings shortcuts.
- `:ui`: Jetpack Compose screens, language and theme state.
- `:tests`: unit and Robolectric test sources.
- `:test-apps:harmless-simulator`: inert QA fixture with no sensitive permissions or stealth behavior.

## 2. Highest-priority audit questions

1. **Manifest and Android policy**: inspect the merged manifest. Verify `QUERY_ALL_PACKAGES` justification, `INTERNET` use, `FOREGROUND_SERVICE_SPECIAL_USE`, `POST_NOTIFICATIONS`, VPN service declaration, backup behavior, exported components and Google Play eligibility.
2. **Scanner completeness**: test package visibility on Android 11–16, updated system apps, multiple users / work profiles, launcher-less legitimate apps, signing certificate rotation, APK hashing performance and OEM restrictions.
3. **Risk engine**: verify exact feed matches cannot be suppressed by allowlisting; test false positives for official postal/banking apps, accessibility tools, password managers and OEM components. Confirm heuristic scores are not represented as probability or proof.
4. **DNS codec**: fuzz IPv4 options, fragment flags, IPv6 extension chains, UDP length fields, malformed QNAMEs, DNS response flags and checksum correctness. Current parser intentionally rejects IPv4/IPv6 fragments and unsupported IPv6 extension types.
5. **VPN service**: test socket protection, upstream source/port/transaction validation, timeout behavior, resolver changes, IPv4/IPv6 routing, network handover, app exclusion and stop/restart lifecycle. Verify no DNS recursion or leak.
6. **DNS attribution**: DNS queries are currently logged globally; per-app UID attribution is not integrated into the risk engine. Do not claim that a domain lookup identifies the requesting app.
7. **Threat-feed importer**: audit signer key ID pinning, key ownership/rotation, payload schema validation, bounded streaming reads, concurrent imports, rollback checks, Room transaction behavior and journal recovery.
8. **Privacy**: confirm no analytics, crash reporting, remote API, data upload, credential collection, notification scraping, Accessibility service, overlay permission, root or TLS interception.
9. **Background work**: verify WorkManager's 12-hour periodic scan, battery constraints, no-network constraint, behavior after reboot and OEM battery restrictions.
10. **UI**: test Arabic RTL, French and English; accessibility labels; large fonts; small screens; and honest protection status when modules are unavailable.

## 3. Known limitations

- This is a development security assistant, not a certified antivirus.
- It cannot guarantee detection of all keyloggers, fake update screens, credential theft or novel malware.
- DNS filtering covers ordinary UDP DNS only. DoH, DoT, hard-coded IPs and other bypasses remain.
- Allowed DNS queries are forwarded to an external resolver (default `1.1.1.1`), which can observe queried names.
- DNS logs are not attributed to the originating app UID in the scan coordinator.
- No validated Algerian threat-intelligence feed is included. The database is empty until a trusted signed feed is imported.
- `QUERY_ALL_PACKAGES` is policy-restricted for Google Play.
- Physical-device and Xiaomi / Redmi HyperOS validation remains mandatory.

## 4. Build and test evidence

Run:

```bash
./gradlew :app:assembleDebug :test-apps:harmless-simulator:assembleDebug
./gradlew testDebugUnitTest
./gradlew :app:lintDebug
```

Do not claim the project is built or tested until the workflow completes and its reports are inspected. A successful build does not prove VPN correctness or security effectiveness; test on supported physical devices.
