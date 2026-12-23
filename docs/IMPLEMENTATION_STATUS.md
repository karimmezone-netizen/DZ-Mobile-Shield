# Implementation Status — DZ Mobile Shield

This matrix describes the repository source, not a successful runtime certification. The ZIP was prepared without an installed Android SDK or Gradle distribution, so no Android build, emulator run, or physical-device test is claimed. GitHub Actions is configured to run these checks after upload.

| Area | Repository status | Remaining verification / gap |
|---|---|---|
| Android project structure | App module, library modules, Gradle bootstrap, CI workflow added | First CI build must confirm dependency and Kotlin compilation |
| App inventory | Scanner source exists and requests package metadata through Android APIs | Verify complete visibility with `QUERY_ALL_PACKAGES` on Android 11–16 and Play policy eligibility |
| Anti-stealth | Launcher absence, selected permission and naming heuristics exist | Cannot prove malicious intent or observe every fake update screen |
| Permission analysis | Accessibility / overlay / admin / selected sensitive permissions are assessed | Validate false positives and OEM-specific visibility |
| Risk scoring | Weighted transparent score; allowlist no longer suppresses verified feed matches; unknown installer is weak heuristic | Add regression coverage for every indicator and calibrate against real benign apps |
| Threat database | Room entities / DAOs persist locally; production seeding of synthetic threats removed | No real Algerian feed is included; trust-anchor key ownership and feed schema need formal review |
| `.dzdb` importer | SHA-256 + ECDSA P-256 verification and rollback checks exist; SAF reads are bounded to 10 MiB | Test malformed payloads, concurrent imports, key rotation, and interrupted import on device |
| DNS packet codec | IPv4/IPv6 UDP parsing; IPv4 fragments and IPv6 fragments rejected; common IPv6 extension headers walked; SERVFAIL response added | Run fuzz/property tests and verify checksum/length handling |
| VPN DNS guard | Local TUN service and protected UDP upstream forwarding exist; source/port/transaction checks added | Physical-device test; DoH/DoT and direct-IP bypasses remain; app UID attribution not wired to risk engine |
| Recovery assistant | EN / FR / AR guidance and Android settings shortcuts exist | Review on Xiaomi / Redmi HyperOS variants |
| UI | Compose screens and RTL/LTR theme support exist | Accessibility, localization completeness, screen-size and usability review |
| Periodic scan | WorkManager 12-hour periodic scan with battery-not-low and no-network constraint | WorkManager is opportunistic; OEM battery management can delay it |
| QA fixture | Separate inert test app exists | It does not simulate overlays, hidden launchers or Accessibility abuse; use controlled instrumented tests for those cases |
| Release APK | Not included | Build in CI; configure release signing locally with environment variables |

## Critical product boundary

This is a security assistant / heuristic scanner, not a certified antivirus. It cannot guarantee detection of every keylogger, credential stealer, fake system screen, network channel or new malware family. Do not claim BaridiMob-specific protection is complete until a vetted Algerian threat feed and controlled test corpus exist.
