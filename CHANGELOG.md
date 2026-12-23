# Changelog

## 1.0.1-dev — repository completion pass

- Added the Android application module, launcher activity, application resources, app icon and VPN service manifest declaration.
- Added a 12-hour WorkManager local scan with battery-not-low and no-network constraints.
- Added a harmless QA fixture app, test module build configuration, DNS codec tests, risk allowlist regression test and GitHub Actions workflow.
- Removed automatic synthetic threat-feed seeding from production; the database now starts empty.
- Fixed allowlist handling so verified threat-feed matches cannot be suppressed.
- Added weak unknown-installer scoring and adjusted exact threat-feed package match to high severity.
- Added DNS SERVFAIL on upstream failure, DNS response source/port/transaction checks, IPv4 fragment rejection, common IPv6 extension-header parsing and stricter DNS question bounds.
- Added bounded streaming `.dzdb` reads, import serialization, signer-key ID pinning and signed payload validation.
- Rewrote documentation to disclose external DNS resolver visibility and unverified runtime status.

## 1.0.0 — original generated source

Initial multi-module source scaffold supplied for engineering review.
