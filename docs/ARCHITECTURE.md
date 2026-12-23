# Architecture Overview

```mermaid
flowchart TD
    UI[Jetpack Compose UI] --> VM[ShieldViewModel]
    VM --> SC[SecurityScanCoordinator]
    SC --> AS[AppScanner]
    SC --> PA[PermissionAnalyzer]
    SC --> SE[AntiStealthEngine]
    SC --> RE[RiskEngine]
    SC --> DB[(Room local database)]
    VM --> TI[Signed .dzdb importer]
    TI --> DB
    VM --> VPN[NetworkGuardVpnService]
    VPN --> DNS[DNS packet codec + local filter]
    DNS --> DB
    DNS --> UP[Selected external DNS resolver]
    W[WorkManager periodic scan] --> SC
    REC[Recovery assistant] --> OS[Android Settings]
```

## Data boundaries

- Installed app metadata is read from Android package APIs. APK content is hashed locally; no APK is uploaded.
- Risk scoring uses local metadata and the imported local threat feed.
- Room stores threat indicators, user allowlist entries, scan history and DNS query logs.
- The `.dzdb` importer verifies the feed before replacing the threat tables.
- The VPN service only routes its virtual DNS endpoints. It forwards allowed DNS packets to the configured external resolver and synthesizes a local negative response for blocked domains.
- No project backend, account, analytics or telemetry pipeline exists.

## Trust boundaries and caveats

The Android OS / PackageManager is trusted. A non-root app cannot inspect other apps' private memory or all screen contents. DNS filtering cannot inspect encrypted HTTPS payloads and does not identify the originating app UID in the current implementation. The public feed key must be formally provisioned by the maintainer before public release.
