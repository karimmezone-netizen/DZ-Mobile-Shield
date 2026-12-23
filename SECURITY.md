# Security Architecture and Threat Model

## Intended risk scenarios

The project is designed to help surface selected Android risk indicators relevant to financial fraud, including suspicious Accessibility / overlay combinations, applications impersonating system updates, launcher-less packages combined with other suspicious signals, known package or signing fingerprints, and known malicious DNS domains. These are detection heuristics and threat-feed matches, not proof that an app is stealing credentials.

## Local processing and network boundary

Application inventory, APK hashing, permission analysis, scoring, scan history, threat-feed storage and recovery guidance are local. No project-owned backend, account, analytics SDK or telemetry upload is implemented.

Optional Network Guard is an Android `VpnService` that routes only virtual DNS endpoints through a local TUN interface. It filters ordinary UDP DNS and forwards allowed queries to the configured external resolver (default `1.1.1.1`). The resolver can observe queried domain names. No HTTPS/TLS interception, root CA installation, password inspection or banking payload inspection is implemented.

## Signed offline threat feeds

The importer verifies the SHA-256 digest and ECDSA P-256 signature over the supplied canonical payload, checks a pinned signer key ID, validates payload fields and enforces strictly increasing database versions. The public key is embedded in the app; the private key must remain offline and outside the repository.

**Release requirement:** the currently embedded public key is a development trust anchor. Before public distribution, the maintainer must provision a production keypair, securely retain the private key, replace the pinned public key and signer ID, and test rotation / recovery. No matching private key or production threat feed is included in this source archive.

## Android boundaries

The app does not request root, SMS, contacts, call-log, microphone, camera, phone-state, overlay or app-owned Accessibility / Device Admin privileges. Android controls VPN consent and app uninstall confirmation. `QUERY_ALL_PACKAGES` is declared for inventory and requires distribution-policy review.

## Responsible disclosure

Report vulnerabilities privately through GitHub Security Advisories for the repository once it is public, or contact the maintainer through the project's configured security contact. Include affected version, Android version, reproduction steps and relevant logs with personal data removed.
