# Privacy Policy — DZ Mobile Shield (Development Build)

DZ Mobile Shield is designed for local processing. App inventory, selected permission metadata, APK hashes, risk assessments, scan history, threat-feed contents and DNS logs are stored locally in the app's Room database. The project contains no account system, project-owned backend, analytics SDK, ad SDK or telemetry upload implementation.

The app does not request SMS, contacts, call logs, microphone, camera, phone-state, keyboard, password or OTP collection permissions. It does not read banking app screens or decrypt HTTPS/TLS.

**Optional DNS behavior:** when the user explicitly enables Network Guard, the local VPN filters ordinary UDP DNS requests. Domains not blocked locally are forwarded to the configured external resolver (default `1.1.1.1`). That resolver can observe queried domain names and its own privacy policy applies. DNS logs remain local unless the user exports them. DNS-over-HTTPS, DNS-over-TLS and direct-IP traffic are not inspected by this DNS-only feature.

`QUERY_ALL_PACKAGES` is used to inventory installed apps for the security scan. Android / Google Play distribution policies may restrict this permission; distribution must be reviewed before publication.

This is a development project and has not yet completed physical-device security validation.
