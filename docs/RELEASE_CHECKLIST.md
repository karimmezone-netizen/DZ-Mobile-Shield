# Release Checklist

- [ ] GitHub Actions passes `:app:assembleDebug`, test tasks and `:app:lintDebug`.
- [ ] Install and exercise on Android 11, 12, 13, 14, 15 and 16.
- [ ] Test Xiaomi / Redmi HyperOS background limits and app visibility.
- [ ] Review `QUERY_ALL_PACKAGES` eligibility before Google Play publication.
- [ ] Test VPN start/stop, upstream timeout, airplane mode, Wi-Fi/mobile handover, IPv4, IPv6, split fragments and extension headers.
- [ ] Confirm no DNS leak outside documented resolver behavior; test DoH/DoT bypass and explain limitations.
- [ ] Validate `.dzdb` size limits, malformed JSON, invalid signature, rollback, key ID, concurrent import and crash recovery.
- [ ] Replace development trust anchor with formally controlled production public key.
- [ ] Populate a vetted, signed Algerian threat feed; do not fabricate BaridiMob malware claims.
- [ ] Audit every permission and exported component in the merged manifest.
- [ ] Perform false-positive review against common banking, accessibility, password manager and OEM apps.
- [ ] Configure release keystore outside source control; verify APK signature and SHA-256.
- [ ] Publish privacy notice describing the external DNS resolver behavior.
