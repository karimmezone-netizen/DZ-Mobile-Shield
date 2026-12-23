# Technical and Platform Limitations

1. **Not a certified antivirus:** risk scores are heuristic indicators, not a probability of fraud or proof that an app is malicious.
2. **No guaranteed keylogger detection:** non-root Android apps cannot inspect kernel input buffers or another app's private memory. Accessibility / overlay / admin checks reveal selected risk enablers only.
3. **No fake-screen omniscience:** the app cannot continuously inspect other apps' screen contents or prove a fake system update was displayed.
4. **DNS-only Network Guard:** it filters ordinary UDP DNS routed through its local VPN. DoH, DoT, hard-coded IPs, non-DNS protocols, some OEM resolver behavior and other bypasses remain outside scope.
5. **External resolver visibility:** allowed DNS requests are forwarded to the chosen upstream resolver; the resolver can see queried names.
6. **No app UID attribution yet:** a blocked DNS query is not reliably tied to the requesting app in the current coordinator, so network evidence is not automatically attributed to an app's risk score.
7. **No silent uninstall:** Android requires user confirmation to remove another app.
8. **Background work is opportunistic:** WorkManager may be delayed by Doze or OEM battery management.
9. **Threat intelligence is empty by default:** no validated Algerian malware feed is included. Import only signed feeds from a trusted maintainer.
10. **Package visibility policy:** `QUERY_ALL_PACKAGES` is restricted for Google Play distribution and requires policy eligibility / declaration.
11. **IPv6 fragmentation:** fragmented IPv6 DNS packets are intentionally rejected; validate real-device resolver behavior.
12. **No runtime certification yet:** compile, lint, emulator and physical-device results must be supplied by CI and device testing before release.
