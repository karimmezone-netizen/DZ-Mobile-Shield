package dz.mobileshield.security.antistealth

import dz.mobileshield.core.model.AntiStealthFinding
import dz.mobileshield.core.model.RiskSeverity
import dz.mobileshield.core.model.ScannedAppMetadata
import java.util.Locale

/**
 * Detects stealth persistence, fake system update lures, Accessibility/Overlay abuse,
 * and BaridiMob / Algerian financial app impersonation indicators.
 */
class AntiStealthEngine(
    /**
     * packageName -> official signing certificate SHA-256 (lowercase hex).
     * Empty by default: add only hashes read from a genuine, verified install.
     * A package name alone never proves identity.
     */
    private val officialCertificates: Map<String, Set<String>> = emptyMap()
) {

    companion object {
        val TRUSTED_INSTALLERS = setOf(
            "com.android.vending",
            "com.xiaomi.mipicks",
            "com.xiaomi.discover",
            "com.huawei.appmarket",
            "com.sec.android.app.samsungapps"
        )

        private val FAKE_UPDATE_KEYWORDS = listOf(
            "system update",
            "android update",
            "security update",
            "hyperos update",
            "miui update",
            "google play service",
            "mise a jour",
            "mise à jour",
            "تحديث النظام",
            "تحديث الأمان"
        )

        // "ccp" and "eccp" are short: match them only as whole words, not inside other words.
        private val SHORT_FINANCIAL_PATTERN = Regex("(?<![a-z])e?ccp(?![a-z])")

        private val FINANCIAL_IMPERSONATION_KEYWORDS = listOf(
            "baridimob",
            "baridi mob",
            "algerie poste",
            "algérie poste",
            "edahabia",
            "بريد الجزائر",
            "بريدي موب"
        )
    }

    fun inspect(app: ScannedAppMetadata): AntiStealthFinding? {
        if (app.isSystemApp && !app.isUpdatedSystemApp) return null
        val pinned = officialCertificates[app.packageName]
        if (pinned != null && app.signingCertSha256List.any { it.lowercase(Locale.ROOT) in pinned }) return null

        val lowerName = app.appName.lowercase(Locale.ROOT)
        val lowerPkg = app.packageName.lowercase(Locale.ROOT)
        val evidence = mutableListOf<String>()

        val hiddenLauncher = !app.hasLauncherIcon && !app.isSystemApp
        if (hiddenLauncher) {
            evidence.add("Application has no visible launcher icon (hidden from home screen/app drawer).")
        }

        val suspiciousAccessibility = app.enabledAccessibilityServices.isNotEmpty()
        if (suspiciousAccessibility) {
            evidence.add(
                "Active Accessibility Service enabled: ${app.enabledAccessibilityServices.joinToString()}"
            )
        }

        val overlayCapable = app.hasOverlayPermission
        if (overlayCapable) {
            evidence.add("Granted SYSTEM_ALERT_WINDOW (draw over other apps) permission.")
        }

        val deviceAdminActive = app.isActiveDeviceAdmin
        if (deviceAdminActive) {
            evidence.add("Registered as an active Device Administrator (prevents standard uninstallation).")
        }

        val isSideloaded = app.installerPackageName == null ||
            !TRUSTED_INSTALLERS.contains(app.installerPackageName)

        val matchesUpdateKeyword = FAKE_UPDATE_KEYWORDS.any { kw ->
            lowerName.contains(kw) || lowerPkg.contains(kw.replace(" ", ""))
        }
        val fakeSystemUpdatePattern = !app.isSystemApp && matchesUpdateKeyword &&
            (isSideloaded || hiddenLauncher || suspiciousAccessibility || overlayCapable)

        if (fakeSystemUpdatePattern) {
            evidence.add(
                "Non-system app '${app.appName}' uses system-update naming (installer: ${app.installerPackageName ?: "sideloaded/unknown"})."
            )
        }

        val matchesFinanceKeyword = FINANCIAL_IMPERSONATION_KEYWORDS.any { kw ->
            lowerName.contains(kw) || lowerPkg.contains(kw.replace(" ", ""))
        } || SHORT_FINANCIAL_PATTERN.containsMatchIn(lowerName) ||
            SHORT_FINANCIAL_PATTERN.containsMatchIn(lowerPkg)
        val baridiMobImpersonationOrTargeting = (matchesFinanceKeyword && isSideloaded) ||
            (suspiciousAccessibility && overlayCapable && isSideloaded)

        if (matchesFinanceKeyword && isSideloaded) {
            evidence.add(
                "Sideloaded app '${app.appName}' (${app.packageName}) references BaridiMob / Algérie Poste outside official app stores."
            )
        } else if (suspiciousAccessibility && overlayCapable && isSideloaded) {
            evidence.add(
                "Sideloaded app combines Accessibility Service + Overlay permissions capable of covering banking apps."
            )
        }

        // Only emit an AntiStealthFinding if there are concrete stealth/abuse signals
        // Avoid flagging benign background plugins/themes that merely lack a launcher icon without other risks
        val hasActionableSignal = suspiciousAccessibility ||
            deviceAdminActive ||
            fakeSystemUpdatePattern ||
            baridiMobImpersonationOrTargeting ||
            (hiddenLauncher && (overlayCapable || isSideloaded))

        if (!hasActionableSignal) return null

        val severity = when {
            baridiMobImpersonationOrTargeting || (suspiciousAccessibility && overlayCapable) -> RiskSeverity.CRITICAL
            fakeSystemUpdatePattern || (suspiciousAccessibility && hiddenLauncher) -> RiskSeverity.HIGH
            suspiciousAccessibility || deviceAdminActive -> RiskSeverity.MEDIUM
            else -> RiskSeverity.LOW
        }

        return AntiStealthFinding(
            packageName = app.packageName,
            appName = app.appName,
            hiddenLauncher = hiddenLauncher,
            suspiciousAccessibility = suspiciousAccessibility,
            overlayCapable = overlayCapable,
            deviceAdminActive = deviceAdminActive,
            fakeSystemUpdatePattern = fakeSystemUpdatePattern,
            baridiMobImpersonationOrTargeting = baridiMobImpersonationOrTargeting,
            evidenceSummary = evidence,
            severity = severity
        )
    }
}
