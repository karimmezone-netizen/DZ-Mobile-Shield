package dz.mobileshield.security.risk

import dz.mobileshield.core.model.AntiStealthFinding
import dz.mobileshield.core.model.ConfidenceLevel
import dz.mobileshield.core.model.IndicatorCode
import dz.mobileshield.core.model.PermissionRiskProfile
import dz.mobileshield.core.model.RiskAssessment
import dz.mobileshield.core.model.RiskIndicator
import dz.mobileshield.core.model.RiskSeverity
import dz.mobileshield.core.model.ScannedAppMetadata
import dz.mobileshield.database.entity.CertificateFingerprint
import dz.mobileshield.database.entity.MaliciousApplication
import dz.mobileshield.database.entity.PackageFingerprint
import dz.mobileshield.security.antistealth.AntiStealthEngine

data class RiskWeightsConfig(
    val suspiciousAccessibilityWeight: Int = 20,
    val unjustifiedOverlayWeight: Int = 15,
    val systemImpersonationWeight: Int = 20,
    val verifiedMaliciousDestinationWeight: Int = 25,
    val hiddenLauncherWithSuspiciousSignalsWeight: Int = 5,
    val unjustifiedSensitivePermissionsWeight: Int = 15,
    val unknownInstallerWeight: Int = 10,
    val knownThreatIntelMatchWeight: Int = 50,
    val activeDeviceAdminWeight: Int = 15,
    val baridiMobTargetingWeight: Int = 20,
    val otpInterceptionWeight: Int = 45
)

/**
 * Configurable 0..100 risk scoring engine with transparent evidence, confidence levels,
 * false-positive mitigation, and user allowlist support.
 */
class RiskEngine(
    private val weights: RiskWeightsConfig = RiskWeightsConfig()
) {

    fun evaluate(
        app: ScannedAppMetadata,
        permissionProfile: PermissionRiskProfile,
        antiStealthFinding: AntiStealthFinding?,
        matchedThreatApp: MaliciousApplication?,
        matchedPkgFingerprint: PackageFingerprint?,
        matchedCertFingerprint: CertificateFingerprint?,
        hasVerifiedMaliciousNetworkHit: Boolean = false,
        isAllowlisted: Boolean = false
    ): RiskAssessment {
        // A user allowlist may suppress heuristic-only findings, but it must NEVER
        // override a package/hash/certificate/network match verified by the threat feed.
        val hasVerifiedThreatMatch = matchedThreatApp != null ||
            matchedPkgFingerprint != null || matchedCertFingerprint != null ||
            hasVerifiedMaliciousNetworkHit
        if (isAllowlisted && !hasVerifiedThreatMatch) {
            return RiskAssessment(
                packageName = app.packageName,
                appName = app.appName,
                score = 0,
                severity = RiskSeverity.CLEAN,
                confidence = ConfidenceLevel.MEDIUM,
                indicators = emptyList(),
                explanation = "Application is on the local allowlist. Heuristic findings are suppressed; no verified threat-feed match was found.",
                recommendedAction = "Remove from the allowlist if you do not recognize this application.",
                isAllowlisted = true
            )
        }

        // Pure unmodified system applications receive baseline clean assessment unless matched in threat DB
        if (app.isSystemApp && !app.isUpdatedSystemApp &&
            matchedThreatApp == null && matchedPkgFingerprint == null && matchedCertFingerprint == null &&
            !hasVerifiedMaliciousNetworkHit
        ) {
            return RiskAssessment(
                packageName = app.packageName,
                appName = app.appName,
                score = 0,
                severity = RiskSeverity.CLEAN,
                confidence = ConfidenceLevel.HIGH,
                indicators = emptyList(),
                explanation = "Pre-installed system component signed by device firmware.",
                recommendedAction = "No action required."
            )
        }

        val indicators = mutableListOf<RiskIndicator>()

        // 1. Verified Threat Database Matches (Package, APK SHA-256, or Certificate SHA-256)
        if (matchedThreatApp != null) {
            indicators.add(
                RiskIndicator(
                    code = IndicatorCode.KNOWN_MALICIOUS_HASH_OR_CERT,
                    title = "Threat Database Package Match (${matchedThreatApp.familyName})",
                    evidence = matchedThreatApp.description,
                    weight = weights.knownThreatIntelMatchWeight,
                    confidence = ConfidenceLevel.VERIFIED
                )
            )
        }
        if (matchedPkgFingerprint != null) {
            indicators.add(
                RiskIndicator(
                    code = IndicatorCode.KNOWN_MALICIOUS_HASH_OR_CERT,
                    title = "Threat Database APK SHA-256 Match (${matchedPkgFingerprint.familyName})",
                    evidence = "APK SHA-256 ${matchedPkgFingerprint.sha256Hash.take(16)}... matched local threat feed.",
                    weight = weights.knownThreatIntelMatchWeight,
                    confidence = ConfidenceLevel.VERIFIED
                )
            )
        }
        if (matchedCertFingerprint != null) {
            indicators.add(
                RiskIndicator(
                    code = IndicatorCode.KNOWN_MALICIOUS_HASH_OR_CERT,
                    title = "Threat Database Certificate Match (${matchedCertFingerprint.label})",
                    evidence = "Signing certificate ${matchedCertFingerprint.certSha256.take(16)}... flagged in threat feed.",
                    weight = weights.knownThreatIntelMatchWeight,
                    confidence = ConfidenceLevel.VERIFIED
                )
            )
        }

        // 2. Verified malicious network destination (when linked via NetworkGuard DNS logs)
        if (hasVerifiedMaliciousNetworkHit) {
            indicators.add(
                RiskIndicator(
                    code = IndicatorCode.VERIFIED_MALICIOUS_DESTINATION,
                    title = "Verified Malicious Network Destination",
                    evidence = "Local DNS filter recorded blocked queries to a verified threat domain.",
                    weight = weights.verifiedMaliciousDestinationWeight,
                    confidence = ConfidenceLevel.VERIFIED
                )
            )
        }

        // 3. Suspicious Accessibility Service (+20 default)
        if (antiStealthFinding?.suspiciousAccessibility == true) {
            indicators.add(
                RiskIndicator(
                    code = IndicatorCode.SUSPICIOUS_ACCESSIBILITY,
                    title = "Active Accessibility Service",
                    evidence = "Enabled services: ${app.enabledAccessibilityServices.joinToString()}",
                    weight = weights.suspiciousAccessibilityWeight,
                    confidence = ConfidenceLevel.HIGH
                )
            )
        }

        // 4. Unjustified Overlay (+15 default)
        if (app.hasOverlayPermission && !app.isSystemApp) {
            indicators.add(
                RiskIndicator(
                    code = IndicatorCode.UNJUSTIFIED_OVERLAY,
                    title = "Screen Overlay Permission Granted",
                    evidence = "App holds SYSTEM_ALERT_WINDOW and can draw screens over other apps.",
                    weight = weights.unjustifiedOverlayWeight,
                    confidence = ConfidenceLevel.MEDIUM
                )
            )
        }

        // 5. System Impersonation (+20 default)
        if (antiStealthFinding?.fakeSystemUpdatePattern == true) {
            indicators.add(
                RiskIndicator(
                    code = IndicatorCode.SYSTEM_IMPERSONATION,
                    title = "System Update Impersonation Indicator",
                    evidence = "Non-system app uses system/OS update naming (${app.appName}).",
                    weight = weights.systemImpersonationWeight,
                    confidence = ConfidenceLevel.HIGH
                )
            )
        }

        // 6. BaridiMob / Financial Impersonation or Overlay+Accessibility Targeting (+20)
        if (antiStealthFinding?.baridiMobImpersonationOrTargeting == true) {
            indicators.add(
                RiskIndicator(
                    code = IndicatorCode.BARIDIMOB_TARGETING_HEURISTIC,
                    title = "Financial / BaridiMob Impersonation or Overlay Risk",
                    evidence = antiStealthFinding.evidenceSummary.lastOrNull()
                        ?: "High-risk financial spoofing or banking overlay capability detected.",
                    weight = weights.baridiMobTargetingWeight,
                    confidence = ConfidenceLevel.HIGH
                )
            )
        }

        // 7. Hidden launcher combined with suspicious indicators (+5 default)
        val hasOtherSuspiciousIndicators = indicators.isNotEmpty() ||
            permissionProfile.dangerousCombinations.isNotEmpty()
        if (!app.hasLauncherIcon && !app.isSystemApp && hasOtherSuspiciousIndicators) {
            indicators.add(
                RiskIndicator(
                    code = IndicatorCode.HIDDEN_LAUNCHER_WITH_SUSPICIOUS_SIGNALS,
                    title = "Hidden Launcher Icon + Suspicious Signals",
                    evidence = "No home-screen launcher activity combined with elevated capabilities.",
                    weight = weights.hiddenLauncherWithSuspiciousSignalsWeight,
                    confidence = ConfidenceLevel.HIGH
                )
            )
        }

        // 8. Unjustified sensitive permissions (+15 default)
        val isSideloaded = app.installerPackageName == null ||
            app.installerPackageName !in AntiStealthEngine.TRUSTED_INSTALLERS

        // SMS or notification access from an untrusted source is enough to steal OTP codes.
        if (isSideloaded && !app.isSystemApp &&
            (permissionProfile.hasSmsPermissions || permissionProfile.hasNotificationAccess)
        ) {
            indicators.add(
                RiskIndicator(
                    code = IndicatorCode.OTP_INTERCEPTION_CAPABILITY,
                    title = "Can Read OTP Codes (Untrusted Source)",
                    evidence = "App from an untrusted source holds SMS permission or notification access.",
                    weight = weights.otpInterceptionWeight,
                    confidence = ConfidenceLevel.MEDIUM
                )
            )
        }
        if (permissionProfile.dangerousCombinations.isNotEmpty() ||
            (isSideloaded && permissionProfile.sensitiveCount >= 4)
        ) {
            val detail = if (permissionProfile.dangerousCombinations.isNotEmpty()) {
                permissionProfile.dangerousCombinations.joinToString("; ")
            } else {
                "Sideloaded app holds ${permissionProfile.sensitiveCount} sensitive capabilities."
            }
            indicators.add(
                RiskIndicator(
                    code = IndicatorCode.UNJUSTIFIED_SENSITIVE_PERMISSIONS,
                    title = "High-Risk Sensitive Permission Combination",
                    evidence = detail,
                    weight = weights.unjustifiedSensitivePermissionsWeight,
                    confidence = ConfidenceLevel.MEDIUM
                )
            )
        }

        // 9. Unknown install source is a weak heuristic, never a malware verdict by itself.
        if (app.installerPackageName == null && !app.isSystemApp) {
            indicators.add(
                RiskIndicator(
                    code = IndicatorCode.UNKNOWN_INSTALLER_SOURCE,
                    title = "Unknown Installation Source",
                    evidence = "Android did not report a known installer package for this application.",
                    weight = weights.unknownInstallerWeight,
                    confidence = ConfidenceLevel.LOW
                )
            )
        }

        // 9. Active Device Admin
        if (app.isActiveDeviceAdmin && !app.isSystemApp) {
            indicators.add(
                RiskIndicator(
                    code = IndicatorCode.ACTIVE_DEVICE_ADMIN,
                    title = "Active Device Administrator",
                    evidence = "App has Device Admin privileges and cannot be uninstalled until deactivated.",
                    weight = weights.activeDeviceAdminWeight,
                    confidence = ConfidenceLevel.HIGH
                )
            )
        }

        val rawScore = indicators.sumOf { it.weight }.coerceIn(0, 100)
        val severity = mapScoreToSeverity(rawScore)
        val confidence = deriveOverallConfidence(indicators)

        val explanation = if (indicators.isEmpty()) {
            "No suspicious stealth behaviors, abuse combinations, or threat database matches detected."
        } else {
            "Detected ${indicators.size} security indicator(s): " +
                indicators.joinToString("; ") { "${it.title} (+${it.weight})" }
        }

        val recommendedAction = when (severity) {
            RiskSeverity.CRITICAL ->
                "High-priority action: Disable Accessibility/Device Admin if active, uninstall '${app.appName}' immediately, and review BaridiMob/ECCP account security."
            RiskSeverity.HIGH ->
                "Verify whether you intentionally installed '${app.appName}'. Revoke Accessibility/Overlay permissions and uninstall if unrecognized."
            RiskSeverity.MEDIUM ->
                "Review granted permissions in Android Settings. If this app is trusted, you may add it to your local Allowlist."
            RiskSeverity.LOW ->
                "Low risk heuristic signal. Monitor or add to Allowlist if you recognize the developer."
            RiskSeverity.CLEAN ->
                "No action required."
        }

        return RiskAssessment(
            packageName = app.packageName,
            appName = app.appName,
            score = rawScore,
            severity = severity,
            confidence = confidence,
            indicators = indicators,
            explanation = explanation,
            recommendedAction = recommendedAction,
            isAllowlisted = isAllowlisted && !hasVerifiedThreatMatch
        )
    }

    fun mapScoreToSeverity(score: Int): RiskSeverity = when {
        score >= 70 -> RiskSeverity.CRITICAL
        score >= 45 -> RiskSeverity.HIGH
        score >= 25 -> RiskSeverity.MEDIUM
        score > 0 -> RiskSeverity.LOW
        else -> RiskSeverity.CLEAN
    }

    private fun deriveOverallConfidence(indicators: List<RiskIndicator>): ConfidenceLevel {
        if (indicators.isEmpty()) return ConfidenceLevel.MEDIUM
        return indicators.maxBy { it.confidence.ordinal }.confidence
    }
}
