package dz.mobileshield.core.model

import kotlinx.serialization.Serializable

@Serializable
enum class RiskSeverity {
    CLEAN,
    LOW,
    MEDIUM,
    HIGH,
    CRITICAL
}

@Serializable
enum class ConfidenceLevel {
    LOW,
    MEDIUM,
    HIGH,
    VERIFIED
}

@Serializable
enum class IndicatorCode(val defaultWeight: Int) {
    SUSPICIOUS_ACCESSIBILITY(20),
    UNJUSTIFIED_OVERLAY(15),
    SYSTEM_IMPERSONATION(20),
    VERIFIED_MALICIOUS_DESTINATION(25),
    HIDDEN_LAUNCHER_WITH_SUSPICIOUS_SIGNALS(5),
    UNJUSTIFIED_SENSITIVE_PERMISSIONS(15),
    UNKNOWN_INSTALLER_SOURCE(10),
    KNOWN_MALICIOUS_HASH_OR_CERT(40),
    ACTIVE_DEVICE_ADMIN(15),
    BARIDIMOB_TARGETING_HEURISTIC(20),
    OTP_INTERCEPTION_CAPABILITY(45)
}

@Serializable
data class RiskIndicator(
    val code: IndicatorCode,
    val title: String,
    val evidence: String,
    val weight: Int,
    val confidence: ConfidenceLevel
)

@Serializable
data class RiskAssessment(
    val packageName: String,
    val appName: String,
    val score: Int,
    val severity: RiskSeverity,
    val confidence: ConfidenceLevel,
    val indicators: List<RiskIndicator>,
    val explanation: String,
    val recommendedAction: String,
    val isAllowlisted: Boolean = false
)

@Serializable
data class ScannedAppMetadata(
    val packageName: String,
    val appName: String,
    val versionName: String,
    val versionCode: Long,
    val isSystemApp: Boolean,
    val isUpdatedSystemApp: Boolean,
    val hasLauncherIcon: Boolean,
    val installerPackageName: String?,
    val firstInstallTimeMillis: Long,
    val lastUpdateTimeMillis: Long,
    val apkSha256: String,
    val signingCertSha256List: List<String>,
    val requestedPermissions: List<String>,
    val grantedPermissions: List<String>,
    val enabledAccessibilityServices: List<String>,
    val hasOverlayPermission: Boolean,
    val isActiveDeviceAdmin: Boolean,
    val hasNotificationListenerAccess: Boolean
)

@Serializable
data class PermissionRiskProfile(
    val packageName: String,
    val appName: String,
    val hasSmsPermissions: Boolean,
    val hasNotificationAccess: Boolean,
    val hasAccessibilityService: Boolean,
    val hasOverlayPermission: Boolean,
    val hasDeviceAdmin: Boolean,
    val hasContactsPermission: Boolean,
    val hasMicrophonePermission: Boolean,
    val hasCameraPermission: Boolean,
    val hasLocationPermission: Boolean,
    val hasInstallPackagesPermission: Boolean,
    val hasBackgroundExecutionCapability: Boolean,
    val sensitiveCount: Int,
    val dangerousCombinations: List<String>
)

@Serializable
data class AntiStealthFinding(
    val packageName: String,
    val appName: String,
    val hiddenLauncher: Boolean,
    val suspiciousAccessibility: Boolean,
    val overlayCapable: Boolean,
    val deviceAdminActive: Boolean,
    val fakeSystemUpdatePattern: Boolean,
    val baridiMobImpersonationOrTargeting: Boolean,
    val evidenceSummary: List<String>,
    val severity: RiskSeverity
)

@Serializable
data class DeviceScanSummary(
    val scanId: Long = 0L,
    val timestampMillis: Long,
    val totalAppsScanned: Int,
    val userAppsScanned: Int,
    val systemAppsScanned: Int,
    val criticalCount: Int,
    val highCount: Int,
    val mediumCount: Int,
    val lowCount: Int,
    val cleanCount: Int,
    val overallDeviceScore: Int,
    val overallSeverity: RiskSeverity,
    val assessments: List<RiskAssessment>,
    val antiStealthFindings: List<AntiStealthFinding>,
    val permissionProfiles: List<PermissionRiskProfile>,
    val durationMillis: Long
)
