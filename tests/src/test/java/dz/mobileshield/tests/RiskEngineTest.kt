package dz.mobileshield.tests

import dz.mobileshield.core.model.PermissionRiskProfile
import dz.mobileshield.core.model.ScannedAppMetadata
import dz.mobileshield.core.model.IndicatorCode
import dz.mobileshield.core.model.RiskSeverity
import dz.mobileshield.database.entity.MaliciousApplication
import dz.mobileshield.security.risk.RiskEngine
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class RiskEngineTest {
    private fun app() = ScannedAppMetadata(
        packageName = "com.example.fixture", appName = "Harmless Fixture", versionName = "1",
        versionCode = 1, isSystemApp = false, isUpdatedSystemApp = false,
        hasLauncherIcon = true, installerPackageName = "com.android.vending",
        firstInstallTimeMillis = 1, lastUpdateTimeMillis = 1, apkSha256 = "",
        signingCertSha256List = emptyList(), requestedPermissions = emptyList(),
        grantedPermissions = emptyList(), enabledAccessibilityServices = emptyList(),
        hasOverlayPermission = false, isActiveDeviceAdmin = false,
        hasNotificationListenerAccess = false
    )

    private fun permissions() = PermissionRiskProfile(
        packageName = "com.example.fixture", appName = "Harmless Fixture",
        hasSmsPermissions = false, hasNotificationAccess = false, hasAccessibilityService = false,
        hasOverlayPermission = false, hasDeviceAdmin = false, hasContactsPermission = false,
        hasMicrophonePermission = false, hasCameraPermission = false, hasLocationPermission = false,
        hasInstallPackagesPermission = false, hasBackgroundExecutionCapability = false,
        sensitiveCount = 0, dangerousCombinations = emptyList()
    )

    @Test fun `allowlist does not suppress verified malicious package match`() {
        val malicious = MaliciousApplication(
            packageName = "com.example.fixture", familyName = "TestFamily", categoryCode = "TEST",
            severity = "CRITICAL", description = "Test feed match", addedAtVersion = 1
        )
        val result = RiskEngine().evaluate(
            app = app(), permissionProfile = permissions(), antiStealthFinding = null,
            matchedThreatApp = malicious, matchedPkgFingerprint = null,
            matchedCertFingerprint = null, isAllowlisted = true
        )
        assertEquals(RiskSeverity.HIGH, result.severity)
        assertFalse(result.isAllowlisted)
        assertEquals(true, result.indicators.any { it.code == IndicatorCode.KNOWN_MALICIOUS_HASH_OR_CERT })
    }
}
