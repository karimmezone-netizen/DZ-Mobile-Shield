package dz.mobileshield.tests

import dz.mobileshield.core.model.RiskSeverity
import dz.mobileshield.core.model.ScannedAppMetadata
import dz.mobileshield.security.analyzer.PermissionAnalyzer
import dz.mobileshield.security.antistealth.AntiStealthEngine
import dz.mobileshield.security.risk.RiskEngine
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DetectionRegressionTest {
    private fun app(
        pkg: String = "com.example.fixture",
        name: String = "Fixture",
        installer: String? = "com.example.installer",
        granted: List<String> = emptyList(),
        certs: List<String> = emptyList()
    ) = ScannedAppMetadata(
        packageName = pkg, appName = name, versionName = "1", versionCode = 1,
        isSystemApp = false, isUpdatedSystemApp = false, hasLauncherIcon = true,
        installerPackageName = installer, firstInstallTimeMillis = 1, lastUpdateTimeMillis = 1,
        apkSha256 = "", signingCertSha256List = certs, requestedPermissions = granted,
        grantedPermissions = granted, enabledAccessibilityServices = emptyList(),
        hasOverlayPermission = false, isActiveDeviceAdmin = false, hasNotificationListenerAccess = false
    )

    @Test fun `untrusted sms reader is high risk`() {
        val a = app(granted = listOf("android.permission.RECEIVE_SMS"))
        val result = RiskEngine().evaluate(a, PermissionAnalyzer().analyze(a), null, null, null, null)
        assertTrue(result.severity >= RiskSeverity.HIGH)
    }

    @Test fun `official package name alone is not trusted`() {
        val a = app(pkg = "com.poste.baridimob", name = "BaridiMob")
        assertNotNull(AntiStealthEngine().inspect(a)?.takeIf { it.baridiMobImpersonationOrTargeting })
    }

    @Test fun `pinned certificate is trusted`() {
        val cert = "a".repeat(64)
        val a = app(pkg = "com.poste.baridimob", name = "BaridiMob", certs = listOf(cert))
        assertNull(AntiStealthEngine(mapOf("com.poste.baridimob" to setOf(cert))).inspect(a))
    }

    @Test fun `ccp inside another word is ignored`() {
        assertNull(AntiStealthEngine().inspect(app(name = "Soccpro")))
    }
}
