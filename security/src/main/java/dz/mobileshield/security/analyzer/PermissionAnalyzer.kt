package dz.mobileshield.security.analyzer

import dz.mobileshield.core.model.PermissionRiskProfile
import dz.mobileshield.core.model.ScannedAppMetadata

/**
 * Analyzes sensitive permission footprints and high-risk permission combinations
 * without requesting any sensitive permissions for DZ Mobile Shield itself.
 */
class PermissionAnalyzer {

    fun analyze(app: ScannedAppMetadata): PermissionRiskProfile {
        val granted = app.grantedPermissions.toSet()
        val requested = app.requestedPermissions.toSet()

        val hasSms = granted.any {
            it == "android.permission.READ_SMS" ||
                it == "android.permission.RECEIVE_SMS" ||
                it == "android.permission.SEND_SMS"
        }
        val hasNotificationAccess = app.hasNotificationListenerAccess
        val hasAccessibility = app.enabledAccessibilityServices.isNotEmpty()
        val hasOverlay = app.hasOverlayPermission
        val hasDeviceAdmin = app.isActiveDeviceAdmin
        val hasContacts = granted.contains("android.permission.READ_CONTACTS")
        val hasMicrophone = granted.contains("android.permission.RECORD_AUDIO")
        val hasCamera = granted.contains("android.permission.CAMERA")
        val hasLocation = granted.contains("android.permission.ACCESS_FINE_LOCATION") ||
            granted.contains("android.permission.ACCESS_COARSE_LOCATION") ||
            granted.contains("android.permission.ACCESS_BACKGROUND_LOCATION")
        val hasInstallPackages = granted.contains("android.permission.REQUEST_INSTALL_PACKAGES") ||
            requested.contains("android.permission.REQUEST_INSTALL_PACKAGES")
        val hasBackgroundExecution = requested.contains("android.permission.RECEIVE_BOOT_COMPLETED") ||
            requested.contains("android.permission.FOREGROUND_SERVICE") ||
            requested.contains("android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS")

        val flags = listOf(
            hasSms,
            hasNotificationAccess,
            hasAccessibility,
            hasOverlay,
            hasDeviceAdmin,
            hasContacts,
            hasMicrophone,
            hasCamera,
            hasLocation,
            hasInstallPackages,
            hasBackgroundExecution
        )
        val sensitiveCount = flags.count { it }

        val combinations = mutableListOf<String>()
        if (hasAccessibility && hasOverlay) {
            combinations.add("Accessibility Service + Screen Overlay (high UI spoofing / click-injection risk)")
        }
        if ((hasSms || hasNotificationAccess) && (hasOverlay || hasAccessibility)) {
            combinations.add("OTP/Notification Read + Overlay/Accessibility (credential & 2FA interception pattern)")
        }
        if (hasDeviceAdmin && (hasAccessibility || !app.hasLauncherIcon)) {
            combinations.add("Device Administrator + Stealth/Accessibility (uninstall resistance pattern)")
        }
        if (hasInstallPackages && !app.hasLauncherIcon && !app.isSystemApp) {
            combinations.add("Dropper capability (REQUEST_INSTALL_PACKAGES) without launcher icon")
        }

        return PermissionRiskProfile(
            packageName = app.packageName,
            appName = app.appName,
            hasSmsPermissions = hasSms,
            hasNotificationAccess = hasNotificationAccess,
            hasAccessibilityService = hasAccessibility,
            hasOverlayPermission = hasOverlay,
            hasDeviceAdmin = hasDeviceAdmin,
            hasContactsPermission = hasContacts,
            hasMicrophonePermission = hasMicrophone,
            hasCameraPermission = hasCamera,
            hasLocationPermission = hasLocation,
            hasInstallPackagesPermission = hasInstallPackages,
            hasBackgroundExecutionCapability = hasBackgroundExecution,
            sensitiveCount = sensitiveCount,
            dangerousCombinations = combinations
        )
    }
}
