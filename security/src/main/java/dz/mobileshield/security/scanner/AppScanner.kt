package dz.mobileshield.security.scanner

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.AppOpsManager
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import android.view.accessibility.AccessibilityManager
import dz.mobileshield.core.model.ScannedAppMetadata
import dz.mobileshield.core.util.HashUtils
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File

/**
 * Enumerates installed packages using documented public Android APIs only.
 * Never uses root, private reflection hacks, or accessibility/keystroke spying.
 */
class AppScanner(private val context: Context) {

    private val packageManager: PackageManager = context.packageManager

    suspend fun scanInstalledPackages(
        includeSystemApps: Boolean = true,
        computeApkSha256ForUserApps: Boolean = true
    ): List<ScannedAppMetadata> = withContext(Dispatchers.IO) {
        val packages = getInstalledPackageInfos()
        val launcherPackages = queryLauncherPackages()
        val enabledAccessibilityMap = queryEnabledAccessibilityServicesByPackage()
        val activeDeviceAdminPackages = queryActiveDeviceAdminPackages()
        val notificationListenerPackages = queryEnabledNotificationListenerPackages()

        packages.mapNotNull { pkgInfo ->
            val appInfo = pkgInfo.applicationInfo ?: return@mapNotNull null
            val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            val isUpdatedSystem = (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0

            if (!includeSystemApps && isSystem && !isUpdatedSystem) {
                return@mapNotNull null
            }

            val pkgName = pkgInfo.packageName
            val appName = runCatching {
                packageManager.getApplicationLabel(appInfo).toString()
            }.getOrDefault(pkgName)

            val versionCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                pkgInfo.longVersionCode
            } else {
                @Suppress("DEPRECATION")
                pkgInfo.versionCode.toLong()
            }

            val installer = resolveInstallerPackageName(pkgName)
            val requestedPerms = pkgInfo.requestedPermissions?.toList().orEmpty()
            val grantedPerms = extractGrantedPermissions(pkgInfo)
            val certHashes = extractSigningCertSha256(pkgInfo)

            val apkSha256 = if (computeApkSha256ForUserApps && (!isSystem || isUpdatedSystem)) {
                appInfo.publicSourceDir?.let { path ->
                    HashUtils.sha256Hex(File(path))
                }.orEmpty()
            } else {
                ""
            }

            val hasOverlay = checkOverlayPermission(pkgName, appInfo.uid, requestedPerms)

            ScannedAppMetadata(
                packageName = pkgName,
                appName = appName,
                versionName = pkgInfo.versionName ?: "unknown",
                versionCode = versionCode,
                isSystemApp = isSystem,
                isUpdatedSystemApp = isUpdatedSystem,
                hasLauncherIcon = launcherPackages.contains(pkgName),
                installerPackageName = installer,
                firstInstallTimeMillis = pkgInfo.firstInstallTime,
                lastUpdateTimeMillis = pkgInfo.lastUpdateTime,
                apkSha256 = apkSha256,
                signingCertSha256List = certHashes,
                requestedPermissions = requestedPerms,
                grantedPermissions = grantedPerms,
                enabledAccessibilityServices = enabledAccessibilityMap[pkgName].orEmpty(),
                hasOverlayPermission = hasOverlay,
                isActiveDeviceAdmin = activeDeviceAdminPackages.contains(pkgName),
                hasNotificationListenerAccess = notificationListenerPackages.contains(pkgName)
            )
        }.sortedByDescending { it.firstInstallTimeMillis }
    }

    private fun getInstalledPackageInfos(): List<PackageInfo> {
        val flags = PackageManager.GET_PERMISSIONS or
            PackageManager.GET_SIGNING_CERTIFICATES or
            PackageManager.GET_META_DATA
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            packageManager.getInstalledPackages(PackageManager.PackageInfoFlags.of(flags.toLong()))
        } else {
            @Suppress("DEPRECATION")
            packageManager.getInstalledPackages(flags)
        }
    }

    private fun queryLauncherPackages(): Set<String> {
        val mainIntent = Intent(Intent.ACTION_MAIN, null).apply {
            addCategory(Intent.CATEGORY_LAUNCHER)
        }
        val activities = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            packageManager.queryIntentActivities(
                mainIntent,
                PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_ALL.toLong())
            )
        } else {
            @Suppress("DEPRECATION")
            packageManager.queryIntentActivities(mainIntent, PackageManager.MATCH_ALL)
        }
        return activities.mapNotNull { it.activityInfo?.packageName }.toSet()
    }

    private fun resolveInstallerPackageName(packageName: String): String? {
        return runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                packageManager.getInstallSourceInfo(packageName).installingPackageName
            } else {
                @Suppress("DEPRECATION")
                packageManager.getInstallerPackageName(packageName)
            }
        }.getOrNull()
    }

    private fun extractGrantedPermissions(pkgInfo: PackageInfo): List<String> {
        val perms = pkgInfo.requestedPermissions ?: return emptyList()
        val flags = pkgInfo.requestedPermissionsFlags ?: return emptyList()
        val granted = mutableListOf<String>()
        for (i in perms.indices) {
            if (i < flags.size && (flags[i] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0) {
                granted.add(perms[i])
            }
        }
        return granted
    }

    private fun extractSigningCertSha256(pkgInfo: PackageInfo): List<String> {
        val signingInfo = pkgInfo.signingInfo ?: return emptyList()
        val signatures = if (signingInfo.hasMultipleSigners()) {
            signingInfo.apkContentsSigners
        } else {
            signingInfo.signingCertificateHistory
        } ?: return emptyList()

        return signatures.map { sig ->
            HashUtils.sha256Hex(sig.toByteArray())
        }.distinct()
    }

    private fun queryEnabledAccessibilityServicesByPackage(): Map<String, List<String>> {
        val am = context.getSystemService(Context.ACCESSIBILITY_SERVICE) as? AccessibilityManager
            ?: return emptyMap()
        val enabled = am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
        val result = mutableMapOf<String, MutableList<String>>()
        for (serviceInfo in enabled) {
            val resolveService = serviceInfo.resolveInfo?.serviceInfo ?: continue
            val pkg = resolveService.packageName ?: continue
            val cls = resolveService.name ?: continue
            result.getOrPut(pkg) { mutableListOf() }.add(cls)
        }
        return result
    }

    private fun queryActiveDeviceAdminPackages(): Set<String> {
        val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
            ?: return emptySet()
        val admins: List<ComponentName> = dpm.activeAdmins.orEmpty()
        return admins.map { it.packageName }.toSet()
    }

    private fun queryEnabledNotificationListenerPackages(): Set<String> {
        val flat = Settings.Secure.getString(
            context.contentResolver,
            "enabled_notification_listeners"
        ).orEmpty()
        if (flat.isBlank()) return emptySet()
        return flat.split(":")
            .mapNotNull { ComponentName.unflattenFromString(it)?.packageName }
            .toSet()
    }

    private fun checkOverlayPermission(
        packageName: String,
        uid: Int,
        requestedPermissions: List<String>
    ): Boolean {
        if (!requestedPermissions.contains("android.permission.SYSTEM_ALERT_WINDOW")) {
            return false
        }
        return runCatching {
            val appOps = context.getSystemService(Context.APP_OPS_SERVICE) as? AppOpsManager
                ?: return false
            val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                appOps.unsafeCheckOpNoThrow(
                    AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW,
                    uid,
                    packageName
                )
            } else {
                @Suppress("DEPRECATION")
                appOps.checkOpNoThrow(
                    AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW,
                    uid,
                    packageName
                )
            }
            mode == AppOpsManager.MODE_ALLOWED
        }.getOrDefault(false)
    }
}
