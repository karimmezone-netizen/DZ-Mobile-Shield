package dz.mobileshield.security.coordinator

import android.content.Context
import dz.mobileshield.core.model.DeviceScanSummary
import dz.mobileshield.core.model.RiskSeverity
import dz.mobileshield.database.ShieldDatabase
import dz.mobileshield.database.entity.ScanHistory
import dz.mobileshield.database.entity.ThreatEvidence
import dz.mobileshield.security.analyzer.PermissionAnalyzer
import dz.mobileshield.security.antistealth.AntiStealthEngine
import dz.mobileshield.security.risk.RiskEngine
import dz.mobileshield.security.scanner.AppScanner
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Coordinates local security scans, cross-references Room Threat Intel & Allowlists,
 * persists ScanHistory + ThreatEvidence locally, and returns a transparent DeviceScanSummary.
 */
class SecurityScanCoordinator(
    private val context: Context,
    private val database: ShieldDatabase = ShieldDatabase.getInstance(context),
    private val appScanner: AppScanner = AppScanner(context),
    private val permissionAnalyzer: PermissionAnalyzer = PermissionAnalyzer(),
    private val antiStealthEngine: AntiStealthEngine = AntiStealthEngine(),
    private val riskEngine: RiskEngine = RiskEngine()
) {

    suspend fun runFullDeviceScan(
        scanType: String = "FULL_DEVICE_SCAN",
        includeSystemApps: Boolean = true
    ): DeviceScanSummary = withContext(Dispatchers.IO) {
        val startMillis = System.currentTimeMillis()
        val scannedApps = appScanner.scanInstalledPackages(
            includeSystemApps = includeSystemApps,
            computeApkSha256ForUserApps = true
        )

        val threatDao = database.threatIntelDao()
        val allowlistDao = database.allowlistDao()
        val historyDao = database.scanHistoryDao()

        val allowlistedPackages = allowlistDao.getByType("PACKAGE")
            .map { it.value }
            .toSet()

        val assessments = mutableListOf<dz.mobileshield.core.model.RiskAssessment>()
        val antiStealthFindings = mutableListOf<dz.mobileshield.core.model.AntiStealthFinding>()
        val permissionProfiles = mutableListOf<dz.mobileshield.core.model.PermissionRiskProfile>()

        for (app in scannedApps) {
            val permProfile = permissionAnalyzer.analyze(app)
            permissionProfiles.add(permProfile)

            val stealthFinding = antiStealthEngine.inspect(app)
            if (stealthFinding != null) {
                antiStealthFindings.add(stealthFinding)
            }

            val matchedApp = threatDao.findMaliciousPackage(app.packageName)
            val matchedPkgFp = if (app.apkSha256.isNotEmpty()) {
                threatDao.findPackageFingerprint(app.apkSha256)
            } else {
                null
            }
            val matchedCertFp = app.signingCertSha256List.firstNotNullOfOrNull { certHash ->
                threatDao.findCertificateFingerprint(certHash)
            }

            val assessment = riskEngine.evaluate(
                app = app,
                permissionProfile = permProfile,
                antiStealthFinding = stealthFinding,
                matchedThreatApp = matchedApp,
                matchedPkgFingerprint = matchedPkgFp,
                matchedCertFingerprint = matchedCertFp,
                isAllowlisted = allowlistedPackages.contains(app.packageName)
            )
            assessments.add(assessment)
        }

        val sortedAssessments = assessments.sortedByDescending { it.score }
        val criticalCount = sortedAssessments.count { it.severity == RiskSeverity.CRITICAL }
        val highCount = sortedAssessments.count { it.severity == RiskSeverity.HIGH }
        val mediumCount = sortedAssessments.count { it.severity == RiskSeverity.MEDIUM }
        val lowCount = sortedAssessments.count { it.severity == RiskSeverity.LOW }
        val cleanCount = sortedAssessments.count { it.severity == RiskSeverity.CLEAN }

        val overallScore = sortedAssessments.maxOfOrNull { it.score } ?: 0
        val overallSeverity = riskEngine.mapScoreToSeverity(overallScore)
        val durationMillis = (System.currentTimeMillis() - startMillis).coerceAtLeast(1L)

        val scanId = historyDao.insertScan(
            ScanHistory(
                timestampMillis = startMillis,
                scanType = scanType,
                totalAppsScanned = scannedApps.size,
                criticalCount = criticalCount,
                highCount = highCount,
                mediumCount = mediumCount,
                lowCount = lowCount,
                overallRiskScore = overallScore,
                durationMillis = durationMillis
            )
        )

        val evidenceEntities = sortedAssessments.flatMap { assessment ->
            assessment.indicators.map { ind ->
                ThreatEvidence(
                    scanId = scanId,
                    packageName = assessment.packageName,
                    appName = assessment.appName,
                    indicatorCode = ind.code.name,
                    evidenceText = ind.evidence,
                    weight = ind.weight,
                    confidence = ind.confidence.name,
                    detectedAtMillis = startMillis
                )
            }
        }
        if (evidenceEntities.isNotEmpty()) {
            historyDao.insertEvidence(evidenceEntities)
        }

        val userAppsCount = scannedApps.count { !it.isSystemApp || it.isUpdatedSystemApp }
        val systemAppsCount = scannedApps.size - userAppsCount

        DeviceScanSummary(
            scanId = scanId,
            timestampMillis = startMillis,
            totalAppsScanned = scannedApps.size,
            userAppsScanned = userAppsCount,
            systemAppsScanned = systemAppsCount,
            criticalCount = criticalCount,
            highCount = highCount,
            mediumCount = mediumCount,
            lowCount = lowCount,
            cleanCount = cleanCount,
            overallDeviceScore = overallScore,
            overallSeverity = overallSeverity,
            assessments = sortedAssessments,
            antiStealthFindings = antiStealthFindings.sortedByDescending { it.severity.ordinal },
            permissionProfiles = permissionProfiles.sortedByDescending { it.sensitiveCount },
            durationMillis = durationMillis
        )
    }
}
