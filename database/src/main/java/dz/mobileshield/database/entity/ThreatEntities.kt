package dz.mobileshield.database.entity

import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

@Entity(tableName = "threat_categories")
data class ThreatCategory(
    @PrimaryKey val categoryCode: String,
    val nameEn: String,
    val nameFr: String,
    val nameAr: String,
    val descriptionEn: String,
    val defaultSeverity: String
)

@Entity(
    tableName = "malicious_applications",
    indices = [Index(value = ["packageName"], unique = true)]
)
data class MaliciousApplication(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val packageName: String,
    val familyName: String,
    val categoryCode: String,
    val severity: String,
    val description: String,
    val isTestSample: Boolean = false,
    val addedAtVersion: Int
)

@Entity(
    tableName = "package_fingerprints",
    indices = [Index(value = ["sha256Hash"], unique = true)]
)
data class PackageFingerprint(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val sha256Hash: String,
    val packageNameHint: String?,
    val familyName: String,
    val categoryCode: String,
    val isTestSample: Boolean = false,
    val addedAtVersion: Int
)

@Entity(
    tableName = "certificate_fingerprints",
    indices = [Index(value = ["certSha256"], unique = true)]
)
data class CertificateFingerprint(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val certSha256: String,
    val label: String,
    val categoryCode: String,
    val isTestSample: Boolean = false,
    val addedAtVersion: Int
)

@Entity(
    tableName = "malicious_domains",
    indices = [Index(value = ["domain"], unique = true)]
)
data class MaliciousDomain(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val domain: String,
    val categoryCode: String,
    val reason: String,
    val isUserCustom: Boolean = false,
    val isTestSample: Boolean = false,
    val addedAtVersion: Int
)

@Entity(
    tableName = "malicious_ip_addresses",
    indices = [Index(value = ["ipAddress"], unique = true)]
)
data class MaliciousIPAddress(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val ipAddress: String,
    val categoryCode: String,
    val reason: String,
    val isTestSample: Boolean = false,
    val addedAtVersion: Int
)

@Entity(
    tableName = "threat_evidence",
    indices = [Index(value = ["scanId"]), Index(value = ["packageName"])]
)
data class ThreatEvidence(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val scanId: Long,
    val packageName: String,
    val appName: String,
    val indicatorCode: String,
    val evidenceText: String,
    val weight: Int,
    val confidence: String,
    val detectedAtMillis: Long
)

@Entity(tableName = "scan_history")
data class ScanHistory(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val timestampMillis: Long,
    val scanType: String,
    val totalAppsScanned: Int,
    val criticalCount: Int,
    val highCount: Int,
    val mediumCount: Int,
    val lowCount: Int,
    val overallRiskScore: Int,
    val durationMillis: Long
)

@Entity(
    tableName = "user_allowlist",
    indices = [Index(value = ["entryType", "value"], unique = true)]
)
data class UserAllowlist(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val entryType: String, // "PACKAGE" or "DOMAIN"
    val value: String,
    val note: String,
    val createdAtMillis: Long
)

@Entity(tableName = "threat_database_version")
data class ThreatDatabaseVersion(
    @PrimaryKey val id: Int = 1,
    val versionNumber: Int,
    val releaseTimestamp: String,
    val payloadSha256: String,
    val signerKeyId: String,
    val feedDescription: String,
    val importedAtMillis: Long
)

@Entity(
    tableName = "dns_connection_logs",
    indices = [Index(value = ["timestampMillis"])]
)
data class DnsConnectionLog(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val timestampMillis: Long,
    val queriedDomain: String,
    val queryType: String,
    val action: String, // "ALLOWED", "BLOCKED_FEED", "BLOCKED_USER", "ALLOWLISTED"
    val reason: String,
    val clientAddress: String
)
