package dz.mobileshield.database.dao

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Transaction
import dz.mobileshield.database.entity.CertificateFingerprint
import dz.mobileshield.database.entity.DnsConnectionLog
import dz.mobileshield.database.entity.MaliciousApplication
import dz.mobileshield.database.entity.MaliciousDomain
import dz.mobileshield.database.entity.MaliciousIPAddress
import dz.mobileshield.database.entity.PackageFingerprint
import dz.mobileshield.database.entity.ScanHistory
import dz.mobileshield.database.entity.ThreatCategory
import dz.mobileshield.database.entity.ThreatDatabaseVersion
import dz.mobileshield.database.entity.ThreatEvidence
import dz.mobileshield.database.entity.UserAllowlist
import kotlinx.coroutines.flow.Flow

@Dao
interface ThreatIntelDao {
    @Query("SELECT * FROM threat_categories")
    suspend fun getAllCategories(): List<ThreatCategory>

    @Query("SELECT * FROM malicious_applications WHERE packageName = :packageName LIMIT 1")
    suspend fun findMaliciousPackage(packageName: String): MaliciousApplication?

    @Query("SELECT * FROM malicious_applications ORDER BY familyName ASC")
    fun observeMaliciousApplications(): Flow<List<MaliciousApplication>>

    @Query("SELECT * FROM package_fingerprints WHERE sha256Hash = :sha256 LIMIT 1")
    suspend fun findPackageFingerprint(sha256: String): PackageFingerprint?

    @Query("SELECT * FROM certificate_fingerprints WHERE certSha256 = :certSha256 LIMIT 1")
    suspend fun findCertificateFingerprint(certSha256: String): CertificateFingerprint?

    @Query("SELECT * FROM malicious_domains WHERE domain = :domain LIMIT 1")
    suspend fun findMaliciousDomain(domain: String): MaliciousDomain?

    @Query("SELECT * FROM malicious_domains ORDER BY domain ASC")
    fun observeMaliciousDomains(): Flow<List<MaliciousDomain>>

    @Query("SELECT * FROM malicious_domains")
    suspend fun getAllMaliciousDomains(): List<MaliciousDomain>

    @Query("SELECT * FROM malicious_ip_addresses WHERE ipAddress = :ip LIMIT 1")
    suspend fun findMaliciousIp(ip: String): MaliciousIPAddress?

    @Query("SELECT * FROM threat_database_version WHERE id = 1")
    fun observeDatabaseVersion(): Flow<ThreatDatabaseVersion?>

    @Query("SELECT * FROM threat_database_version WHERE id = 1")
    suspend fun getDatabaseVersion(): ThreatDatabaseVersion?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertCategories(items: List<ThreatCategory>)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertMaliciousApps(items: List<MaliciousApplication>)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertPackageFingerprints(items: List<PackageFingerprint>)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertCertificateFingerprints(items: List<CertificateFingerprint>)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertMaliciousDomains(items: List<MaliciousDomain>)

    /** A user block must never overwrite a signed-feed row for the same domain. */
    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertCustomDomain(item: MaliciousDomain)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertMaliciousIps(items: List<MaliciousIPAddress>)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertDatabaseVersion(version: ThreatDatabaseVersion)

    @Query("DELETE FROM malicious_domains WHERE isUserCustom = 0")
    suspend fun clearFeedDomains()

    @Query("DELETE FROM malicious_applications")
    suspend fun clearMaliciousApps()

    @Query("DELETE FROM package_fingerprints")
    suspend fun clearPackageFingerprints()

    @Query("DELETE FROM certificate_fingerprints")
    suspend fun clearCertificateFingerprints()

    @Query("DELETE FROM malicious_ip_addresses")
    suspend fun clearMaliciousIps()

    @Query("DELETE FROM threat_categories")
    suspend fun clearCategories()

    @Query("DELETE FROM malicious_domains WHERE domain = :domain AND isUserCustom = 1")
    suspend fun removeCustomBlockedDomain(domain: String)

    @Transaction
    suspend fun replaceFeedAtomically(
        version: ThreatDatabaseVersion,
        categories: List<ThreatCategory>,
        apps: List<MaliciousApplication>,
        pkgFingerprints: List<PackageFingerprint>,
        certFingerprints: List<CertificateFingerprint>,
        domains: List<MaliciousDomain>,
        ips: List<MaliciousIPAddress>
    ) {
        clearCategories()
        clearMaliciousApps()
        clearPackageFingerprints()
        clearCertificateFingerprints()
        clearFeedDomains()
        clearMaliciousIps()

        insertCategories(categories)
        insertMaliciousApps(apps)
        insertPackageFingerprints(pkgFingerprints)
        insertCertificateFingerprints(certFingerprints)
        insertMaliciousDomains(domains)
        insertMaliciousIps(ips)
        upsertDatabaseVersion(version)
    }
}

@Dao
interface ScanHistoryDao {
    @Insert
    suspend fun insertScan(scan: ScanHistory): Long

    @Insert
    suspend fun insertEvidence(evidence: List<ThreatEvidence>)

    @Query("SELECT * FROM scan_history ORDER BY timestampMillis DESC LIMIT 50")
    fun observeScanHistory(): Flow<List<ScanHistory>>

    @Query("SELECT * FROM threat_evidence WHERE scanId = :scanId ORDER BY weight DESC")
    suspend fun getEvidenceForScan(scanId: Long): List<ThreatEvidence>

    @Query("SELECT * FROM threat_evidence ORDER BY detectedAtMillis DESC LIMIT 200")
    fun observeRecentEvidence(): Flow<List<ThreatEvidence>>

    @Query("DELETE FROM scan_history")
    suspend fun clearHistory()

    @Query("DELETE FROM threat_evidence")
    suspend fun clearEvidence()
}

@Dao
interface AllowlistDao {
    @Query("SELECT * FROM user_allowlist ORDER BY createdAtMillis DESC")
    fun observeAllowlist(): Flow<List<UserAllowlist>>

    @Query("SELECT * FROM user_allowlist WHERE entryType = :type")
    suspend fun getByType(type: String): List<UserAllowlist>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(entry: UserAllowlist)

    @Query("DELETE FROM user_allowlist WHERE entryType = :type AND value = :value")
    suspend fun delete(type: String, value: String)
}

@Dao
interface DnsLogDao {
    @Insert
    suspend fun insertLog(log: DnsConnectionLog)

    @Query("SELECT * FROM dns_connection_logs ORDER BY timestampMillis DESC LIMIT 200")
    fun observeRecentLogs(): Flow<List<DnsConnectionLog>>

    @Query("DELETE FROM dns_connection_logs WHERE id NOT IN (SELECT id FROM dns_connection_logs ORDER BY timestampMillis DESC LIMIT 500)")
    suspend fun pruneOldLogs()

    @Query("DELETE FROM dns_connection_logs")
    suspend fun clearLogs()
}
