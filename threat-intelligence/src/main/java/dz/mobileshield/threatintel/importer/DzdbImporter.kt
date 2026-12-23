package dz.mobileshield.threatintel.importer

import android.content.Context
import android.net.Uri
import dz.mobileshield.database.ShieldDatabase
import dz.mobileshield.database.entity.CertificateFingerprint
import dz.mobileshield.database.entity.MaliciousApplication
import dz.mobileshield.database.entity.MaliciousDomain
import dz.mobileshield.database.entity.MaliciousIPAddress
import dz.mobileshield.database.entity.PackageFingerprint
import dz.mobileshield.database.entity.ThreatCategory
import dz.mobileshield.database.entity.ThreatDatabaseVersion
import dz.mobileshield.threatintel.crypto.DzdbSignatureVerifier
import kotlinx.coroutines.sync.Mutex
import java.net.InetAddress
import dz.mobileshield.threatintel.model.DzdbImportResult
import dz.mobileshield.threatintel.model.DzdbPayload
import dz.mobileshield.threatintel.model.ImportErrorCode
import dz.mobileshield.threatintel.model.SignedDzdbContainer
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import java.io.File
import java.io.ByteArrayOutputStream

/**
 * Offline .dzdb threat feed importer with:
 * - Android SAF Uri & raw stream support
 * - SHA-256 payload integrity check
 * - ECDSA P-256 digital signature verification
 * - Strict monotonic version rollback prevention
 * - Atomic Room transaction replacement + crash recovery journal
 */
class DzdbImporter(
    private val database: ShieldDatabase,
    private val journalManager: ImportJournalManager,
    private val publicKeyDerBase64: String = DzdbSignatureVerifier.EMBEDDED_PUBLIC_KEY_DER_BASE64,
    private val expectedSignerKeyId: String = DzdbSignatureVerifier.EMBEDDED_KEY_ID
) {

    private val importMutex = Mutex()
    private val json = Json {
        ignoreUnknownKeys = true
        isLenient = false
    }

    suspend fun importFromUri(context: Context, uri: Uri): DzdbImportResult = withContext(Dispatchers.IO) {
        val rawBytes = runCatching {
            context.contentResolver.openInputStream(uri)?.use { input ->
                val output = ByteArrayOutputStream()
                val buffer = ByteArray(8192)
                var total = 0
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    total += count
                    if (total > MAX_DZDB_BYTES) throw IllegalArgumentException(".dzdb file exceeds 10 MB limit")
                    output.write(buffer, 0, count)
                }
                output.toByteArray()
            }
        }.getOrNull() ?: return@withContext DzdbImportResult.Failure(
            code = ImportErrorCode.IO_OR_PARSE_ERROR,
            message = "Unable to open selected .dzdb file stream."
        )
        importFromBytes(rawBytes)
    }

    suspend fun importFromBytes(rawBytes: ByteArray): DzdbImportResult = withContext(Dispatchers.IO) {
        importMutex.lock()
        try {
        if (rawBytes.isEmpty() || rawBytes.size > MAX_DZDB_BYTES) {
            return@withContext DzdbImportResult.Failure(
                code = ImportErrorCode.INVALID_FORMAT,
                message = "Invalid .dzdb file size (${rawBytes.size} bytes)."
            )
        }

        // Write to staging first so interrupted reads never touch live tables
        journalManager.writeStagingFile(rawBytes)

        val container = runCatching {
            json.decodeFromString<SignedDzdbContainer>(rawBytes.toString(Charsets.UTF_8))
        }.getOrElse { err ->
            journalManager.markImportCommitted()
            return@withContext DzdbImportResult.Failure(
                code = ImportErrorCode.INVALID_FORMAT,
                message = "Malformed .dzdb container JSON: ${err.message}"
            )
        }

        if (container.format != "DZ-THREAT-DB-SIGNED-V1" ||
            container.algorithm != "SHA256withECDSA-P256" ||
            container.signerKeyId != expectedSignerKeyId
        ) {
            journalManager.markImportCommitted()
            return@withContext DzdbImportResult.Failure(
                code = ImportErrorCode.INVALID_FORMAT,
                message = "Unsupported .dzdb format, signature algorithm, or signer key ID. Expected signer: $expectedSignerKeyId."
            )
        }

        // 1. Verify SHA-256 + ECDSA signature before touching database
        when (val verifyResult = DzdbSignatureVerifier.verify(
            canonicalPayloadJson = container.canonicalPayloadJson,
            expectedSha256Hex = container.payloadSha256,
            signatureBase64 = container.signatureBase64,
            publicKeyDerBase64 = publicKeyDerBase64
        )) {
            is DzdbSignatureVerifier.VerificationOutcome.HashMismatch -> {
                journalManager.markImportCommitted()
                return@withContext DzdbImportResult.Failure(
                    code = ImportErrorCode.HASH_MISMATCH,
                    message = "SHA-256 integrity mismatch (expected ${verifyResult.expected.take(12)}..., got ${verifyResult.actual.take(12)}...)."
                )
            }
            is DzdbSignatureVerifier.VerificationOutcome.InvalidSignature -> {
                journalManager.markImportCommitted()
                return@withContext DzdbImportResult.Failure(
                    code = ImportErrorCode.INVALID_SIGNATURE,
                    message = "Cryptographic signature verification failed. File rejected."
                )
            }
            is DzdbSignatureVerifier.VerificationOutcome.Valid -> Unit
        }

        // 2. Parse verified payload
        val payload = runCatching {
            json.decodeFromString<DzdbPayload>(container.canonicalPayloadJson)
        }.getOrElse { err ->
            journalManager.markImportCommitted()
            return@withContext DzdbImportResult.Failure(
                code = ImportErrorCode.IO_OR_PARSE_ERROR,
                message = "Verified payload JSON parse error: ${err.message}"
            )
        }

        // 3. Validate the signed payload schema and every externally supplied identifier.
        val validationError = validatePayload(payload)
        if (validationError != null) {
            journalManager.markImportCommitted()
            return@withContext DzdbImportResult.Failure(
                code = ImportErrorCode.INVALID_FORMAT,
                message = validationError
            )
        }

        // 4. Enforce monotonic versioning (Rollback prevention)
        val dao = database.threatIntelDao()
        val currentVersion = dao.getDatabaseVersion()?.versionNumber ?: 0
        if (payload.databaseVersion <= currentVersion) {
            journalManager.markImportCommitted()
            return@withContext DzdbImportResult.Failure(
                code = ImportErrorCode.ROLLBACK_REJECTED,
                message = "Rollback blocked: incoming version v${payload.databaseVersion} is not newer than installed v$currentVersion."
            )
        }

        // 5. Mark journal PENDING and perform atomic Room replacement
        journalManager.markImportStarted(payload.databaseVersion, container.payloadSha256)

        val newVersionEntity = ThreatDatabaseVersion(
            id = 1,
            versionNumber = payload.databaseVersion,
            releaseTimestamp = payload.releaseTimestamp,
            payloadSha256 = container.payloadSha256,
            signerKeyId = container.signerKeyId,
            feedDescription = payload.feedDescription,
            importedAtMillis = System.currentTimeMillis()
        )

        dao.replaceFeedAtomically(
            version = newVersionEntity,
            categories = payload.categories.map {
                ThreatCategory(
                    categoryCode = it.categoryCode,
                    nameEn = it.nameEn,
                    nameFr = it.nameFr,
                    nameAr = it.nameAr,
                    descriptionEn = it.descriptionEn,
                    defaultSeverity = it.defaultSeverity
                )
            },
            apps = payload.maliciousApplications.map {
                MaliciousApplication(
                    packageName = it.packageName,
                    familyName = it.familyName,
                    categoryCode = it.categoryCode,
                    severity = it.severity,
                    description = it.description,
                    isTestSample = it.isTestSample,
                    addedAtVersion = payload.databaseVersion
                )
            },
            pkgFingerprints = payload.packageFingerprints.map {
                PackageFingerprint(
                    sha256Hash = it.sha256Hash.lowercase(),
                    packageNameHint = it.packageNameHint,
                    familyName = it.familyName,
                    categoryCode = it.categoryCode,
                    isTestSample = it.isTestSample,
                    addedAtVersion = payload.databaseVersion
                )
            },
            certFingerprints = payload.certificateFingerprints.map {
                CertificateFingerprint(
                    certSha256 = it.certSha256.lowercase(),
                    label = it.label,
                    categoryCode = it.categoryCode,
                    isTestSample = it.isTestSample,
                    addedAtVersion = payload.databaseVersion
                )
            },
            domains = payload.maliciousDomains.map {
                MaliciousDomain(
                    domain = it.domain.lowercase().trimEnd('.'),
                    categoryCode = it.categoryCode,
                    reason = it.reason,
                    isUserCustom = false,
                    isTestSample = it.isTestSample,
                    addedAtVersion = payload.databaseVersion
                )
            },
            ips = payload.maliciousIpAddresses.map {
                MaliciousIPAddress(
                    ipAddress = it.ipAddress.trim(),
                    categoryCode = it.categoryCode,
                    reason = it.reason,
                    isTestSample = it.isTestSample,
                    addedAtVersion = payload.databaseVersion
                )
            }
        )

        journalManager.markImportCommitted()

        DzdbImportResult.Success(
            newVersion = payload.databaseVersion,
            previousVersion = currentVersion,
            appsCount = payload.maliciousApplications.size,
            domainsCount = payload.maliciousDomains.size,
            payloadSha256 = container.payloadSha256
        )
        } finally {
            importMutex.unlock()
        }
    }

    private fun validatePayload(payload: DzdbPayload): String? {
        if (payload.schemaVersion != 1) return "Unsupported threat-feed schema version."
        if (payload.databaseVersion <= 0) return "Threat-feed version must be a positive integer."
        if (payload.feedDescription.isBlank() || payload.feedDescription.length > 240) return "Invalid feed description."
        if (runCatching { java.time.Instant.parse(payload.releaseTimestamp) }.isFailure) return "Invalid release timestamp; expected ISO-8601 UTC."
        if (payload.maliciousApplications.size > 50000 || payload.maliciousDomains.size > 100000 ||
            payload.packageFingerprints.size > 50000 || payload.certificateFingerprints.size > 20000 ||
            payload.maliciousIpAddresses.size > 50000 || payload.categories.size > 512) return "Threat feed exceeds an allowed entry limit."

        val packageRegex = Regex("^[A-Za-z0-9_]+(\\.[A-Za-z0-9_]+)+$")
        val domainRegex = Regex("^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
        val hashRegex = Regex("^[a-fA-F0-9]{64}$")
        if (payload.maliciousApplications.any { !packageRegex.matches(it.packageName) || it.familyName.length > 100 || it.description.length > 1000 || it.severity.uppercase() !in setOf("LOW", "MEDIUM", "HIGH", "CRITICAL") }) return "Invalid malicious application entry."
        if (payload.maliciousApplications.map { it.packageName }.distinct().size != payload.maliciousApplications.size) return "Duplicate package names in threat feed."
        if (payload.packageFingerprints.any { !hashRegex.matches(it.sha256Hash) }) return "Invalid package SHA-256 fingerprint."
        if (payload.packageFingerprints.map { it.sha256Hash.lowercase() }.distinct().size != payload.packageFingerprints.size) return "Duplicate package fingerprints."
        if (payload.certificateFingerprints.any { !hashRegex.matches(it.certSha256) }) return "Invalid certificate SHA-256 fingerprint."
        if (payload.certificateFingerprints.map { it.certSha256.lowercase() }.distinct().size != payload.certificateFingerprints.size) return "Duplicate certificate fingerprints."
        if (payload.maliciousDomains.any { !domainRegex.matches(it.domain.lowercase().trimEnd('.')) || it.reason.length > 1000 }) return "Invalid malicious domain entry."
        if (payload.maliciousDomains.map { it.domain.lowercase().trimEnd('.') }.distinct().size != payload.maliciousDomains.size) return "Duplicate domains in threat feed."
        if (payload.maliciousIpAddresses.any { !isIpLiteral(it.ipAddress) || it.reason.length > 1000 }) return "Invalid IP address entry."
        if (payload.maliciousIpAddresses.map { it.ipAddress.trim().lowercase() }.distinct().size != payload.maliciousIpAddresses.size) return "Duplicate IP address entries."
        if (payload.categories.map { it.categoryCode }.distinct().size != payload.categories.size) return "Duplicate threat categories."
        if (payload.categories.any { it.categoryCode.isBlank() || it.categoryCode.length > 64 || it.nameEn.length > 120 || it.nameFr.length > 120 || it.nameAr.length > 120 }) return "Invalid threat category entry."
        return null
    }

    private fun isIpLiteral(value: String): Boolean {
        val candidate = value.trim()
        if (candidate.contains(':')) {
            if (!candidate.matches(Regex("[0-9a-fA-F:.]+"))) return false
            return runCatching { InetAddress.getByName(candidate).address.size == 16 }.getOrDefault(false)
        }
        val parts = candidate.split('.')
        return parts.size == 4 && parts.all { part ->
            part.isNotEmpty() && part.length <= 3 && part.all(Char::isDigit) && part.toIntOrNull()?.let { it in 0..255 } == true
        }
    }

    companion object {
        private const val MAX_DZDB_BYTES = 10 * 1024 * 1024 // 10 MB safety cap
        fun defaultJournalDir(context: Context): File = File(context.filesDir, "dzdb_journal")
    }
}
