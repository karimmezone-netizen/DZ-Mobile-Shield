package dz.mobileshield.threatintel.model

import kotlinx.serialization.Serializable

@Serializable
data class SignedDzdbContainer(
    val format: String,
    val algorithm: String,
    val signerKeyId: String,
    val payloadSha256: String,
    val signatureBase64: String,
    val canonicalPayloadJson: String
)

@Serializable
data class DzdbPayload(
    val schemaVersion: Int,
    val databaseVersion: Int,
    val releaseTimestamp: String,
    val feedDescription: String,
    val categories: List<DzdbCategoryDto> = emptyList(),
    val maliciousApplications: List<DzdbMaliciousAppDto> = emptyList(),
    val packageFingerprints: List<DzdbPackageFingerprintDto> = emptyList(),
    val certificateFingerprints: List<DzdbCertFingerprintDto> = emptyList(),
    val maliciousDomains: List<DzdbDomainDto> = emptyList(),
    val maliciousIpAddresses: List<DzdbIpDto> = emptyList()
)

@Serializable
data class DzdbCategoryDto(
    val categoryCode: String,
    val nameEn: String,
    val nameFr: String,
    val nameAr: String,
    val descriptionEn: String,
    val defaultSeverity: String
)

@Serializable
data class DzdbMaliciousAppDto(
    val packageName: String,
    val familyName: String,
    val categoryCode: String,
    val severity: String,
    val description: String,
    val isTestSample: Boolean = false
)

@Serializable
data class DzdbPackageFingerprintDto(
    val sha256Hash: String,
    val packageNameHint: String? = null,
    val familyName: String,
    val categoryCode: String,
    val isTestSample: Boolean = false
)

@Serializable
data class DzdbCertFingerprintDto(
    val certSha256: String,
    val label: String,
    val categoryCode: String,
    val isTestSample: Boolean = false
)

@Serializable
data class DzdbDomainDto(
    val domain: String,
    val categoryCode: String,
    val reason: String,
    val isTestSample: Boolean = false
)

@Serializable
data class DzdbIpDto(
    val ipAddress: String,
    val categoryCode: String,
    val reason: String,
    val isTestSample: Boolean = false
)

sealed interface DzdbImportResult {
    data class Success(
        val newVersion: Int,
        val previousVersion: Int,
        val appsCount: Int,
        val domainsCount: Int,
        val payloadSha256: String
    ) : DzdbImportResult

    data class Failure(
        val code: ImportErrorCode,
        val message: String
    ) : DzdbImportResult
}

enum class ImportErrorCode {
    INVALID_FORMAT,
    HASH_MISMATCH,
    INVALID_SIGNATURE,
    ROLLBACK_REJECTED,
    IO_OR_PARSE_ERROR
}
