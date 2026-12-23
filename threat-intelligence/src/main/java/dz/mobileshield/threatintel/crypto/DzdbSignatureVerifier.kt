package dz.mobileshield.threatintel.crypto

import dz.mobileshield.core.util.HashUtils
import java.security.KeyFactory
import java.security.PublicKey
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

/**
 * Verifies offline .dzdb threat database packages using SHA-256 + ECDSA P-256 (SHA256withECDSA).
 * Contains ONLY the public verification key; private signing keys are never embedded in the APK.
 */
object DzdbSignatureVerifier {

    // X.509 SubjectPublicKeyInfo DER Base64 for dz-shield-feed-key-2026-01 (ECDSA P-256)
    const val EMBEDDED_PUBLIC_KEY_DER_BASE64 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEw/FKspPJcv9P7k2rzKarNiy6qNkJBEdDBv6dDazOn/BYkLxovB8Ftj6C8IwRI82/j4WLIGMl8cg7fX6cNDPvPQ=="
    const val EMBEDDED_KEY_ID = "dz-shield-feed-key-2026-01"

    fun verify(
        canonicalPayloadJson: String,
        expectedSha256Hex: String,
        signatureBase64: String,
        publicKeyDerBase64: String = EMBEDDED_PUBLIC_KEY_DER_BASE64
    ): VerificationOutcome {
        val payloadBytes = canonicalPayloadJson.toByteArray(Charsets.UTF_8)
        val computedSha256 = HashUtils.sha256Hex(payloadBytes)
        if (!computedSha256.equals(expectedSha256Hex.trim(), ignoreCase = true)) {
            return VerificationOutcome.HashMismatch(
                expected = expectedSha256Hex,
                actual = computedSha256
            )
        }

        val sigOk = runCatching {
            val keyBytes = Base64.getDecoder().decode(publicKeyDerBase64)
            val keySpec = X509EncodedKeySpec(keyBytes)
            val publicKey: PublicKey = KeyFactory.getInstance("EC").generatePublic(keySpec)

            val sigBytes = Base64.getDecoder().decode(signatureBase64.trim())
            val verifier = Signature.getInstance("SHA256withECDSA")
            verifier.initVerify(publicKey)
            verifier.update(payloadBytes)
            verifier.verify(sigBytes)
        }.getOrDefault(false)

        return if (sigOk) {
            VerificationOutcome.Valid(computedSha256)
        } else {
            VerificationOutcome.InvalidSignature
        }
    }

    sealed interface VerificationOutcome {
        data class Valid(val verifiedSha256: String) : VerificationOutcome
        data class HashMismatch(val expected: String, val actual: String) : VerificationOutcome
        data object InvalidSignature : VerificationOutcome
    }
}
