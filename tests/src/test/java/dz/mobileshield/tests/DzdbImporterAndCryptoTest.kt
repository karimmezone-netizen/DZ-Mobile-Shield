package dz.mobileshield.tests

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import dz.mobileshield.core.util.HashUtils
import dz.mobileshield.database.ShieldDatabase
import dz.mobileshield.threatintel.crypto.DzdbSignatureVerifier
import dz.mobileshield.threatintel.importer.DzdbImporter
import dz.mobileshield.threatintel.importer.ImportJournalManager
import dz.mobileshield.threatintel.model.DzdbImportResult
import dz.mobileshield.threatintel.model.ImportErrorCode
import dz.mobileshield.threatintel.model.SignedDzdbContainer
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import java.io.File
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64

@RunWith(RobolectricTestRunner::class)
class DzdbImporterAndCryptoTest {

    private lateinit var db: ShieldDatabase
    private lateinit var journalDir: File
    private lateinit var journalManager: ImportJournalManager

    @Before
    fun setUp() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        db = Room.inMemoryDatabaseBuilder(context, ShieldDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        journalDir = File(context.cacheDir, "test_journal_${System.nanoTime()}")
        journalManager = ImportJournalManager(journalDir)
    }

    @After
    fun tearDown() {
        db.close()
        journalDir.deleteRecursively()
    }

    private fun generateTestKeyPairAndSign(payloadJson: String): Pair<String, SignedDzdbContainer> {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        val kp = kpg.generateKeyPair()

        val pubB64 = Base64.getEncoder().encodeToString(kp.public.encoded)
        val sha256 = HashUtils.sha256Hex(payloadJson)

        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(kp.private)
        signer.update(payloadJson.toByteArray(Charsets.UTF_8))
        val sigB64 = Base64.getEncoder().encodeToString(signer.sign())

        val container = SignedDzdbContainer(
            format = "DZ-THREAT-DB-SIGNED-V1",
            algorithm = "SHA256withECDSA-P256",
            signerKeyId = "unit-test-key",
            payloadSha256 = sha256,
            signatureBase64 = sigB64,
            canonicalPayloadJson = payloadJson
        )
        return pubB64 to container
    }

    @Test
    fun `valid signed dzdb imports cleanly and rejects replay rollback`() = runTest {
        val payloadV2 = """{"schemaVersion":1,"databaseVersion":2,"releaseTimestamp":"2026-12-23T12:00:00Z","feedDescription":"Test Feed v2","maliciousDomains":[{"domain":"test-blocked.dzshield.test","categoryCode":"C2_TEST_INFRASTRUCTURE","reason":"Unit test","isTestSample":true}]}"""
        val (pubKeyB64, containerV2) = generateTestKeyPairAndSign(payloadV2)
        val importer = DzdbImporter(db, journalManager, publicKeyDerBase64 = pubKeyB64, expectedSignerKeyId = "unit-test-key")

        val rawV2 = Json.encodeToString(containerV2).toByteArray(Charsets.UTF_8)
        val firstResult = importer.importFromBytes(rawV2)
        assertTrue(firstResult is DzdbImportResult.Success)
        assertEquals(2, (firstResult as DzdbImportResult.Success).newVersion)

        // Re-importing v2 or older v1 must be rejected as rollback
        val replayResult = importer.importFromBytes(rawV2)
        assertTrue(replayResult is DzdbImportResult.Failure)
        assertEquals(ImportErrorCode.ROLLBACK_REJECTED, (replayResult as DzdbImportResult.Failure).code)
    }

    @Test
    fun `tampered signature is rejected without modifying database`() = runTest {
        val payload = """{"schemaVersion":1,"databaseVersion":5,"releaseTimestamp":"2026-12-23T12:00:00Z","feedDescription":"Tampered Feed"}"""
        val (pubKeyB64, validContainer) = generateTestKeyPairAndSign(payload)
        val tampered = validContainer.copy(
            signatureBase64 = Base64.getEncoder().encodeToString(ByteArray(64) { 0x42 })
        )
        val importer = DzdbImporter(db, journalManager, publicKeyDerBase64 = pubKeyB64, expectedSignerKeyId = "unit-test-key")

        val result = importer.importFromBytes(Json.encodeToString(tampered).toByteArray(Charsets.UTF_8))
        assertTrue(result is DzdbImportResult.Failure)
        assertEquals(ImportErrorCode.INVALID_SIGNATURE, (result as DzdbImportResult.Failure).code)
        assertNull(db.threatIntelDao().getDatabaseVersion())
    }

    @Test
    fun `interrupted import journal is detected and cleaned on recovery`() {
        journalManager.writeStagingFile("partial-bytes".toByteArray())
        journalManager.markImportStarted(targetVersion = 9, payloadSha256 = "deadbeef")

        val recoveryNotice = journalManager.recoverIfInterrupted()
        assertNotNull(recoveryNotice)
        assertTrue(recoveryNotice!!.contains("Recovered cleanly"))
        // Second call sees clean state
        assertNull(journalManager.recoverIfInterrupted())
    }

    @Test
    fun `embedded public key constant is valid X509 ECDSA key`() {
        val outcome = DzdbSignatureVerifier.verify(
            canonicalPayloadJson = "{}",
            expectedSha256Hex = HashUtils.sha256Hex("{}"),
            signatureBase64 = Base64.getEncoder().encodeToString(ByteArray(64))
        )
        assertTrue(outcome is DzdbSignatureVerifier.VerificationOutcome.InvalidSignature)
    }
}
