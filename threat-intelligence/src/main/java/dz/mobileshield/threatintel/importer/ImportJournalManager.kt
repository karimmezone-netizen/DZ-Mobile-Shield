package dz.mobileshield.threatintel.importer

import java.io.File

/**
 * Tracks in-flight .dzdb imports on disk so interrupted imports (process death, battery kill,
 * or I/O abort) are detected and cleaned up cleanly on next app launch.
 */
class ImportJournalManager(private val storageDir: File) {

    private val journalFile = File(storageDir, "dzdb_import_journal.state")
    private val stagingFile = File(storageDir, "dzdb_staging.tmp")

    fun writeStagingFile(rawBytes: ByteArray): File {
        storageDir.mkdirs()
        stagingFile.writeBytes(rawBytes)
        return stagingFile
    }

    fun markImportStarted(targetVersion: Int, payloadSha256: String) {
        storageDir.mkdirs()
        journalFile.writeText(
            "PENDING|$targetVersion|$payloadSha256|${System.currentTimeMillis()}",
            charset = Charsets.UTF_8
        )
    }

    fun markImportCommitted() {
        if (stagingFile.exists()) stagingFile.delete()
        if (journalFile.exists()) journalFile.delete()
    }

    /**
     * Checks if a previous import was interrupted before commit.
     * Cleans up partial staging data and returns a recovery message if an interruption occurred.
     */
    fun recoverIfInterrupted(): String? {
        val wasInterrupted = journalFile.exists() || stagingFile.exists()
        if (!wasInterrupted) return null

        val details = runCatching {
            if (journalFile.exists()) journalFile.readText(charset = Charsets.UTF_8) else "STAGING_ORPHAN"
        }.getOrDefault("UNKNOWN")

        if (stagingFile.exists()) stagingFile.delete()
        if (journalFile.exists()) journalFile.delete()

        return "Recovered cleanly from interrupted threat database import ($details). Previous verified database remained intact."
    }
}
