package dz.mobileshield.database

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import dz.mobileshield.database.dao.AllowlistDao
import dz.mobileshield.database.dao.DnsLogDao
import dz.mobileshield.database.dao.ScanHistoryDao
import dz.mobileshield.database.dao.ThreatIntelDao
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

@Database(
    entities = [
        MaliciousApplication::class,
        PackageFingerprint::class,
        CertificateFingerprint::class,
        MaliciousDomain::class,
        MaliciousIPAddress::class,
        ThreatEvidence::class,
        ThreatCategory::class,
        ScanHistory::class,
        UserAllowlist::class,
        ThreatDatabaseVersion::class,
        DnsConnectionLog::class
    ],
    version = 1,
    exportSchema = false
)
abstract class ShieldDatabase : RoomDatabase() {
    abstract fun threatIntelDao(): ThreatIntelDao
    abstract fun scanHistoryDao(): ScanHistoryDao
    abstract fun allowlistDao(): AllowlistDao
    abstract fun dnsLogDao(): DnsLogDao

    companion object {
        private const val DB_NAME = "dz_mobile_shield.db"

        @Volatile
        private var INSTANCE: ShieldDatabase? = null

        fun getInstance(context: Context): ShieldDatabase {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: buildDatabase(context.applicationContext).also { INSTANCE = it }
            }
        }

        private fun buildDatabase(appContext: Context): ShieldDatabase {
            return Room.databaseBuilder(
                appContext,
                ShieldDatabase::class.java,
                DB_NAME
            )
                .build()
        }
    }
}
