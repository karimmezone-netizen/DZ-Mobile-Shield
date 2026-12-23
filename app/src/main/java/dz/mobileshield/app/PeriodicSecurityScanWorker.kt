package dz.mobileshield.app

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import dz.mobileshield.database.ShieldDatabase
import dz.mobileshield.security.coordinator.SecurityScanCoordinator

/** Runs a local full inventory scan every 12 hours when Android's battery constraints allow. */
class PeriodicSecurityScanWorker(
    appContext: Context,
    params: WorkerParameters
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result = runCatching {
        SecurityScanCoordinator(
            context = applicationContext,
            database = ShieldDatabase.getInstance(applicationContext)
        ).runFullDeviceScan(
            scanType = "SCHEDULED_LOCAL_SCAN",
            includeSystemApps = true
        )
    }.fold(
        onSuccess = { Result.success() },
        onFailure = { Result.retry() }
    )

    companion object {
        const val UNIQUE_WORK_NAME = "dz_mobile_shield_periodic_scan"
        const val WORK_TAG = "dz_mobile_shield_scan"
    }
}
