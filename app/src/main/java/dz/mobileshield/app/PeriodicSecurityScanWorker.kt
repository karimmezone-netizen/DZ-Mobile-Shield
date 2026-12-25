package dz.mobileshield.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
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
        ).also { notifyIfRisky(it.criticalCount + it.highCount) }
    }.fold(
        onSuccess = { Result.success() },
        onFailure = { Result.retry() }
    )

    private fun notifyIfRisky(count: Int) {
        if (count == 0) return
        val manager = applicationContext.getSystemService(NotificationManager::class.java) ?: return
        manager.createNotificationChannel(
            NotificationChannel(
                ALERT_CHANNEL_ID,
                applicationContext.getString(R.string.alert_channel),
                NotificationManager.IMPORTANCE_HIGH
            )
        )
        val open = PendingIntent.getActivity(
            applicationContext,
            0,
            Intent(applicationContext, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        // No app names here: the text may be visible on the lock screen.
        val notification = Notification.Builder(applicationContext, ALERT_CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle(applicationContext.getString(R.string.alert_title))
            .setContentText(applicationContext.getString(R.string.alert_text, count))
            .setContentIntent(open)
            .setAutoCancel(true)
            .build()
        // Silently dropped by Android if the user has not granted POST_NOTIFICATIONS.
        manager.notify(ALERT_NOTIFICATION_ID, notification)
    }

    companion object {
        private const val ALERT_CHANNEL_ID = "dz_shield_alerts"
        private const val ALERT_NOTIFICATION_ID = 4012
        const val UNIQUE_WORK_NAME = "dz_mobile_shield_periodic_scan"
        const val WORK_TAG = "dz_mobile_shield_scan"
    }
}
