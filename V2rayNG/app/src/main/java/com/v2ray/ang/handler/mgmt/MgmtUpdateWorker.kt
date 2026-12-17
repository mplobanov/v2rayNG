package com.v2ray.ang.handler.mgmt

import android.content.Context
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkerParameters
import androidx.work.multiprocess.RemoteWorkManager
import androidx.work.workDataOf
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Runs one pass of [MgmtUpdater] in the WorkManager process. Every caller goes through this
 * worker (after a sync, the administrator's "update_app" command, the "Update" button), so only
 * one process downloads and installs.
 */
class MgmtUpdateWorker(context: Context, params: WorkerParameters) : CoroutineWorker(context, params) {

    override suspend fun doWork(): Result {
        if (!MgmtSettings.isEnabled()) return Result.success()
        val forced = inputData.getBoolean(KEY_FORCED, false)
        val user = inputData.getBoolean(KEY_USER, false)
        // A failed pass is not retried here: the next sync starts another one.
        withContext(Dispatchers.IO) { MgmtUpdater.run(applicationContext, forced, user) }
        return Result.success()
    }

    companion object {
        private const val NAME = "mgmt_update"
        private const val KEY_FORCED = "forced"
        private const val KEY_USER = "user"

        private val constraints = Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build()

        /**
         * Called after every sync: starts a pass when the server announces a newer version, or
         * when an announcement was withdrawn and its file and notification are still around.
         */
        fun enqueueIfPending(context: Context) {
            if (MgmtSettings.isEnabled() && (MgmtUpdater.pending(context) || MgmtUpdater.leftovers())) enqueue(context)
        }

        /**
         * [forced]: the administrator's command, installs without waiting for the screen to go
         * off; [user]: the person tapped "Update". Both replace a pass that is waiting; a pass
         * started after a sync leaves a running one alone.
         */
        fun enqueue(context: Context, forced: Boolean = false, user: Boolean = false) {
            val request = OneTimeWorkRequestBuilder<MgmtUpdateWorker>()
                .setConstraints(constraints)
                .setInputData(workDataOf(KEY_FORCED to forced, KEY_USER to user))
                .build()
            val policy = if (forced || user) ExistingWorkPolicy.REPLACE else ExistingWorkPolicy.KEEP
            RemoteWorkManager.getInstance(context).enqueueUniqueWork(NAME, policy, request)
        }
    }
}
