package com.v2ray.ang.receiver

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import androidx.core.content.IntentCompat
import com.v2ray.ang.AppConfig
import com.v2ray.ang.core.LauncherManager
import com.v2ray.ang.handler.MmkvManager
import com.v2ray.ang.handler.mgmt.MgmtSettings
import com.v2ray.ang.handler.mgmt.MgmtUpdater
import com.v2ray.ang.util.LogUtil
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * What the system reports about an update [MgmtUpdater] started: the result of the install
 * session, and the first start of the new version.
 */
class MgmtUpdateReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context?, intent: Intent?) {
        val action = intent?.action ?: return
        val app = context?.applicationContext ?: return
        if (!MgmtSettings.isEnabled()) return
        when (action) {
            MgmtUpdater.ACTION_INSTALL_RESULT -> {
                val versionCode = intent.getLongExtra(MgmtUpdater.EXTRA_VERSION_CODE, 0L)
                val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)
                val message = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE).orEmpty()
                val confirm = IntentCompat.getParcelableExtra(intent, Intent.EXTRA_INTENT, Intent::class.java)
                val session = intent.getIntExtra(PackageInstaller.EXTRA_SESSION_ID, -1)
                LogUtil.i(AppConfig.TAG, "Mgmt: update $versionCode: installer status $status $message")
                inBackground {
                    // A session an earlier attempt left open reports "aborted" when the next
                    // attempt abandons it; that says nothing about the attempt under way.
                    if (!MgmtUpdater.isCurrentSession(session)) return@inBackground
                    when (status) {
                        // Seldom seen: a successful update ends this process before the report.
                        PackageInstaller.STATUS_SUCCESS -> Unit
                        PackageInstaller.STATUS_PENDING_USER_ACTION -> MgmtUpdater.installNeedsConfirmation(app, versionCode, confirm)
                        else -> MgmtUpdater.installFailed(app, versionCode, "installer status $status: $message")
                    }
                }
            }

            Intent.ACTION_MY_PACKAGE_REPLACED -> inBackground {
                // An update ends the VPN together with the old version. After one this app began
                // on its own the VPN comes back exactly when it was on: BootReceiver, which
                // starts it for people who chose "start on boot", stands aside for such an update.
                val resume = MgmtUpdater.onPackageReplaced(app)
                if (resume && !MmkvManager.getSelectServer().isNullOrEmpty()) {
                    LogUtil.i(AppConfig.TAG, "Mgmt: update installed, starting the VPN that was on")
                    LauncherManager.startService(app)
                }
            }
        }
    }

    /** Keeps the broadcast open while [block] works off the main thread. */
    private fun inBackground(block: () -> Unit) {
        val pending = goAsync()
        scope.launch {
            try {
                block()
            } catch (e: Exception) {
                LogUtil.e(AppConfig.TAG, "Mgmt: update receiver failed", e)
            } finally {
                pending.finish()
            }
        }
    }

    private companion object {
        /** Lives as long as the process: a broadcast has no owner that outlives onReceive. */
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    }
}
