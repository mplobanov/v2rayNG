package com.v2ray.ang.ui.welcome

import android.app.Application
import android.os.SystemClock
import androidx.lifecycle.viewModelScope
import com.v2ray.ang.handler.MmkvManager
import com.v2ray.ang.handler.mgmt.MgmtInvite
import com.v2ray.ang.handler.mgmt.MgmtSettings
import com.v2ray.ang.handler.mgmt.MgmtSyncWorker
import com.v2ray.ang.handler.mgmt.MgmtUpdater
import com.v2ray.ang.handler.mgmt.MgmtWelcome
import com.v2ray.ang.ui.base.BaseViewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * First run of a managed install: follows the enrollment (which the sync worker does in another
 * process) and leads the person to a running VPN. See [WelcomeFlow] for the steps.
 */
class WelcomeViewModel(application: Application) : BaseViewModel(application) {
    private val _state = MutableStateFlow(WelcomeUiState())
    val state: StateFlow<WelcomeUiState> = _state.asStateFlow()

    // Read and written under the lock of refresh() and onAction's handler.
    private var local = WelcomeLocal()
    private var stepSince = SystemClock.elapsedRealtime()
    private var lastNudge = 0L

    private val shown = MutableStateFlow(false)

    init {
        viewModelScope.launch(Dispatchers.IO) {
            MgmtSyncWorker.schedule(app)
            // Watches only while the screen is on show: one left behind in the background
            // must not keep asking the server.
            shown.collectLatest { visible ->
                while (visible && isActive) {
                    refresh()
                    delay(1_000)
                }
            }
        }
    }

    /** The activity is started (true) or stopped (false). */
    fun onShown(visible: Boolean) {
        shown.value = visible
    }

    private fun facts(): WelcomeFacts {
        val approved = MgmtSettings.status() == "approved"
        // A profile that names no server to select leaves the choice to the person; here the
        // first one is taken so that the button has something to start. Servers that arrived
        // are enough: a configuration applied with an error in another part (one subscription
        // of several did not download) must not keep the person on "getting the settings".
        if (approved && MmkvManager.getSelectServer().isNullOrEmpty()) {
            MmkvManager.decodeAllServerList().firstOrNull()?.let { MmkvManager.setSelectServer(it) }
        }
        return WelcomeFacts(
            enrolled = MgmtSettings.deviceToken() != null,
            status = MgmtSettings.status(),
            inviteResult = MgmtSettings.inviteResult(),
            hasServer = !MmkvManager.getSelectServer().isNullOrEmpty(),
            vpnRunning = MgmtSettings.isAgentAlive(),
            canInstall = MgmtUpdater.canInstall(app),
            syncFailed = MgmtSettings.lastError().isNotBlank(),
        )
    }

    @Synchronized
    private fun refresh() {
        if (!MgmtSettings.isEnabled()) {
            // Not a managed install: there is nothing to set up here.
            _state.update { it.copy(closed = true) }
            return
        }
        val now = SystemClock.elapsedRealtime()
        val f = facts()
        val startedAgo = local.startRequestedAtMs?.let { now - it }
        val step = WelcomeFlow.step(f, startedAgo, local.updatesSkipped)
        if (step != _state.value.step) stepSince = now
        val problem = WelcomeFlow.problem(step, f, now - stepSince, startedAgo)
        _state.update { it.copy(step = step, problem = problem, deviceName = MgmtSettings.deviceName()) }

        // The server's answer arrives through the sync worker; while the person waits for it,
        // ask more often than the worker would on its own.
        val gap = WelcomeFlow.nudgeGapMs(step, now - stepSince)
        if (gap != null && now - lastNudge >= gap) {
            lastNudge = now
            MgmtSyncWorker.nudge(app)
        }
    }

    /** A link from the invite page ("familyvpn://invite/<code>") opened the screen. */
    fun onInviteLink(link: String?) {
        val code = MgmtInvite.fromLink(link) ?: return
        viewModelScope.launch(Dispatchers.IO) {
            if (MgmtInvite.adopt(code, explicit = true)) MgmtSyncWorker.enqueueNow(app)
            refresh()
        }
    }

    fun onAction(action: WelcomeAction) {
        viewModelScope.launch(Dispatchers.IO) {
            if (apply(action)) refresh()
        }
    }

    /** False when the screen is closing and has nothing more to show. */
    @Synchronized
    private fun apply(action: WelcomeAction): Boolean {
        val (next, effect) = WelcomeFlow.reduce(local, action, SystemClock.elapsedRealtime())
        local = next
        when (effect) {
            WelcomeEffect.SYNC_NOW -> MgmtSyncWorker.enqueueNow(app)
            WelcomeEffect.FINISH -> {
                MgmtWelcome.finish()
                _state.update { it.copy(closed = true) }
                return false
            }

            WelcomeEffect.NONE -> Unit
        }
        return true
    }
}
