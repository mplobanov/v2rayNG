package com.v2ray.ang.ui.update

import android.app.Application
import androidx.lifecycle.viewModelScope
import com.v2ray.ang.handler.mgmt.MgmtUpdateWorker
import com.v2ray.ang.handler.mgmt.MgmtUpdater
import com.v2ray.ang.ui.base.BaseViewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/** Shows what [MgmtUpdater] is doing in the WorkManager process and lets the person start it. */
class UpdateViewModel(application: Application) : BaseViewModel(application) {
    private val _state = MutableStateFlow(UpdateUiState())
    val state: StateFlow<UpdateUiState> = _state.asStateFlow()

    // Read and written under the lock of refresh() and install().
    private var requestedAt: Long? = null
    private var couldInstall: Boolean? = null

    init {
        viewModelScope.launch(Dispatchers.IO) {
            while (isActive) {
                refresh()
                delay(1_000)
            }
        }
    }

    @Synchronized
    private fun refresh() {
        val now = System.currentTimeMillis()
        val announced = MgmtUpdater.announcement()
        val canInstall = MgmtUpdater.canInstall(app)
        val pending = MgmtUpdater.pending(app)
        val updater = MgmtUpdater.state()
        val updaterState = updater.get("state")?.asString.orEmpty()
        val stateAge = now - ((updater.get("ts")?.asDouble ?: 0.0) * 1000).toLong()
        // The permission was just given: start the download without waiting for the next sync.
        if (UpdateFlow.startsOnPermission(pending, canInstall, couldInstall)) MgmtUpdateWorker.enqueue(app)
        couldInstall = canInstall
        _state.value = UpdateUiState(
            stage = UpdateFlow.stage(pending, canInstall, updaterState, stateAge, requestedAt?.let { now - it }),
            wait = UpdateFlow.wait(updaterState),
            versionName = announced?.versionName.orEmpty(),
            percent = updater.get("percent")?.asInt ?: 0,
            error = updater.get("error")?.asString.orEmpty(),
        )
    }

    fun install() {
        viewModelScope.launch(Dispatchers.IO) {
            markRequested()
            MgmtUpdateWorker.enqueue(app, user = true)
            refresh()
        }
    }

    @Synchronized
    private fun markRequested() {
        requestedAt = System.currentTimeMillis()
    }
}
