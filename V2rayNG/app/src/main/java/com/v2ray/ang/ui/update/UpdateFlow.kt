package com.v2ray.ang.ui.update

import com.v2ray.ang.handler.mgmt.MgmtUpdater

enum class UpdateStage {
    /** The installed version is the announced one, or nothing is announced. */
    UP_TO_DATE,

    /** The person has to allow this app to install its updates. */
    NEEDS_PERMISSION,

    /** Ready to be installed, now or by itself later. */
    AVAILABLE,
    DOWNLOADING,
    INSTALLING,
    FAILED,
}

/** Why an available update has not been installed by itself yet. */
enum class UpdateWait { NONE, SCREEN_OFF, UNMETERED }

data class UpdateUiState(
    val stage: UpdateStage = UpdateStage.UP_TO_DATE,
    val wait: UpdateWait = UpdateWait.NONE,
    val versionName: String = "",
    val percent: Int = 0,
    val error: String = "",
)

sealed interface UpdateAction {
    data object Allow : UpdateAction
    data object Install : UpdateAction
}

internal object UpdateFlow {
    /** A download or an install that reported nothing for this long has died with its process. */
    const val STALE_MS = 120_000L

    /**
     * [updaterState] is [MgmtUpdater.State] as the updater last wrote it, [stateAgeMs] ago;
     * [requestedAgoMs] is the time since the person tapped "Update", null before that.
     */
    fun stage(
        pending: Boolean,
        canInstall: Boolean,
        updaterState: String,
        stateAgeMs: Long,
        requestedAgoMs: Long?,
    ): UpdateStage = when {
        !pending -> UpdateStage.UP_TO_DATE
        !canInstall -> UpdateStage.NEEDS_PERMISSION
        updaterState == MgmtUpdater.State.DOWNLOADING && stateAgeMs < STALE_MS -> UpdateStage.DOWNLOADING
        updaterState == MgmtUpdater.State.INSTALLING && stateAgeMs < STALE_MS -> UpdateStage.INSTALLING
        // The tap is answered at once; the worker's first report replaces this within seconds.
        requestedAgoMs != null && requestedAgoMs < stateAgeMs && requestedAgoMs < STALE_MS -> UpdateStage.DOWNLOADING
        updaterState == MgmtUpdater.State.FAILED -> UpdateStage.FAILED
        else -> UpdateStage.AVAILABLE
    }

    /**
     * True when the download should be started without waiting for the next sync: the person
     * has just allowed installs ([couldInstallBefore] is what the last look found, null at the first).
     */
    fun startsOnPermission(pending: Boolean, canInstall: Boolean, couldInstallBefore: Boolean?): Boolean =
        pending && canInstall && couldInstallBefore == false

    fun wait(updaterState: String): UpdateWait = when (updaterState) {
        MgmtUpdater.State.WAITING_SCREEN_OFF -> UpdateWait.SCREEN_OFF
        MgmtUpdater.State.WAITING_UNMETERED -> UpdateWait.UNMETERED
        else -> UpdateWait.NONE
    }
}
