package com.v2ray.ang.ui.update

import com.v2ray.ang.handler.mgmt.MgmtUpdater.State
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

class UpdateFlowTest {

    private fun stage(
        pending: Boolean = true,
        canInstall: Boolean = true,
        state: String = State.IDLE,
        stateAge: Long = 5_000,
        requestedAgo: Long? = null,
    ) = UpdateFlow.stage(pending, canInstall, state, stateAge, requestedAgo)

    @Test
    fun `the screen opens as up to date`() {
        val initial = UpdateUiState()
        assertEquals(UpdateStage.UP_TO_DATE, initial.stage)
        assertEquals(UpdateWait.NONE, initial.wait)
        assertEquals("", initial.versionName)
        assertEquals(0, initial.percent)
        assertEquals("", initial.error)
    }

    @Test
    fun `nothing pending is up to date whatever the updater last said`() {
        assertEquals(UpdateStage.UP_TO_DATE, stage(pending = false))
        assertEquals(UpdateStage.UP_TO_DATE, stage(pending = false, canInstall = false, state = State.FAILED))
    }

    @Test
    fun `the permission is asked for first`() {
        assertEquals(UpdateStage.NEEDS_PERMISSION, stage(canInstall = false))
        assertEquals(UpdateStage.NEEDS_PERMISSION, stage(canInstall = false, state = State.DOWNLOADING, stateAge = 0))
    }

    @Test
    fun `an update that waits can be started by hand`() {
        listOf(State.IDLE, State.WAITING_USER, State.WAITING_SCREEN_OFF, State.WAITING_UNMETERED, State.NEEDS_PERMISSION, "").forEach {
            assertEquals(UpdateStage.AVAILABLE, stage(state = it), it)
        }
        assertEquals(UpdateWait.SCREEN_OFF, UpdateFlow.wait(State.WAITING_SCREEN_OFF))
        assertEquals(UpdateWait.UNMETERED, UpdateFlow.wait(State.WAITING_UNMETERED))
        assertEquals(UpdateWait.NONE, UpdateFlow.wait(State.WAITING_USER))
        assertEquals(UpdateWait.NONE, UpdateFlow.wait(""))
    }

    @Test
    fun `work in progress is shown while it reports`() {
        assertEquals(UpdateStage.DOWNLOADING, stage(state = State.DOWNLOADING, stateAge = 900))
        assertEquals(UpdateStage.INSTALLING, stage(state = State.INSTALLING, stateAge = 30_000))
        // A worker that died with its process must not leave the screen without a button.
        assertEquals(UpdateStage.AVAILABLE, stage(state = State.DOWNLOADING, stateAge = UpdateFlow.STALE_MS))
        assertEquals(UpdateStage.AVAILABLE, stage(state = State.INSTALLING, stateAge = UpdateFlow.STALE_MS))
    }

    @Test
    fun `a tap is answered before the worker reports`() {
        assertEquals(UpdateStage.DOWNLOADING, stage(state = State.WAITING_SCREEN_OFF, stateAge = 60_000, requestedAgo = 500))
        assertEquals(UpdateStage.DOWNLOADING, stage(state = State.FAILED, stateAge = 60_000, requestedAgo = 500))
        // The worker has reported since the tap.
        assertEquals(UpdateStage.FAILED, stage(state = State.FAILED, stateAge = 200, requestedAgo = 500))
        assertEquals(UpdateStage.AVAILABLE, stage(state = State.WAITING_USER, stateAge = 200, requestedAgo = 500))
        // It never started.
        assertEquals(UpdateStage.AVAILABLE, stage(state = State.IDLE, stateAge = 900_000, requestedAgo = UpdateFlow.STALE_MS))
    }

    @Test
    fun `the download starts as soon as the permission is given`() {
        assertEquals(true, UpdateFlow.startsOnPermission(pending = true, canInstall = true, couldInstallBefore = false))
        // The first look knows no "before"; a permission that was there all along starts nothing.
        assertEquals(false, UpdateFlow.startsOnPermission(pending = true, canInstall = true, couldInstallBefore = null))
        assertEquals(false, UpdateFlow.startsOnPermission(pending = true, canInstall = true, couldInstallBefore = true))
        assertEquals(false, UpdateFlow.startsOnPermission(pending = true, canInstall = false, couldInstallBefore = false))
        assertEquals(false, UpdateFlow.startsOnPermission(pending = false, canInstall = true, couldInstallBefore = false))
    }

    @Test
    fun `a failure is shown with a way to try again`() {
        assertEquals(UpdateStage.FAILED, stage(state = State.FAILED))
        assertEquals(UpdateStage.FAILED, stage(state = State.FAILED, stateAge = 86_400_000))
    }
}
