package com.v2ray.ang.ui.welcome

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Test

class WelcomeFlowTest {

    private val approved = WelcomeFacts(enrolled = true, status = "approved")
    private val ready = approved.copy(hasServer = true)

    private fun step(f: WelcomeFacts, startedAgo: Long? = null, updatesSkipped: Boolean = false) =
        WelcomeFlow.step(f, startedAgo, updatesSkipped)

    @Test
    fun `the screen opens on connecting with nothing wrong`() {
        val initial = WelcomeUiState()
        assertEquals(WelcomeStep.CONNECTING, initial.step)
        assertEquals(WelcomeProblem.NONE, initial.problem)
        assertEquals("", initial.deviceName)
        assertFalse(initial.closed)
        assertEquals(WelcomeStep.CONNECTING, step(WelcomeFacts()))
    }

    @Test
    fun `an invited phone goes straight to its settings`() {
        assertEquals(WelcomeStep.PREPARING, step(approved))
        assertEquals(WelcomeStep.READY, step(ready))
    }

    @Test
    fun `a phone without a usable invite waits for the administrator`() {
        assertEquals(WelcomeStep.WAITING_APPROVAL, step(WelcomeFacts(enrolled = true, status = "pending")))
        assertEquals(WelcomeStep.WAITING_APPROVAL, step(WelcomeFacts(enrolled = true, status = "")))
        // Servers left from before do not make it ready.
        assertEquals(WelcomeStep.WAITING_APPROVAL, step(WelcomeFacts(enrolled = true, status = "pending", hasServer = true)))
    }

    @Test
    fun `a disabled phone is told so`() {
        assertEquals(WelcomeStep.BLOCKED, step(WelcomeFacts(enrolled = true, status = "disabled", hasServer = true, vpnRunning = true)))
    }

    @Test
    fun `turning the VPN on shows progress until it runs or times out`() {
        assertEquals(WelcomeStep.STARTING, step(ready, startedAgo = 0))
        assertEquals(WelcomeStep.STARTING, step(ready, startedAgo = WelcomeFlow.START_TIMEOUT_MS - 1))
        assertEquals(WelcomeStep.READY, step(ready, startedAgo = WelcomeFlow.START_TIMEOUT_MS))
        assertEquals(WelcomeStep.DONE, step(ready.copy(vpnRunning = true), startedAgo = 3_000))
    }

    @Test
    fun `the update permission is asked for once the VPN runs`() {
        val running = ready.copy(vpnRunning = true, canInstall = false)
        assertEquals(WelcomeStep.UPDATES, step(running))
        assertEquals(WelcomeStep.DONE, step(running, updatesSkipped = true))
        assertEquals(WelcomeStep.DONE, step(running.copy(canInstall = true)))
        // It does not hold up the VPN itself.
        assertEquals(WelcomeStep.READY, step(ready.copy(canInstall = false)))
    }

    @Test
    fun `no answer from the server is a connection problem`() {
        val failing = WelcomeFacts(syncFailed = true)
        assertEquals(WelcomeProblem.NONE, WelcomeFlow.problem(WelcomeStep.CONNECTING, failing, WelcomeFlow.CONNECT_PATIENCE_MS - 1, null))
        assertEquals(WelcomeProblem.NO_CONNECTION, WelcomeFlow.problem(WelcomeStep.CONNECTING, failing, WelcomeFlow.CONNECT_PATIENCE_MS, null))
        // Without network the sync does not even start, so there is no error to see.
        assertEquals(WelcomeProblem.NONE, WelcomeFlow.problem(WelcomeStep.CONNECTING, WelcomeFacts(), WelcomeFlow.CONNECT_SILENCE_MS - 1, null))
        assertEquals(WelcomeProblem.NO_CONNECTION, WelcomeFlow.problem(WelcomeStep.CONNECTING, WelcomeFacts(), WelcomeFlow.CONNECT_SILENCE_MS, null))
    }

    @Test
    fun `an invite that cannot be used is explained`() {
        listOf("used", "expired", "revoked", "unknown").forEach { result ->
            val f = WelcomeFacts(enrolled = true, status = "pending", inviteResult = result)
            assertEquals(WelcomeProblem.INVITE_UNUSABLE, WelcomeFlow.problem(WelcomeStep.WAITING_APPROVAL, f, 0, null), result)
        }
        listOf("", "claimed", "matched", "not_needed").forEach { result ->
            val f = WelcomeFacts(enrolled = true, status = "pending", inviteResult = result)
            assertEquals(WelcomeProblem.NONE, WelcomeFlow.problem(WelcomeStep.WAITING_APPROVAL, f, 60_000, null), result)
        }
    }

    @Test
    fun `settings that take long are mentioned`() {
        assertEquals(WelcomeProblem.NONE, WelcomeFlow.problem(WelcomeStep.PREPARING, approved, WelcomeFlow.SETTINGS_PATIENCE_MS - 1, null))
        assertEquals(WelcomeProblem.SETTINGS_LATE, WelcomeFlow.problem(WelcomeStep.PREPARING, approved, WelcomeFlow.SETTINGS_PATIENCE_MS, null))
    }

    @Test
    fun `a VPN that did not come up is reported next to the button`() {
        assertEquals(WelcomeProblem.NONE, WelcomeFlow.problem(WelcomeStep.READY, ready, 0, null))
        assertEquals(WelcomeProblem.VPN_NOT_STARTED, WelcomeFlow.problem(WelcomeStep.READY, ready, 0, WelcomeFlow.START_TIMEOUT_MS))
    }

    @Test
    fun `each action changes what the screen remembers or asks for something`() {
        val start = WelcomeLocal()
        assertEquals(null, start.startRequestedAtMs)
        assertFalse(start.updatesSkipped)
        assertEquals(start.copy(startRequestedAtMs = 7_000) to WelcomeEffect.NONE, WelcomeFlow.reduce(start, WelcomeAction.StartVpn, 7_000))
        // A second tap after a failed start counts from the second tap.
        assertEquals(
            WelcomeLocal(startRequestedAtMs = 90_000) to WelcomeEffect.NONE,
            WelcomeFlow.reduce(WelcomeLocal(startRequestedAtMs = 7_000), WelcomeAction.StartVpn, 90_000),
        )
        assertEquals(start.copy(updatesSkipped = true) to WelcomeEffect.NONE, WelcomeFlow.reduce(start, WelcomeAction.SkipUpdates, 7_000))
        assertEquals(start to WelcomeEffect.SYNC_NOW, WelcomeFlow.reduce(start, WelcomeAction.Retry, 7_000))
        assertEquals(start to WelcomeEffect.FINISH, WelcomeFlow.reduce(start, WelcomeAction.Close, 7_000))
        assertEquals(start to WelcomeEffect.NONE, WelcomeFlow.reduce(start, WelcomeAction.AllowUpdates, 7_000))
        // What was remembered survives the actions that do not concern it.
        val busy = WelcomeLocal(startRequestedAtMs = 5, updatesSkipped = true)
        listOf(WelcomeAction.Retry, WelcomeAction.Close, WelcomeAction.AllowUpdates, WelcomeAction.SkipUpdates).forEach {
            assertEquals(busy, WelcomeFlow.reduce(busy, it, 7_000).first, it.toString())
        }
    }

    @Test
    fun `the server is asked often at first and seldom on a screen left open`() {
        val minute = 60_000L
        assertEquals(10_000L, WelcomeFlow.nudgeGapMs(WelcomeStep.CONNECTING, 0))
        assertEquals(10_000L, WelcomeFlow.nudgeGapMs(WelcomeStep.CONNECTING, 5 * minute - 1))
        assertEquals(minute, WelcomeFlow.nudgeGapMs(WelcomeStep.CONNECTING, 5 * minute))
        listOf(WelcomeStep.WAITING_APPROVAL, WelcomeStep.PREPARING).forEach { step ->
            assertEquals(5_000L, WelcomeFlow.nudgeGapMs(step, 0), step.name)
            assertEquals(5_000L, WelcomeFlow.nudgeGapMs(step, minute - 1), step.name)
            assertEquals(15_000L, WelcomeFlow.nudgeGapMs(step, minute), step.name)
            assertEquals(15_000L, WelcomeFlow.nudgeGapMs(step, 5 * minute - 1), step.name)
            assertEquals(minute, WelcomeFlow.nudgeGapMs(step, 5 * minute), step.name)
            assertEquals(minute, WelcomeFlow.nudgeGapMs(step, 600 * minute), step.name)
        }
        // Enrollment requests stay under the server's ten a minute from one address.
        assertEquals(true, minute / WelcomeFlow.nudgeGapMs(WelcomeStep.CONNECTING, 0)!! < 10)
        listOf(WelcomeStep.BLOCKED, WelcomeStep.READY, WelcomeStep.STARTING, WelcomeStep.UPDATES, WelcomeStep.DONE).forEach { step ->
            assertEquals(null, WelcomeFlow.nudgeGapMs(step, 0), step.name)
        }
    }

    @Test
    fun `the other steps have no problems of their own`() {
        val worst = WelcomeFacts(enrolled = true, status = "approved", inviteResult = "expired", syncFailed = true)
        listOf(WelcomeStep.BLOCKED, WelcomeStep.STARTING, WelcomeStep.UPDATES, WelcomeStep.DONE).forEach { step ->
            assertEquals(WelcomeProblem.NONE, WelcomeFlow.problem(step, worst, 600_000, 600_000), step.name)
        }
    }
}
