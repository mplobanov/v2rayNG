package com.v2ray.ang.ui.welcome

/** Where a new install stands on its way to a working VPN. */
enum class WelcomeStep {
    /** Not registered with the family server yet. */
    CONNECTING,

    /** Registered without a usable invite: the administrator has to approve the phone. */
    WAITING_APPROVAL,

    /** Turned off by the administrator. */
    BLOCKED,

    /** Approved; the servers have not arrived yet. */
    PREPARING,

    /** Everything is in place: one button turns the VPN on. */
    READY,
    STARTING,

    /** The VPN works; the person is asked to let the app update itself. */
    UPDATES,
    DONE,
}

enum class WelcomeProblem {
    NONE,
    NO_CONNECTION,

    /** The invite the app came with was used, expired or withdrawn. */
    INVITE_UNUSABLE,
    SETTINGS_LATE,
    VPN_NOT_STARTED,
}

/** What the screen is derived from; read from the settings store, never kept. */
data class WelcomeFacts(
    val enrolled: Boolean = false,
    /** "approved", "pending", "disabled", or "" before the first answer. */
    val status: String = "",
    /** What the server made of the invite code: "claimed", "matched", "used", "expired", … */
    val inviteResult: String = "",
    val hasServer: Boolean = false,
    val vpnRunning: Boolean = false,
    /** The person has allowed this app to install its updates (always true before Android 8). */
    val canInstall: Boolean = true,
    val syncFailed: Boolean = false,
)

data class WelcomeUiState(
    val step: WelcomeStep = WelcomeStep.CONNECTING,
    val problem: WelcomeProblem = WelcomeProblem.NONE,
    val deviceName: String = "",
    /** The screen has done its job and should close. */
    val closed: Boolean = false,
)

/** What the screen itself remembers between two looks at the facts. */
data class WelcomeLocal(
    /** When the person tapped "Turn on VPN" (elapsed-time clock), null before that. */
    val startRequestedAtMs: Long? = null,
    val updatesSkipped: Boolean = false,
)

/** What an action asks of the outside world. */
enum class WelcomeEffect { NONE, SYNC_NOW, FINISH }

sealed interface WelcomeAction {
    data object StartVpn : WelcomeAction
    data object AllowUpdates : WelcomeAction
    data object SkipUpdates : WelcomeAction
    data object Retry : WelcomeAction

    /** "Done" on the last step and "Skip setup" on the others. */
    data object Close : WelcomeAction
}

internal object WelcomeFlow {
    /** How long the VPN gets to come up before the button is offered again. */
    const val START_TIMEOUT_MS = 25_000L
    const val CONNECT_PATIENCE_MS = 8_000L

    /** Without any answer for this long (no network: the sync does not even start). */
    const val CONNECT_SILENCE_MS = 20_000L
    const val SETTINGS_PATIENCE_MS = 30_000L

    private val unusableInvite = setOf("used", "expired", "revoked", "unknown")

    /** What [action] changes in [local], and what else it asks for. */
    fun reduce(local: WelcomeLocal, action: WelcomeAction, nowMs: Long): Pair<WelcomeLocal, WelcomeEffect> = when (action) {
        // The activity has asked for the system's consent and started the service.
        WelcomeAction.StartVpn -> local.copy(startRequestedAtMs = nowMs) to WelcomeEffect.NONE
        WelcomeAction.SkipUpdates -> local.copy(updatesSkipped = true) to WelcomeEffect.NONE
        WelcomeAction.Retry -> local to WelcomeEffect.SYNC_NOW
        WelcomeAction.Close -> local to WelcomeEffect.FINISH
        // Opens a system screen; coming back is noticed by the watch loop.
        WelcomeAction.AllowUpdates -> local to WelcomeEffect.NONE
    }

    /**
     * How long to wait between two requests to check with the server while the screen has been
     * on [step] for [stepAgeMs]; null on a step that waits for nothing from the server. Quick
     * while the person is likely to be watching, then slower: the screen may stay open for hours.
     */
    fun nudgeGapMs(step: WelcomeStep, stepAgeMs: Long): Long? = when (step) {
        // Before enrollment every check is an enrollment request, and the server takes ten a
        // minute from one address.
        WelcomeStep.CONNECTING -> if (stepAgeMs < 5 * 60_000L) 10_000L else 60_000L
        WelcomeStep.WAITING_APPROVAL, WelcomeStep.PREPARING -> when {
            stepAgeMs < 60_000L -> 5_000L
            stepAgeMs < 5 * 60_000L -> 15_000L
            else -> 60_000L
        }

        else -> null
    }

    /** [startRequestedAgoMs]: time since the person tapped "Turn on VPN", null before that. */
    fun step(f: WelcomeFacts, startRequestedAgoMs: Long?, updatesSkipped: Boolean): WelcomeStep = when {
        !f.enrolled -> WelcomeStep.CONNECTING
        f.status == "disabled" -> WelcomeStep.BLOCKED
        f.status != "approved" -> WelcomeStep.WAITING_APPROVAL
        f.vpnRunning -> if (f.canInstall || updatesSkipped) WelcomeStep.DONE else WelcomeStep.UPDATES
        !f.hasServer -> WelcomeStep.PREPARING
        startRequestedAgoMs != null && startRequestedAgoMs < START_TIMEOUT_MS -> WelcomeStep.STARTING
        else -> WelcomeStep.READY
    }

    /** [stepAgeMs]: how long the screen has been on [step]. */
    fun problem(step: WelcomeStep, f: WelcomeFacts, stepAgeMs: Long, startRequestedAgoMs: Long?): WelcomeProblem = when (step) {
        WelcomeStep.CONNECTING ->
            if ((f.syncFailed && stepAgeMs >= CONNECT_PATIENCE_MS) || stepAgeMs >= CONNECT_SILENCE_MS) WelcomeProblem.NO_CONNECTION
            else WelcomeProblem.NONE

        WelcomeStep.WAITING_APPROVAL ->
            if (f.inviteResult in unusableInvite) WelcomeProblem.INVITE_UNUSABLE else WelcomeProblem.NONE

        WelcomeStep.PREPARING ->
            if (stepAgeMs >= SETTINGS_PATIENCE_MS) WelcomeProblem.SETTINGS_LATE else WelcomeProblem.NONE

        WelcomeStep.READY ->
            if (startRequestedAgoMs != null && startRequestedAgoMs >= START_TIMEOUT_MS) WelcomeProblem.VPN_NOT_STARTED else WelcomeProblem.NONE

        else -> WelcomeProblem.NONE
    }
}
