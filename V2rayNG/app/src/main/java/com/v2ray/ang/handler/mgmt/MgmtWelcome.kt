package com.v2ray.ang.handler.mgmt

import com.v2ray.ang.handler.MmkvManager

/**
 * Whether the first-run screen (ui/welcome) is due. Decided once, the first time the app is
 * opened: an install that was in use before this screen existed never sees it.
 */
object MgmtWelcome {
    internal const val SHOW = "show"
    internal const val DONE = "done"

    /** The value to remember, given what is [stored] ("" before the first decision). */
    internal fun decide(stored: String, enabled: Boolean, usedBefore: Boolean): String = when {
        stored == DONE || stored == SHOW -> stored
        // Not managed: nothing to set up, and nothing decided in case management is turned on later.
        !enabled -> stored
        usedBefore -> DONE
        else -> SHOW
    }

    /** True when the app should open the first-run screen. */
    fun due(): Boolean {
        val stored = MmkvManager.decodeSettingsString(MgmtSettings.KEY_WELCOME).orEmpty()
        val enabled = MgmtSettings.isEnabled()
        val usedBefore = MgmtSettings.lastSync() > 0 || !MmkvManager.getSelectServer().isNullOrEmpty()
        val next = decide(stored, enabled, usedBefore)
        if (next != stored) MmkvManager.encodeSettings(MgmtSettings.KEY_WELCOME, next)
        return enabled && next == SHOW
    }

    fun finish() {
        MmkvManager.encodeSettings(MgmtSettings.KEY_WELCOME, DONE)
    }
}
