package com.v2ray.ang.handler.mgmt

import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.media.AudioManager
import android.net.ConnectivityManager
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import androidx.annotation.ChecksSdkIntAtLeast
import androidx.annotation.RequiresApi
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.pm.PackageInfoCompat
import androidx.core.net.toUri
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.v2ray.ang.AppConfig
import com.v2ray.ang.R
import com.v2ray.ang.core.LauncherManager
import com.v2ray.ang.enums.NotificationChannelType
import com.v2ray.ang.handler.AppLocaleManager
import com.v2ray.ang.handler.MmkvManager
import com.v2ray.ang.helper.NotificationHelper
import com.v2ray.ang.receiver.MgmtUpdateReceiver
import com.v2ray.ang.ui.update.UpdateActivity
import com.v2ray.ang.util.LogUtil
import java.io.File
import java.security.MessageDigest
import java.util.zip.ZipFile

/**
 * Keeps the app at the version the management server announces (agent parameter
 * "android_update", see mgmt/server/API.md "App updates"): downloads the APK over the pinned
 * management channel, checks it against the announced SHA-256, package and version, and
 * installs it with a PackageInstaller session.
 *
 * Android 12 and later install an app's update of itself without a confirmation once the
 * person has allowed this app to install apps ("install unknown apps", asked for once). The
 * install replaces the running app, which ends the VPN for a few seconds, so an unattended
 * install waits until the screen is off and no call is going on. On older versions, when the
 * system insists on a confirmation, or after unattended installs failed, a notification asks the
 * person to tap "Update"; the app shows the same screen when it is opened.
 *
 * Runs in the WorkManager process ([MgmtUpdateWorker]): the VPN daemon cannot stop itself and
 * then install.
 */
object MgmtUpdater {
    /** What the server announces. */
    data class Announcement(
        val versionCode: Long,
        val versionName: String,
        val sha256: String,
        val size: Long,
        /** "auto": install unattended when possible; "prompt": always ask; "off": do nothing. */
        val mode: String,
        val unmeteredOnly: Boolean,
        /**
         * Stop the VPN before an unattended install instead of letting the system end it with
         * the app. Off by default: a stopped VPN that cannot be started again after a failed
         * install is worse than what it guards against.
         */
        val stopVpnFirst: Boolean,
    )

    enum class Step {
        /** Nothing announced, or this version or a newer one is installed. */
        NONE,

        /** The person has not allowed this app to install apps. */
        NEED_PERMISSION,

        /** The announcement asks for an unmetered network and the phone is on a metered one. */
        WAIT_UNMETERED,
        DOWNLOAD,

        /** Downloaded; an unattended install waits for the screen to go off. */
        WAIT_SCREEN_OFF,

        /** Downloaded; the person has to start the install. */
        WAIT_USER,
        INSTALL,
    }

    /** Where the updater stands; reported to the server as state section "update". */
    object State {
        const val IDLE = "idle"
        const val NEEDS_PERMISSION = "needs_permission"
        const val WAITING_UNMETERED = "waiting_unmetered"
        const val DOWNLOADING = "downloading"
        const val WAITING_SCREEN_OFF = "waiting_screen_off"
        const val WAITING_USER = "waiting_user"
        const val INSTALLING = "installing"
        const val FAILED = "failed"
    }

    const val KEY_STATE = "mgmt_update_state"
    private const val KEY_RESUME_VPN = "mgmt_update_resume_vpn"
    private const val KEY_NOTIFIED = "mgmt_update_notified"
    private const val KEY_INSTALLED_FROM = "mgmt_update_from"

    /** Version code whose install the system would not do without a confirmation. */
    private const val KEY_SILENT_REFUSED = "mgmt_update_silent_refused"

    /** "versionCode:count:lastMs" of unattended install attempts. */
    private const val KEY_ATTEMPTS = "mgmt_update_attempts"
    internal const val MAX_UNATTENDED_ATTEMPTS = 3
    private const val ATTEMPT_GAP_MS = 3600_000L

    /** When this app last began to replace itself; see [selfUpdateRecent]. */
    private const val KEY_SELF_UPDATE_AT = "mgmt_update_self_at"

    /** The install session whose result counts; earlier ones were abandoned. */
    private const val KEY_SESSION = "mgmt_update_session"

    /** "versionCode:sha256@ms" of a download that arrived whole and was not what was announced. */
    private const val KEY_BAD_DOWNLOAD = "mgmt_update_bad_download"
    internal const val BAD_DOWNLOAD_HOLD_MS = 24 * 3600_000L

    /** When the app last opened the update screen by itself. */
    private const val KEY_PROMPTED = "mgmt_update_prompted"

    const val ACTION_INSTALL_RESULT = "com.v2ray.ang.action.mgmt.UPDATE_RESULT"
    const val EXTRA_VERSION_CODE = "version_code"

    /** The VPN is started again after an update only this soon after the install began. */
    private const val RESUME_WINDOW_MS = 15 * 60_000L
    private const val RENOTIFY_MS = 24 * 3600_000L

    internal fun parseAnnouncement(params: JsonObject): Announcement? = try {
        val u = params.get("android_update")?.takeIf { it.isJsonObject }?.asJsonObject
        val code = u?.get("version_code")?.asLong ?: 0L
        val sha = u?.get("sha256")?.asString.orEmpty().lowercase()
        if (u == null || code <= 0 || !Regex("^[0-9a-f]{64}$").matches(sha)) null
        else Announcement(
            versionCode = code,
            versionName = u.get("version_name")?.asString.orEmpty(),
            sha256 = sha,
            size = u.get("size")?.asLong ?: 0L,
            mode = u.get("mode")?.asString?.takeIf { it == "prompt" || it == "off" } ?: "auto",
            unmeteredOnly = u.get("unmetered_only")?.asBoolean ?: false,
            stopVpnFirst = u.get("stop_vpn_first")?.asBoolean ?: false,
        )
    } catch (_: Exception) {
        null
    }

    fun announcement(): Announcement? = parseAnnouncement(MgmtSettings.agentParams())

    /**
     * The next thing to do. [inUse]: the screen is on or a call is going on; [forced]: the
     * administrator's "update_app" command, which does not wait for the phone to be put away;
     * [userRequested]: the person tapped "Update".
     */
    internal fun nextStep(
        a: Announcement?,
        installed: Long,
        canInstall: Boolean,
        downloaded: Boolean,
        metered: Boolean,
        silentPossible: Boolean,
        inUse: Boolean,
        forced: Boolean,
        userRequested: Boolean,
    ): Step = when {
        a == null || a.mode == "off" || a.versionCode <= installed -> Step.NONE
        !canInstall -> Step.NEED_PERMISSION
        !downloaded -> if (a.unmeteredOnly && metered && !forced && !userRequested) Step.WAIT_UNMETERED else Step.DOWNLOAD
        userRequested -> Step.INSTALL
        a.mode != "auto" || !silentPossible -> Step.WAIT_USER
        forced || !inUse -> Step.INSTALL
        else -> Step.WAIT_SCREEN_OFF
    }

    fun installedVersionCode(context: Context): Long =
        PackageInfoCompat.getLongVersionCode(packageInfo(context.packageManager, context.packageName))

    /** True when the system lets this app start installs (asked for once, per app, since Android 8). */
    fun canInstall(context: Context): Boolean =
        Build.VERSION.SDK_INT < Build.VERSION_CODES.O || context.packageManager.canRequestPackageInstalls()

    /** The settings screen where the person allows this app to install apps; null before Android 8. */
    fun permissionIntent(context: Context): Intent? =
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) null
        else Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, "package:${context.packageName}".toUri())

    /** Android 12 added installs without a confirmation for an app updating itself. */
    @ChecksSdkIntAtLeast(api = Build.VERSION_CODES.S)
    private fun silentPossible(): Boolean = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S

    private fun dir(context: Context) = File(context.filesDir, "mgmt_update")

    // Named after the checksum too: a version code can be published again with another file.
    private fun apkFile(context: Context, a: Announcement) = File(dir(context), "${a.versionCode}-${a.sha256.take(12)}.apk")

    private fun partFile(context: Context, a: Announcement) = File(dir(context), "${a.versionCode}-${a.sha256.take(12)}.part")

    // ---------- state ----------

    private fun setState(state: String, a: Announcement?, error: String = "", done: Long = 0L) {
        val before = this.state()
        val o = JsonObject().apply {
            addProperty("state", state)
            if (a != null) {
                addProperty("target", a.versionCode)
                addProperty("target_name", a.versionName)
            }
            if (error.isNotBlank()) {
                addProperty("error", error)
            } else if (a != null && before.get("target")?.asLong == a.versionCode) {
                // What went wrong at the last try stays on record while the updater waits for
                // the next one, or for the person.
                (before.get("error") ?: before.get("last_error"))?.asString?.takeIf { it.isNotBlank() }
                    ?.let { addProperty("last_error", it) }
            }
            if (state == State.DOWNLOADING && a != null && a.size > 0) addProperty("percent", (done * 100 / a.size).toInt().coerceIn(0, 100))
            addProperty("ts", System.currentTimeMillis() / 1000.0)
        }
        MmkvManager.encodeSettings(KEY_STATE, o.toString())
    }

    fun state(): JsonObject = try {
        JsonParser.parseString(MmkvManager.decodeSettingsString(KEY_STATE).orEmpty()).asJsonObject
    } catch (_: Exception) {
        JsonObject()
    }

    /** The "update" section of the state the device reports. */
    fun stateSection(context: Context): JsonObject = state().apply {
        if (!has("state")) addProperty("state", State.IDLE)
        addProperty("installed", installedVersionCode(context))
        addProperty("can_install", canInstall(context))
        addProperty("silent", silentPossible())
    }

    // ---------- the run ----------

    /** True when the announced version is newer than the installed one. */
    fun pending(context: Context): Boolean {
        val a = announcement() ?: return false
        return a.mode != "off" && a.versionCode > installedVersionCode(context)
    }

    /**
     * True when an earlier pass left something behind (a downloaded file, a notification, a
     * reported state) that one more pass would clear: the announcement was withdrawn.
     */
    fun leftovers(): Boolean = state().get("state")?.asString.let { it != null && it != State.IDLE }

    /**
     * True when the app, being opened, should show the update screen: the updater waits for the
     * person, and its notification may never have been seen (notifications can be off). At most
     * once a day. Blocking; call from a worker thread.
     */
    fun promptDue(context: Context): Boolean {
        if (!MgmtSettings.isEnabled() || !pending(context)) return false
        val waitsFor = state().get("state")?.asString
        if (waitsFor != State.NEEDS_PERMISSION && waitsFor != State.WAITING_USER) return false
        val now = System.currentTimeMillis()
        if (now - MmkvManager.decodeSettingsLong(KEY_PROMPTED, 0L) in 0 until RENOTIFY_MS) return false
        MmkvManager.encodeSettings(KEY_PROMPTED, now)
        return true
    }

    /**
     * One pass: does what [nextStep] says and returns the resulting state. Blocking; call from
     * a worker thread.
     */
    @Synchronized
    fun run(context: Context, forced: Boolean, userRequested: Boolean): String {
        val a = announcement()
        val installed = installedVersionCode(context)
        // Unattended installs that failed every time are not tried for ever: the person is
        // asked instead. The administrator's command still tries.
        val attemptsLeft = forced || a == null ||
                attemptsUsed(MmkvManager.decodeSettingsString(KEY_ATTEMPTS), a.versionCode) < MAX_UNATTENDED_ATTEMPTS
        fun step() = nextStep(
            a, installed, canInstall(context), a != null && apkFile(context, a).isFile, metered(context),
            silentPossible() && MmkvManager.decodeSettingsLong(KEY_SILENT_REFUSED, 0L) != a?.versionCode && attemptsLeft,
            inUse(context), forced, userRequested,
        )

        var step = step()
        if (step == Step.DOWNLOAD && a != null) {
            val began = System.currentTimeMillis()
            if (!forced && !userRequested && badDownloadHeld(MmkvManager.decodeSettingsString(KEY_BAD_DOWNLOAD), a, began)) {
                // The same file would fail the same check. A new upload has another checksum,
                // and the person or the administrator can still ask for a try.
                return State.FAILED
            }
            setState(State.DOWNLOADING, a)
            var shown = 0L
            val problem = download(context, a) { done ->
                // The update screen, in another process, reads the progress from the state.
                val now = System.currentTimeMillis()
                if (now - shown >= 1000) {
                    shown = now
                    setState(State.DOWNLOADING, a, done = done)
                }
            }
            if (problem != null) {
                LogUtil.w(AppConfig.TAG, "Mgmt: update ${a.versionCode}: ${problem.text}")
                setState(State.FAILED, a, problem.text)
                if (problem.wrongFile) {
                    MmkvManager.encodeSettings(KEY_BAD_DOWNLOAD, badDownloadRecord(a, began))
                    MgmtEvents.add("app_update_failed", JsonObject().apply {
                        addProperty("version_code", a.versionCode)
                        addProperty("error", problem.text)
                    })
                }
                return State.FAILED
            }
            step = step()
        }
        return when (step) {
            Step.NONE -> {
                dir(context).deleteRecursively()
                cancelNotification(context)
                setState(State.IDLE, null)
                State.IDLE
            }

            Step.NEED_PERMISSION -> {
                setState(State.NEEDS_PERMISSION, a)
                notifyOnce(context, a!!, State.NEEDS_PERMISSION)
                State.NEEDS_PERMISSION
            }

            Step.WAIT_UNMETERED -> {
                // A notification from when the person was needed (another mode, the permission) is out of date.
                cancelNotification(context)
                setState(State.WAITING_UNMETERED, a)
                State.WAITING_UNMETERED
            }

            Step.WAIT_SCREEN_OFF -> {
                cancelNotification(context)
                setState(State.WAITING_SCREEN_OFF, a)
                State.WAITING_SCREEN_OFF
            }

            Step.WAIT_USER -> {
                setState(State.WAITING_USER, a)
                notifyOnce(context, a!!, State.WAITING_USER)
                State.WAITING_USER
            }

            Step.INSTALL -> when {
                userRequested || forced || attemptAllowed(a!!.versionCode, System.currentTimeMillis()) ->
                    install(context, a!!, unattended = !userRequested)
                // Keeps the failure the last attempt reported.
                else -> State.FAILED
            }

            Step.DOWNLOAD -> State.FAILED // not reached: a failed download returned above
        }
    }

    /** An install that keeps failing is not retried all night: a few attempts, an hour apart. */
    private fun attemptAllowed(versionCode: Long, nowMs: Long): Boolean {
        val next = attemptsWith(MmkvManager.decodeSettingsString(KEY_ATTEMPTS), versionCode, nowMs) ?: return false
        MmkvManager.encodeSettings(KEY_ATTEMPTS, next)
        return true
    }

    /** The attempts record with one more attempt at [versionCode], or null when none is allowed now. */
    internal fun attemptsWith(raw: String?, versionCode: Long, nowMs: Long): String? {
        val parts = raw.orEmpty().split(':')
        val same = parts.size == 3 && parts[0].toLongOrNull() == versionCode
        val count = if (same) parts[1].toIntOrNull() ?: 0 else 0
        val last = if (same) parts[2].toLongOrNull() ?: 0L else 0L
        if (count >= MAX_UNATTENDED_ATTEMPTS || (count > 0 && nowMs - last < ATTEMPT_GAP_MS)) return null
        return "$versionCode:${count + 1}:$nowMs"
    }

    /** How many unattended installs of [versionCode] the attempts record holds. */
    internal fun attemptsUsed(raw: String?, versionCode: Long): Int {
        val parts = raw.orEmpty().split(':')
        return if (parts.size == 3 && parts[0].toLongOrNull() == versionCode) parts[1].toIntOrNull() ?: 0 else 0
    }

    internal fun badDownloadRecord(a: Announcement, nowMs: Long): String = "${a.versionCode}:${a.sha256}@$nowMs"

    /** True while a download of exactly this file failed its checks less than a day ago. */
    internal fun badDownloadHeld(raw: String?, a: Announcement, nowMs: Long): Boolean {
        val parts = raw.orEmpty().split('@')
        return parts.size == 2 && parts[0] == "${a.versionCode}:${a.sha256}" &&
                nowMs - (parts[1].toLongOrNull() ?: 0L) in 0 until BAD_DOWNLOAD_HOLD_MS
    }

    private fun metered(context: Context): Boolean =
        (context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager)?.isActiveNetworkMetered ?: false

    /** The screen is on, or a call is going on with the screen dark at the ear. */
    private fun inUse(context: Context): Boolean {
        val screenOn = (context.getSystemService(Context.POWER_SERVICE) as? PowerManager)?.isInteractive ?: true
        val audio = (context.getSystemService(Context.AUDIO_SERVICE) as? AudioManager)?.mode ?: AudioManager.MODE_NORMAL
        return screenOn || audio != AudioManager.MODE_NORMAL
    }

    /** [wrongFile]: the whole file arrived and is not what was announced; fetching it again cannot help. */
    private class Problem(val text: String, val wrongFile: Boolean = false)

    /** Downloads (resuming a partial file) and verifies; returns what went wrong or null. */
    private fun download(context: Context, a: Announcement, onProgress: (Long) -> Unit): Problem? {
        val token = MgmtSettings.deviceToken() ?: return Problem("not enrolled")
        val dir = dir(context).apply { mkdirs() }
        val part = partFile(context, a)
        // Files of other versions, or of a replaced upload of this one, are of no use.
        dir.listFiles()?.filter { it != part }?.forEach { it.delete() }
        if (a.size > 0 && dir.usableSpace < (a.size - part.length()) * 2 + (32L shl 20)) return Problem("not enough free space")

        val error = MgmtHttp.download("/v1/apk/${a.versionCode}", token, part, a.size, onProgress)
        if (error != null) return Problem("download: $error")
        if (a.size > 0 && part.length() != a.size) {
            // Longer than announced cannot be completed by resuming; shorter is resumed next time.
            if (part.length() > a.size) part.delete()
            return Problem("download incomplete: ${part.length()} of ${a.size} bytes")
        }
        val got = sha256(part)
        if (got != a.sha256) {
            part.delete()
            return Problem("the downloaded file does not match the announced checksum", wrongFile = true)
        }
        val info = archiveInfo(context.packageManager, part.path)
        val problem = when {
            info == null -> "the downloaded file is not an APK this phone can read"
            info.packageName != context.packageName -> "the APK is another app (${info.packageName})"
            PackageInfoCompat.getLongVersionCode(info) != a.versionCode ->
                "the APK is version ${PackageInfoCompat.getLongVersionCode(info)}, announced ${a.versionCode}"
            else -> foreignAbis(part, Build.SUPPORTED_ABIS.toList())?.let { "the APK is built for $it, this phone needs ${Build.SUPPORTED_ABIS.firstOrNull()}" }
        }
        if (problem != null) {
            part.delete()
            return Problem(problem, wrongFile = true)
        }
        return if (part.renameTo(apkFile(context, a))) null else Problem("could not store the downloaded file")
    }

    /**
     * The processor types the APK at [file] has native code for, when none of them is in
     * [supported]; null when it would run (or has no native code at all).
     */
    internal fun foreignAbis(file: File, supported: List<String>): String? {
        val abis = ZipFile(file).use { zip ->
            zip.entries().asSequence().map { it.name.split('/') }
                .filter { it.size >= 3 && it[0] == "lib" }.map { it[1] }.toSortedSet()
        }
        return if (abis.isEmpty() || abis.any { it in supported }) null else abis.joinToString(", ")
    }

    internal fun sha256(file: File): String {
        val md = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buf = ByteArray(1 shl 16)
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                md.update(buf, 0, n)
            }
        }
        return md.digest().joinToString("") { "%02x".format(it) }
    }

    private fun install(context: Context, a: Announcement, unattended: Boolean): String {
        val file = apkFile(context, a)
        setState(State.INSTALLING, a)
        MmkvManager.encodeSettings(KEY_INSTALLED_FROM, installedVersionCode(context))
        MmkvManager.encodeSettings(KEY_SELF_UPDATE_AT, System.currentTimeMillis())
        return try {
            val vpnRunning = MgmtSettings.isAgentAlive()
            MmkvManager.encodeSettings(KEY_RESUME_VPN, if (vpnRunning) System.currentTimeMillis() else 0L)
            if (vpnRunning && unattended && a.stopVpnFirst) {
                // For a phone on which the tunnel does not survive the replacement of its app
                // (reported on Android 16): the stopped service is started again once the new
                // version is in place (onPackageReplaced), or right away if the install fails.
                LauncherManager.stopService(context)
                val deadline = System.currentTimeMillis() + 8_000
                while (MgmtSettings.isAgentAlive() && System.currentTimeMillis() < deadline) Thread.sleep(250)
            }
            commit(context, a, file)
            LogUtil.i(AppConfig.TAG, "Mgmt: update ${a.versionCode} handed to the system installer")
            State.INSTALLING
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "Mgmt: update ${a.versionCode}: install could not start", e)
            installFailed(context, a.versionCode, "${e.javaClass.simpleName}: ${e.message}")
            State.FAILED
        }
    }

    private fun commit(context: Context, a: Announcement, file: File) {
        val installer = context.packageManager.packageInstaller
        // A session left by an earlier attempt would be committed with stale content.
        installer.mySessions.forEach { runCatching { installer.abandonSession(it.sessionId) } }
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL).apply {
            setAppPackageName(context.packageName)
            setSize(file.length())
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) setInstallReason(PackageManager.INSTALL_REASON_USER)
            if (silentPossible()) setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) setPackageSource(PackageInstaller.PACKAGE_SOURCE_OTHER)
        }
        val id = installer.createSession(params)
        // The sessions abandoned above still report "aborted"; only this one's result counts.
        MmkvManager.encodeSettings(KEY_SESSION, id.toLong())
        try {
            installer.openSession(id).use { session ->
                session.openWrite("base.apk", 0, file.length()).use { out ->
                    file.inputStream().use { it.copyTo(out, 1 shl 16) }
                    session.fsync(out)
                }
                val result = Intent(context, MgmtUpdateReceiver::class.java)
                    .setAction(ACTION_INSTALL_RESULT)
                    .putExtra(EXTRA_VERSION_CODE, a.versionCode)
                // The system adds the status extras, so the intent must be mutable where that is a choice.
                val flags = PendingIntent.FLAG_UPDATE_CURRENT or
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) PendingIntent.FLAG_MUTABLE else 0
                session.commit(PendingIntent.getBroadcast(context, id, result, flags).intentSender)
            }
        } catch (e: Exception) {
            // Nothing will report on a session that was not committed, and it keeps its copy of the file.
            runCatching { installer.abandonSession(id) }
            throw e
        }
    }

    /** False for the result of a session an earlier attempt left behind. */
    fun isCurrentSession(sessionId: Int): Boolean =
        sessionId < 0 || MmkvManager.decodeSettingsLong(KEY_SESSION, -1L).let { it < 0 || it == sessionId.toLong() }

    /**
     * True shortly after this app began to replace itself. The receivers of "package replaced"
     * use it to tell an update nobody watched from one the person installed by hand: after the
     * former the VPN comes back only if it was on ([onPackageReplaced]), whatever "start on boot" says.
     */
    fun selfUpdateRecent(): Boolean =
        System.currentTimeMillis() - MmkvManager.decodeSettingsLong(KEY_SELF_UPDATE_AT, 0L) in 0 until RESUME_WINDOW_MS

    // ---------- what the system answers ----------

    /** The installer wants the person to confirm: show its dialog, or ask with a notification. */
    fun installNeedsConfirmation(context: Context, versionCode: Long, confirm: Intent?) {
        val a = announcement()?.takeIf { it.versionCode == versionCode }
        // An unattended install is not tried again for this version: each try would cost the
        // person nothing but could cost the VPN a restart.
        MmkvManager.encodeSettings(KEY_SILENT_REFUSED, versionCode)
        setState(State.WAITING_USER, a)
        // The VPN, if this install stopped it, runs again while the question is open; that it
        // was on stays noted for the moment the person confirms and the app is replaced.
        resumeVpnNow(context, keep = true)
        if (updateScreenVisible && confirm != null) {
            // The person tapped "Update" and is looking at the app: show the system's dialog.
            runCatching { context.startActivity(confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
                .onFailure { LogUtil.w(AppConfig.TAG, "Mgmt: update $versionCode: confirmation dialog not shown", it) }
        } else if (a != null) {
            // Nobody is looking; the system drops an activity started from the background.
            notifyOnce(context, a, State.WAITING_USER)
        }
    }

    /** Set by the update screen while it is on screen (same process as the install receiver). */
    @Volatile
    var updateScreenVisible = false

    fun installFailed(context: Context, versionCode: Long, message: String) {
        LogUtil.w(AppConfig.TAG, "Mgmt: update $versionCode failed: $message")
        setState(State.FAILED, announcement()?.takeIf { it.versionCode == versionCode }, message)
        MgmtEvents.add("app_update_failed", JsonObject().apply {
            addProperty("version_code", versionCode)
            addProperty("error", message)
        })
        MmkvManager.removeSettings(KEY_SELF_UPDATE_AT)
        resumeVpnNow(context)
    }

    /** After MY_PACKAGE_REPLACED: true when the VPN was on when the update began and should be started again. */
    fun onPackageReplaced(context: Context): Boolean {
        val from = MmkvManager.decodeSettingsLong(KEY_INSTALLED_FROM, 0L)
        val now = installedVersionCode(context)
        if (from in 1 until now) {
            MgmtEvents.add("app_updated", JsonObject().apply {
                addProperty("from", from)
                addProperty("to", now)
            })
        }
        MmkvManager.removeSettings(KEY_INSTALLED_FROM)
        dir(context).deleteRecursively()
        cancelNotification(context)
        setState(State.IDLE, null)
        return consumeResumeVpn()
    }

    private fun consumeResumeVpn(): Boolean {
        val due = resumeVpnDue()
        MmkvManager.removeSettings(KEY_RESUME_VPN)
        return due
    }

    private fun resumeVpnDue(): Boolean {
        val since = MmkvManager.decodeSettingsLong(KEY_RESUME_VPN, 0L)
        return since > 0 && System.currentTimeMillis() - since < RESUME_WINDOW_MS
    }

    private fun resumeVpnNow(context: Context, keep: Boolean = false) {
        val wasOn = if (keep) resumeVpnDue() else consumeResumeVpn()
        if (wasOn && !MgmtSettings.isAgentAlive()) LauncherManager.startService(context)
    }

    // ---------- notifications ----------

    private fun notifyOnce(context: Context, a: Announcement, state: String) {
        val key = "${a.versionCode}|$state"
        val last = MmkvManager.decodeSettingsString(KEY_NOTIFIED).orEmpty().split('@')
        val recent = last.size == 2 && last[0] == key && System.currentTimeMillis() - (last[1].toLongOrNull() ?: 0L) < RENOTIFY_MS
        if (recent) return
        val open = PendingIntent.getActivity(
            context, 0, Intent(context, UpdateActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val shown = if (state == State.NEEDS_PERMISSION) {
            notify(context, R.string.update_notification_permission_title, R.string.update_notification_permission_text, open)
        } else {
            notify(context, R.string.update_notification_ready_title, R.string.update_notification_ready_text, open)
        }
        // One that could not be shown is tried again at the next pass, not in a day.
        if (shown) MmkvManager.encodeSettings(KEY_NOTIFIED, "$key@${System.currentTimeMillis()}")
    }

    /** False when the notification was not shown. */
    private fun notify(context: Context, titleRes: Int, textRes: Int, tap: PendingIntent): Boolean {
        val manager = NotificationManagerCompat.from(context)
        // Without the notification permission the state still reaches the administrator, and
        // the app shows the update screen when it is opened ([promptDue]).
        if (!manager.areNotificationsEnabled()) return false
        val channel = NotificationChannelType.APP_UPDATE
        NotificationHelper.ensureNotificationChannel(context, channel.channelId, channel.channelNameRes, NotificationManager.IMPORTANCE_DEFAULT)
        val localized = AppLocaleManager.localizedContext(context)
        val n = NotificationCompat.Builder(context, channel.channelId)
            .setSmallIcon(R.drawable.ic_stat_name)
            .setContentTitle(localized.getString(titleRes))
            .setContentText(localized.getString(textRes))
            .setStyle(NotificationCompat.BigTextStyle().bigText(localized.getString(textRes)))
            .setContentIntent(tap)
            .setAutoCancel(true)
            .setOnlyAlertOnce(true)
            .setCategory(NotificationCompat.CATEGORY_RECOMMENDATION)
            .build()
        return try {
            manager.notify(channel.notificationId, n)
            true
        } catch (e: SecurityException) {
            LogUtil.w(AppConfig.TAG, "Mgmt: update notification not shown", e)
            false
        }
    }

    private fun cancelNotification(context: Context) {
        NotificationManagerCompat.from(context).cancel(NotificationChannelType.APP_UPDATE.notificationId)
    }

    // ---------- package info ----------

    private fun packageInfo(pm: PackageManager, name: String): PackageInfo =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) packageInfo33(pm, name) else packageInfoLegacy(pm, name)

    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    private fun packageInfo33(pm: PackageManager, name: String): PackageInfo =
        pm.getPackageInfo(name, PackageManager.PackageInfoFlags.of(0))

    // getPackageInfo(String, Int) is the only form before Android 13 (API 33); remove this
    // function when minSdk reaches 33.
    @Suppress("DEPRECATION")
    private fun packageInfoLegacy(pm: PackageManager, name: String): PackageInfo = pm.getPackageInfo(name, 0)

    private fun archiveInfo(pm: PackageManager, path: String): PackageInfo? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) archiveInfo33(pm, path) else archiveInfoLegacy(pm, path)

    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    private fun archiveInfo33(pm: PackageManager, path: String): PackageInfo? =
        pm.getPackageArchiveInfo(path, PackageManager.PackageInfoFlags.of(0))

    // getPackageArchiveInfo(String, Int) is the only form before Android 13 (API 33); remove
    // this function when minSdk reaches 33.
    @Suppress("DEPRECATION")
    private fun archiveInfoLegacy(pm: PackageManager, path: String): PackageInfo? = pm.getPackageArchiveInfo(path, 0)
}
