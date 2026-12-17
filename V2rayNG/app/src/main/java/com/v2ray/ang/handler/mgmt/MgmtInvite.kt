package com.v2ray.ang.handler.mgmt

import android.content.Context
import com.v2ray.ang.AppConfig
import com.v2ray.ang.handler.MmkvManager
import com.v2ray.ang.util.LogUtil
import java.io.File
import java.io.RandomAccessFile
import java.net.URI
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * The invite this install came with (see mgmt/server/invites.go).
 *
 * The administrator prepares a device on the management server and sends the person a link.
 * The copy of the app downloaded from that link carries the invite's code in its APK Signing
 * Block, in a pair the signature does not cover (mgmt/server/apk.go), so the file needs no
 * re-signing and the system installs it like any other. The app reads the code from its own
 * installed APK and presents it when it enrolls; the server then creates the device already
 * approved, with the prepared name and profile.
 *
 * A code can also arrive in a link ("familyvpn://invite/<code>", the page's "Open the app"
 * button) for a phone that had installed an ordinary copy.
 */
object MgmtInvite {
    /** Id of the signing-block pair that holds the code ("FMLY"); the server writes it. */
    const val PAIR_ID = 0x464d4c59

    const val LINK_SCHEME = "familyvpn"
    const val LINK_HOST = "invite"

    private const val SIG_BLOCK_MAGIC = "APK Sig Block 42"
    private const val EOCD_SIGNATURE = 0x06054b50
    private const val EOCD_MIN_SIZE = 22
    private const val MAX_SIG_BLOCK = 8L shl 20

    private val codeRe = Regex("^[a-z2-9]{16,40}$")

    fun isValid(code: String?): Boolean = code != null && codeRe.matches(code)

    /** The code in the signing block of the APK at [path]; null when it carries none. */
    fun readFromApk(path: String): String? = try {
        RandomAccessFile(path, "r").use { parse(it) }
    } catch (e: Exception) {
        LogUtil.w(AppConfig.TAG, "Mgmt: invite: the APK could not be read", e)
        null
    }

    internal fun parse(file: RandomAccessFile): String? {
        val size = file.length()
        if (size < EOCD_MIN_SIZE) return null
        val tail = ByteArray(minOf(size, (EOCD_MIN_SIZE + 0xffff).toLong()).toInt())
        file.seek(size - tail.size)
        file.readFully(tail)
        val end = ByteBuffer.wrap(tail).order(ByteOrder.LITTLE_ENDIAN)
        var eocd = tail.size - EOCD_MIN_SIZE
        while (eocd >= 0) {
            // The end record is the one whose comment reaches exactly to the end of the file.
            if (end.getInt(eocd) == EOCD_SIGNATURE && (end.getShort(eocd + 20).toInt() and 0xffff) + eocd + EOCD_MIN_SIZE == tail.size) break
            eocd--
        }
        if (eocd < 0) return null
        val cdOffset = end.getInt(eocd + 16).toLong() and 0xffffffffL
        if (cdOffset < 32 || cdOffset > size) return null

        val footer = ByteArray(24)
        file.seek(cdOffset - 24)
        file.readFully(footer)
        if (String(footer, 8, 16, Charsets.US_ASCII) != SIG_BLOCK_MAGIC) return null
        val blockSize = ByteBuffer.wrap(footer).order(ByteOrder.LITTLE_ENDIAN).getLong(0)
        if (blockSize < 24 || blockSize > MAX_SIG_BLOCK || blockSize + 8 > cdOffset) return null

        // The pairs lie between the leading size field and the 24-byte footer.
        val pairs = ByteArray((blockSize - 24).toInt())
        file.seek(cdOffset - blockSize)
        file.readFully(pairs)
        val buf = ByteBuffer.wrap(pairs).order(ByteOrder.LITTLE_ENDIAN)
        while (buf.remaining() >= 12) {
            val len = buf.getLong()
            if (len < 4 || len > buf.remaining()) return null
            val id = buf.getInt()
            val value = ByteArray((len - 4).toInt())
            buf.get(value)
            if (id == PAIR_ID) return String(value, Charsets.US_ASCII).takeIf { isValid(it) }
        }
        return null
    }

    /** The code in a link the page's button opens, null for any other link. */
    fun fromLink(link: String?): String? {
        val uri = try {
            URI(link ?: return null)
        } catch (_: Exception) {
            return null
        }
        if (uri.scheme != LINK_SCHEME || uri.host != LINK_HOST) return null
        return uri.path.orEmpty().removePrefix("/").takeIf { isValid(it) }
    }

    enum class Adoption {
        /** Nothing to do with this code. */
        IGNORE,

        /** Keep it for the enrollment that has not happened yet. */
        KEEP,

        /** Keep it and enroll again: the server knows this install only as a waiting one. */
        REENROLL,
    }

    /**
     * What a code found in the APK or in a link means for this install. [explicit] is a link
     * the person just opened: it retries a code the server turned down before, because the
     * administrator can make a used or expired invite valid again.
     */
    internal fun decide(code: String?, stored: String, status: String, enrolled: Boolean, explicit: Boolean): Adoption = when {
        !isValid(code) -> Adoption.IGNORE
        // An approved phone has its identity; somebody else's link must not change it.
        enrolled && status == "approved" -> Adoption.IGNORE
        // Turned off by the administrator: no code turns it back on, and forgetting the
        // enrollment would only hide from the person why nothing works.
        enrolled && status == "disabled" -> Adoption.IGNORE
        !enrolled -> Adoption.KEEP
        code != stored || explicit -> Adoption.REENROLL
        else -> Adoption.IGNORE
    }

    /** Applies [decide]; true when the caller should sync now so that the code is presented. */
    @Synchronized
    fun adopt(code: String?, explicit: Boolean): Boolean {
        val action = decide(code, MgmtSettings.invite(), MgmtSettings.status(), MgmtSettings.deviceToken() != null, explicit)
        if (action == Adoption.IGNORE) return false
        MmkvManager.encodeSettings(MgmtSettings.KEY_INVITE, code.orEmpty())
        MmkvManager.removeSettings(MgmtSettings.KEY_INVITE_RESULT)
        if (action == Adoption.REENROLL) MgmtSettings.forgetEnrollment()
        LogUtil.i(AppConfig.TAG, "Mgmt: invite code taken (${if (explicit) "link" else "APK"}, $action)")
        return true
    }

    /**
     * Looks for a code in the installed APK. The APK is replaced by every update, so this runs
     * before every enrollment check of a not yet approved install: a person told "install it
     * from your link" over an ordinary copy is then approved as well.
     *
     * Each installed file is searched once. Its code must not come back later and replace one
     * from a link the person opened since (the APK's own invite was used up, the link is new).
     */
    fun adoptFromApk(context: Context): Boolean {
        if (MgmtSettings.deviceToken() != null && MgmtSettings.status() == "approved") return false
        val apk = File(context.applicationInfo.sourceDir)
        val stamp = apkStamp(apk.path, apk.lastModified(), apk.length())
        if (stamp == MmkvManager.decodeSettingsString(MgmtSettings.KEY_INVITE_APK)) return false
        MmkvManager.encodeSettings(MgmtSettings.KEY_INVITE_APK, stamp)
        val code = readFromApk(apk.path) ?: return false
        return adopt(code, explicit = false)
    }

    /** Tells one installed APK file from the next: every install and update writes a new one. */
    internal fun apkStamp(path: String, modifiedMs: Long, size: Long): String = "$path|$modifiedMs|$size"
}
