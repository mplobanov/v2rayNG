package com.v2ray.ang.handler.mgmt

import com.google.gson.JsonParser
import com.v2ray.ang.handler.mgmt.MgmtUpdater.Announcement
import com.v2ray.ang.handler.mgmt.MgmtUpdater.Step
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class MgmtUpdaterTest {

    private val sha = "d2".repeat(32)

    private fun params(update: String) = JsonParser.parseString("""{"sync_sec":300,"android_update":$update}""").asJsonObject

    private fun announced(mode: String = "auto", unmeteredOnly: Boolean = false) =
        Announcement(versionCode = 4000758, versionName = "2.3.13-family.6", sha256 = sha, size = 100, mode = mode, unmeteredOnly = unmeteredOnly, stopVpnFirst = false)

    private fun step(
        a: Announcement? = announced(),
        installed: Long = 4000757,
        canInstall: Boolean = true,
        downloaded: Boolean = true,
        metered: Boolean = false,
        silentPossible: Boolean = true,
        inUse: Boolean = false,
        forced: Boolean = false,
        userRequested: Boolean = false,
    ) = MgmtUpdater.nextStep(a, installed, canInstall, downloaded, metered, silentPossible, inUse, forced, userRequested)

    @Test
    fun `the announcement is read from the agent parameters`() {
        val a = MgmtUpdater.parseAnnouncement(
            params("""{"version_code":4000758,"version_name":"2.3.13-family.6","sha256":"${sha.uppercase()}","size":32547296}""")
        )
        assertEquals(Announcement(4000758, "2.3.13-family.6", sha, 32547296, "auto", unmeteredOnly = false, stopVpnFirst = false), a)
    }

    @Test
    fun `the announcement's options are read`() {
        val a = MgmtUpdater.parseAnnouncement(
            params("""{"version_code":4000758,"sha256":"$sha","mode":"prompt","unmetered_only":true,"stop_vpn_first":true}""")
        )
        assertNotNull(a)
        assertEquals("prompt", a!!.mode)
        assertTrue(a.unmeteredOnly)
        assertTrue(a.stopVpnFirst)
        assertEquals(0L, a.size)
        assertEquals("", a.versionName)
        assertEquals("off", MgmtUpdater.parseAnnouncement(params("""{"version_code":1,"sha256":"$sha","mode":"off"}"""))!!.mode)
        // A mode this version does not know is the default one.
        assertEquals("auto", MgmtUpdater.parseAnnouncement(params("""{"version_code":1,"sha256":"$sha","mode":"later"}"""))!!.mode)
    }

    @Test
    fun `an announcement that cannot be verified is no announcement`() {
        assertNull(MgmtUpdater.parseAnnouncement(JsonParser.parseString("{}").asJsonObject))
        assertNull(MgmtUpdater.parseAnnouncement(params("\"4000758\"")))
        assertNull(MgmtUpdater.parseAnnouncement(params("""{"version_code":4000758}""")))
        assertNull(MgmtUpdater.parseAnnouncement(params("""{"version_code":4000758,"sha256":"abc"}""")))
        assertNull(MgmtUpdater.parseAnnouncement(params("""{"version_code":0,"sha256":"$sha"}""")))
        assertNull(MgmtUpdater.parseAnnouncement(params("""{"version_code":"new","sha256":"$sha"}""")))
    }

    @Test
    fun `nothing to do without a newer version`() {
        assertEquals(Step.NONE, step(a = null))
        assertEquals(Step.NONE, step(installed = 4000758))
        assertEquals(Step.NONE, step(installed = 4000759))
        assertEquals(Step.NONE, step(a = announced(mode = "off"), userRequested = true))
    }

    @Test
    fun `the permission comes before anything else`() {
        assertEquals(Step.NEED_PERMISSION, step(canInstall = false, downloaded = false))
        assertEquals(Step.NEED_PERMISSION, step(canInstall = false, forced = true))
        assertEquals(Step.NEED_PERMISSION, step(canInstall = false, userRequested = true))
    }

    @Test
    fun `the file is downloaded first`() {
        assertEquals(Step.DOWNLOAD, step(downloaded = false))
        assertEquals(Step.DOWNLOAD, step(downloaded = false, metered = true))
        assertEquals(Step.DOWNLOAD, step(downloaded = false, inUse = true))
    }

    @Test
    fun `a Wi-Fi only update waits on a metered network unless somebody asks for it`() {
        val a = announced(unmeteredOnly = true)
        assertEquals(Step.WAIT_UNMETERED, step(a = a, downloaded = false, metered = true))
        assertEquals(Step.DOWNLOAD, step(a = a, downloaded = false, metered = false))
        assertEquals(Step.DOWNLOAD, step(a = a, downloaded = false, metered = true, forced = true))
        assertEquals(Step.DOWNLOAD, step(a = a, downloaded = false, metered = true, userRequested = true))
        // Once the file is there the network no longer matters.
        assertEquals(Step.INSTALL, step(a = a, metered = true))
    }

    @Test
    fun `an unattended install waits until the phone is put away`() {
        assertEquals(Step.INSTALL, step(inUse = false))
        assertEquals(Step.WAIT_SCREEN_OFF, step(inUse = true))
        assertEquals(Step.INSTALL, step(inUse = true, forced = true))
    }

    @Test
    fun `the person is asked where the system would ask anyway`() {
        assertEquals(Step.WAIT_USER, step(silentPossible = false))
        assertEquals(Step.WAIT_USER, step(silentPossible = false, forced = true))
        assertEquals(Step.WAIT_USER, step(a = announced(mode = "prompt")))
        assertEquals(Step.WAIT_USER, step(a = announced(mode = "prompt"), forced = true))
    }

    @Test
    fun `a tap on Update installs right away`() {
        assertEquals(Step.INSTALL, step(userRequested = true, inUse = true))
        assertEquals(Step.INSTALL, step(userRequested = true, inUse = true, silentPossible = false))
        assertEquals(Step.INSTALL, step(a = announced(mode = "prompt"), userRequested = true, inUse = true))
    }

    @Test
    fun `a failing install is tried three times an hour apart`() {
        val hour = 3600_000L
        val first = MgmtUpdater.attemptsWith(null, 4000758, nowMs = 1_000)
        assertEquals("4000758:1:1000", first)
        assertNull(MgmtUpdater.attemptsWith(first, 4000758, nowMs = 1_000 + hour - 1))
        val second = MgmtUpdater.attemptsWith(first, 4000758, nowMs = 1_000 + hour)
        assertEquals("4000758:2:${1_000 + hour}", second)
        val third = MgmtUpdater.attemptsWith(second, 4000758, nowMs = 1_000 + 2 * hour)
        assertEquals("4000758:3:${1_000 + 2 * hour}", third)
        assertNull(MgmtUpdater.attemptsWith(third, 4000758, nowMs = 1_000 + 100 * hour))
    }

    @Test
    fun `the attempts made are counted for the announced version only`() {
        assertEquals(0, MgmtUpdater.attemptsUsed(null, 4000758))
        assertEquals(0, MgmtUpdater.attemptsUsed("garbage", 4000758))
        assertEquals(2, MgmtUpdater.attemptsUsed("4000758:2:99", 4000758))
        assertEquals(0, MgmtUpdater.attemptsUsed("4000758:2:99", 4000759))
        // After the last allowed attempt the person is asked instead (run() passes "not silent").
        assertEquals(MgmtUpdater.MAX_UNATTENDED_ATTEMPTS, MgmtUpdater.attemptsUsed("4000758:3:99", 4000758))
        assertEquals(Step.WAIT_USER, step(silentPossible = false))
    }

    @Test
    fun `a download that was not the announced file is not fetched again for a day`() {
        val a = announced()
        val record = MgmtUpdater.badDownloadRecord(a, nowMs = 1_000)
        assertTrue(MgmtUpdater.badDownloadHeld(record, a, nowMs = 1_000))
        assertTrue(MgmtUpdater.badDownloadHeld(record, a, nowMs = 1_000 + MgmtUpdater.BAD_DOWNLOAD_HOLD_MS - 1))
        assertFalse(MgmtUpdater.badDownloadHeld(record, a, nowMs = 1_000 + MgmtUpdater.BAD_DOWNLOAD_HOLD_MS))
        // A clock set back does not hold it for ever.
        assertFalse(MgmtUpdater.badDownloadHeld(record, a, nowMs = 999))
        // Another upload of the version, or another version, is another file.
        assertFalse(MgmtUpdater.badDownloadHeld(record, a.copy(sha256 = "e3".repeat(32)), nowMs = 2_000))
        assertFalse(MgmtUpdater.badDownloadHeld(record, a.copy(versionCode = 4000759), nowMs = 2_000))
        assertFalse(MgmtUpdater.badDownloadHeld(null, a, nowMs = 2_000))
        assertFalse(MgmtUpdater.badDownloadHeld("garbage", a, nowMs = 2_000))
    }

    private fun zip(file: File, vararg names: String): File {
        ZipOutputStream(file.outputStream()).use { out ->
            names.forEach {
                out.putNextEntry(ZipEntry(it))
                out.write(1)
                out.closeEntry()
            }
        }
        return file
    }

    @Test
    fun `an APK built for another processor is recognised`(@TempDir dir: File) {
        val arm64 = zip(File(dir, "a.apk"), "classes.dex", "lib/arm64-v8a/libv2ray.so", "lib/arm64-v8a/libhev.so")
        assertNull(MgmtUpdater.foreignAbis(arm64, listOf("arm64-v8a", "armeabi-v7a")))
        assertEquals("arm64-v8a", MgmtUpdater.foreignAbis(arm64, listOf("armeabi-v7a", "armeabi")))
        val both = zip(File(dir, "b.apk"), "lib/x86_64/a.so", "lib/arm64-v8a/a.so")
        assertNull(MgmtUpdater.foreignAbis(both, listOf("x86_64")))
        assertEquals("arm64-v8a, x86_64", MgmtUpdater.foreignAbis(both, listOf("armeabi-v7a")))
        // No native code runs anywhere; "lib" elsewhere in a path is not native code.
        assertNull(MgmtUpdater.foreignAbis(zip(File(dir, "c.apk"), "classes.dex", "assets/lib/x86/a.so", "lib/readme"), listOf("arm64-v8a")))
    }

    @Test
    fun `another version starts counting again`() {
        assertEquals("4000759:1:5", MgmtUpdater.attemptsWith("4000758:3:4", 4000759, nowMs = 5))
        assertEquals("4000758:1:5", MgmtUpdater.attemptsWith("garbage", 4000758, nowMs = 5))
        assertEquals("4000758:1:5", MgmtUpdater.attemptsWith("", 4000758, nowMs = 5))
    }

    @Test
    fun `the checksum of a file`(@TempDir dir: File) {
        val file = File(dir, "a.bin").apply { writeBytes("abc".toByteArray()) }
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", MgmtUpdater.sha256(file))
        assertFalse(MgmtUpdater.sha256(File(dir, "b.bin").apply { writeBytes(ByteArray(200_000)) }) == MgmtUpdater.sha256(file))
    }
}
