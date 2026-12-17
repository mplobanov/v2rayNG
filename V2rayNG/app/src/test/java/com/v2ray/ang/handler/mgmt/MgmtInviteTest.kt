package com.v2ray.ang.handler.mgmt

import com.v2ray.ang.handler.mgmt.MgmtInvite.Adoption
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder

class MgmtInviteTest {

    @TempDir
    lateinit var dir: File

    private val code = "wht4kzywpndduyjwkvjk"
    private val signer = 0x7109871a
    private val padding = 0x42726577

    private fun le(size: Int, fill: ByteBuffer.() -> Unit): ByteArray =
        ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN).apply(fill).array()

    private fun pair(id: Int, value: ByteArray): ByteArray =
        le(12) { putLong(value.size + 4L); putInt(id) } + value

    private fun sigBlock(vararg pairs: ByteArray): ByteArray {
        val body = pairs.fold(ByteArray(0)) { a, b -> a + b }
        val size = le(8) { putLong(body.size + 24L) }
        return size + body + size + "APK Sig Block 42".toByteArray(Charsets.US_ASCII)
    }

    /** The layout of an APK: entries, an optional signing block, central directory, end record. */
    private fun apk(block: ByteArray?, comment: ByteArray = ByteArray(0)): RandomAccessFile {
        val entries = ByteArray(100) { 7 }
        val central = ByteArray(46) { 9 }
        val out = ByteArrayOutputStream()
        out.write(entries)
        if (block != null) out.write(block)
        val cdOffset = out.size()
        out.write(central)
        out.write(le(22) {
            putInt(0x06054b50)
            putShort(0); putShort(0); putShort(1); putShort(1)
            putInt(central.size)
            putInt(cdOffset)
            putShort(comment.size.toShort())
        })
        out.write(comment)
        val file = File(dir, "app-${System.nanoTime()}.apk")
        file.writeBytes(out.toByteArray())
        return RandomAccessFile(file, "r")
    }

    @Test
    fun `the code is read from the signing block`() {
        val block = sigBlock(pair(signer, ByteArray(300) { 1 }), pair(MgmtInvite.PAIR_ID, code.toByteArray()), pair(padding, ByteArray(64)))
        apk(block).use { assertEquals(code, MgmtInvite.parse(it)) }
    }

    @Test
    fun `an archive comment does not hide the end record`() {
        val block = sigBlock(pair(signer, ByteArray(40)), pair(MgmtInvite.PAIR_ID, code.toByteArray()))
        apk(block, comment = "built for the family".toByteArray()).use { assertEquals(code, MgmtInvite.parse(it)) }
    }

    @Test
    fun `an ordinary copy carries no code`() {
        apk(sigBlock(pair(signer, ByteArray(300)), pair(padding, ByteArray(64)))).use { assertNull(MgmtInvite.parse(it)) }
    }

    @Test
    fun `an APK without a signing block carries no code`() {
        apk(null).use { assertNull(MgmtInvite.parse(it)) }
    }

    @Test
    fun `a value that is not a code is ignored`() {
        listOf("SHOUTING-NOT-A-CODE-1", "short", "with space in the code", "a".repeat(41)).forEach { value ->
            apk(sigBlock(pair(MgmtInvite.PAIR_ID, value.toByteArray()))).use { assertNull(MgmtInvite.parse(it), value) }
        }
    }

    @Test
    fun `a damaged block is not read past its end`() {
        // The pair claims more bytes than the block holds.
        val broken = le(12) { putLong(5000); putInt(MgmtInvite.PAIR_ID) } + code.toByteArray()
        apk(sigBlock(broken)).use { assertNull(MgmtInvite.parse(it)) }
        val tiny = File(dir, "tiny.apk").apply { writeBytes(ByteArray(10)) }
        RandomAccessFile(tiny, "r").use { assertNull(MgmtInvite.parse(it)) }
    }

    @Test
    fun `the code is taken from the invite page's link only`() {
        assertEquals(code, MgmtInvite.fromLink("familyvpn://invite/$code"))
        assertNull(MgmtInvite.fromLink(null))
        assertNull(MgmtInvite.fromLink("familyvpn://invite/"))
        assertNull(MgmtInvite.fromLink("familyvpn://invite/$code/extra"))
        assertNull(MgmtInvite.fromLink("familyvpn://other/$code"))
        assertNull(MgmtInvite.fromLink("https://invite/$code"))
        assertNull(MgmtInvite.fromLink("familyvpn://invite/NOT-A-CODE"))
        assertNull(MgmtInvite.fromLink("not a link at all"))
    }

    @Test
    fun `codes use the server's alphabet`() {
        assertTrue(MgmtInvite.isValid(code))
        assertFalse(MgmtInvite.isValid(null))
        assertFalse(MgmtInvite.isValid(""))
        assertFalse(MgmtInvite.isValid("abcdefghijkmnpq1"))
    }

    @Test
    fun `a new install keeps the code for its first enrollment`() {
        assertEquals(Adoption.KEEP, MgmtInvite.decide(code, stored = "", status = "", enrolled = false, explicit = false))
        assertEquals(Adoption.KEEP, MgmtInvite.decide(code, stored = code, status = "", enrolled = false, explicit = true))
    }

    @Test
    fun `an approved phone ignores every code`() {
        assertEquals(Adoption.IGNORE, MgmtInvite.decide(code, stored = "", status = "approved", enrolled = true, explicit = false))
        assertEquals(Adoption.IGNORE, MgmtInvite.decide(code, stored = "other", status = "approved", enrolled = true, explicit = true))
    }

    @Test
    fun `a phone the administrator turned off ignores every code`() {
        assertEquals(Adoption.IGNORE, MgmtInvite.decide(code, stored = "", status = "disabled", enrolled = true, explicit = false))
        assertEquals(Adoption.IGNORE, MgmtInvite.decide(code, stored = code, status = "disabled", enrolled = true, explicit = true))
        // Before it enrolls the phone does not know that it is turned off.
        assertEquals(Adoption.KEEP, MgmtInvite.decide(code, stored = "", status = "disabled", enrolled = false, explicit = true))
    }

    @Test
    fun `each installed file is searched for a code once`() {
        val first = MgmtInvite.apkStamp("/data/app/~~a/base.apk", modifiedMs = 1_000, size = 40_000_000)
        assertEquals(first, MgmtInvite.apkStamp("/data/app/~~a/base.apk", modifiedMs = 1_000, size = 40_000_000))
        // An update, or a copy installed over this one, is another file.
        assertFalse(first == MgmtInvite.apkStamp("/data/app/~~b/base.apk", modifiedMs = 1_000, size = 40_000_000))
        assertFalse(first == MgmtInvite.apkStamp("/data/app/~~a/base.apk", modifiedMs = 2_000, size = 40_000_000))
        assertFalse(first == MgmtInvite.apkStamp("/data/app/~~a/base.apk", modifiedMs = 1_000, size = 40_000_001))
    }

    @Test
    fun `a waiting phone enrolls again with a code it has not tried`() {
        assertEquals(Adoption.REENROLL, MgmtInvite.decide(code, stored = "", status = "pending", enrolled = true, explicit = false))
        assertEquals(Adoption.REENROLL, MgmtInvite.decide(code, stored = "otherotherotherother", status = "pending", enrolled = true, explicit = false))
    }

    @Test
    fun `a code that was turned down is retried only when the person opens the link`() {
        assertEquals(Adoption.IGNORE, MgmtInvite.decide(code, stored = code, status = "pending", enrolled = true, explicit = false))
        assertEquals(Adoption.REENROLL, MgmtInvite.decide(code, stored = code, status = "pending", enrolled = true, explicit = true))
    }

    @Test
    fun `nothing happens without a valid code`() {
        assertEquals(Adoption.IGNORE, MgmtInvite.decide(null, stored = "", status = "", enrolled = false, explicit = true))
        assertEquals(Adoption.IGNORE, MgmtInvite.decide("nope", stored = "", status = "pending", enrolled = true, explicit = true))
    }
}
