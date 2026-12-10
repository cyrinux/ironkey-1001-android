package io.github.cyrinux.ironkey1001.core

import java.security.SecureRandom
import java.security.Signature
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Port of the C tool's --selftest, plus unit tests of each primitive. */
class ProtocolTest {
    private val ca = TestRsa.keyPair(4096)
    private val dev = TestRsa.keyPair(2048)
    private val pw = "correct horse"

    private fun ironKey(t: ScsiTransport) =
        IronKey(t, caKeys = listOf(TestRsa.pub(ca)), sleeper = {})

    @Test
    fun crcKermitCheckValue() {
        assertEquals(0x2189, Crc16.kermit("123456789".toByteArray()))
    }

    @Test
    fun streamingCtrMatchesJcaCtrAcrossOddSteps() {
        val rnd = SecureRandom()
        val key = ByteArray(16).also(rnd::nextBytes)
        val iv = ByteArray(16).also { rnd.nextBytes(it); it.fill(0, 6, 16) }
        val input = ByteArray(300).also(rnd::nextBytes)
        val a = ByteArray(300)
        val c = AesCtr().apply { setKey(key); setCounter(iv) }
        var o = 0
        var step = 1
        while (o < input.size) {
            val n = minOf(step, input.size - o)
            c.step(a, o, input, o, n)
            o += n
            step = step % 23 + 7
        }
        val jca = Cipher.getInstance("AES/CTR/NoPadding")
            .apply { init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv)) }
            .doFinal(input)
        assertContentEquals(jca, a)
    }

    @Test
    fun tlvShortAndLongLengths() {
        val buf = byteArrayOf(2, 3, 1, 0, 1) + byteArrayOf(1, 0xFF.toByte(), 0x01, 0x00) + ByteArray(256) { 7 }
        assertContentEquals(byteArrayOf(1, 0, 1), Tlv.find(buf, 0, buf.size, 2))
        assertEquals(256, Tlv.find(buf, 0, buf.size, 1)!!.size)
        assertNull(Tlv.find(buf, 0, buf.size - 1, 1), "truncated value must not be returned")
        assertNull(Tlv.find(buf, 0, buf.size, 9))
    }

    @Test
    fun rsaPaddingInteroperatesWithJca() {
        val kp = TestRsa.keyPair(2048)
        val msg = ByteArray(40) { it.toByte() }
        val ct = TestRsa.pub(kp).encryptPkcs1(msg)
        val dec = Cipher.getInstance("RSA/ECB/PKCS1Padding").apply { init(Cipher.DECRYPT_MODE, kp.private) }.doFinal(ct)
        assertContentEquals(msg, dec)
        val sig = Signature.getInstance("NONEwithRSA").apply { initSign(kp.private); update(msg) }.sign()
        assertContentEquals(msg, TestRsa.pub(kp).recoverPkcs1Type1(sig))
        assertNull(TestRsa.pub(kp).recoverPkcs1Type1(ct), "a type-2 block is not a valid signature")
    }

    @Test
    fun embeddedCaKeysParse() {
        assertEquals(listOf(512, 512), IronKeyCa.keys.map { it.size })
    }

    @Test
    fun unlockSendLayoutByFirmware() {
        assertTrue(IronKey.isUnlockChunked(0x110))
        assertTrue(IronKey.isUnlockChunked(0x120))
        assertTrue(IronKey.isUnlockChunked(0x131))
        assertFalse(IronKey.isUnlockChunked(0x139), "the tested drive (fw 0x0139) uses one 14-byte CDB")
        assertFalse(IronKey.isUnlockChunked(0x200))
        assertFalse(IronKey.isUnlockChunked(0x140))
    }

    @Test
    fun passwordIsUtf8LikeTheVendorIconvPath() {
        val s = "pässwörd 日本"
        assertContentEquals(s.toByteArray(Charsets.UTF_8), passwordUtf8(s.toCharArray()))
    }

    /** The selftest's run_fw: status, wrong password, right password, [rounds] times. */
    private fun runFw(fw: Int, rounds: Int, fixedAttempts: Int? = null, overBot: Boolean = false) {
        repeat(rounds) {
            val m = MockIronKey(fw, ca, dev, pw, fixedAttempts)
            val t: ScsiTransport = if (overBot) {
                BotTransport(FakeUsbMsc(mapOf(1 to ScsiTarget { c, d, b, l -> m.transfer(c, d, b, l) })), lun = 1)
            } else m

            val st = ironKey(t).runStatus()
            assertFalse(st.unlocked)
            assertTrue(st.initialized)
            assertEquals(fw, st.fw)
            assertEquals(2048, st.unlockKeyBits)
            assertEquals(0, m.errors, "fw 0x%04x status".format(fw))

            m.enc = false
            val (_, wrong) = ironKey(t).runUnlock("wrong".toByteArray(), readOnly = false)
            val rej = assertIs<UnlockResult.Rejected>(wrong, "fw 0x%04x wrong password".format(fw))
            assertEquals(Triple(0x09, 0x98, 0x42), Triple(rej.senseKey, rej.asc, rej.ascq))
            assertFalse(m.unlocked)
            if (fixedAttempts == null) assertEquals(9, m.attempts)
            assertEquals(0, m.errors)

            m.enc = false
            val (_, right) = ironKey(t).runUnlock(pw.toByteArray(), readOnly = true)
            assertEquals(UnlockResult.Success(readOnly = true), right, "fw 0x%04x right password".format(fw))
            assertTrue(m.unlocked)
            assertEquals(0xFE, m.lastUnlockCdb9)
            assertEquals(0, m.errors)

            m.enc = false
            assertEquals(UnlockResult.AlreadyUnlocked, ironKey(t).runUnlock(pw.toByteArray(), false).second)
        }
    }

    @Test
    fun fw0110V1RefreshChunkedSend() = runFw(0x0110, 4)

    @Test
    fun fw0120V2RefreshChunkedSend() = runFw(0x0120, 4)

    @Test
    fun fw0200V2RefreshSingleSend() = runFw(0x0200, 4)

    @Test
    fun fw0139LikeTheTestedDriveAttemptsUnknown() = runFw(0x0139, 4, fixedAttempts = 0xFF)

    @Test
    fun fullFlowOverBulkOnlyTransportLun1() = runFw(0x0139, 2, fixedAttempts = 0xFF, overBot = true)

    @Test
    fun refusesOnLastAttemptWithoutSendingPassword() {
        val m = MockIronKey(0x0139, ca, dev, pw, fixedAttemptsReply = 1)
        val (_, r) = ironKey(m).runUnlock(pw.toByteArray(), false)
        assertIs<UnlockResult.Refused>(r)
        assertFalse(m.unlocked)
        assertEquals(10, m.attempts, "no password may reach the device")
    }

    @Test
    fun handshakeFailureNeverSendsPassword() {
        val m = MockIronKey(0x0139, ca, dev, pw)
        // A device whose CA verification fails: wrong CA key on the host side.
        val k = IronKey(m, caKeys = listOf(TestRsa.pub(TestRsa.keyPair(2048))), sleeper = {})
        val (_, r) = k.runUnlock(pw.toByteArray(), false)
        assertIs<UnlockResult.Refused>(r)
        assertEquals(10, m.attempts)
    }

    @Test
    fun passwordBufferIsWiped() {
        val m = MockIronKey(0x0139, ca, dev, pw, 0xFF)
        val bytes = pw.toByteArray()
        ironKey(m).runUnlock(bytes, true)
        assertTrue(bytes.all { it.toInt() == 0 })
    }

    @Test
    fun exemptOpcodeDataPhaseKeepsKeystreamInSync() {
        val m = MockIronKey(0x0139, ca, dev, pw, 0xFF)
        val k = ironKey(m)
        k.fwVersion()
        k.sessionOpen()
        k.sessionCommit()
        val r = ByteArray(4)
        for (op in listOf(0x26, 0x14, 0x2B, 0x55)) {
            val cdb = IronKey.cdb(IronKey.OP, IronKey.CLS_BULK8, op, 1, 2, 3, 4, 5, 6, 7)
            assertTrue(k.cmd(cdb, Dir.FROM_DEVICE, r, 4).ok)
        }
        assertEquals(3, m.exemptSeen)
        assertTrue(k.initialized(), "a later encrypted command still decrypts")
        assertEquals(0, m.errors)
    }

    @Test
    fun chunkedReadReturnsWholeKey() {
        val m = MockIronKey(0x0139, ca, dev, pw)
        val k = ironKey(m)
        k.fwVersion()
        k.sessionOpen()
        k.sessionCommit()
        val pub = k.readUnlockPub()
        assertEquals(TestRsa.pub(dev).n, pub.n)
        assertEquals(TestRsa.pub(dev).e, pub.e)
    }

    @Test
    fun botRequestSenseOnCheckCondition() {
        val t = BotTransport(FakeUsbMsc(mapOf(1 to RamDisk(ByteArray(4096)))), lun = 1)
        val r = t.transfer(byteArrayOf(0x5A, 0, 0, 0, 0, 0), Dir.NONE, ByteArray(1), 0)
        assertEquals(1, r.status)
        assertEquals(0x05, r.senseKey)
        assertEquals(0x20, r.asc)
        assertNotNull(Scsi.inquiry(t)?.takeIf { it.isSecureDrive && it.isOldProtocol })
    }
}
