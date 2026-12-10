package io.github.cyrinux.ironkey1001.core

import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.interfaces.RSAPrivateKey
import java.security.interfaces.RSAPublicKey

/** Test-only RSA private operations (PKCS#1 v1.5), BigInteger based. */
object TestRsa {
    private val cache = HashMap<Int, KeyPair>()

    fun keyPair(bits: Int): KeyPair = cache.getOrPut(bits) {
        KeyPairGenerator.getInstance("RSA").apply { initialize(bits) }.generateKeyPair()
    }

    fun pub(kp: KeyPair): RsaPublic = (kp.public as RSAPublicKey).let { RsaPublic(it.modulus, it.publicExponent) }

    private fun priv(kp: KeyPair) = kp.private as RSAPrivateKey

    /** RSA_private_encrypt with PKCS#1 type-1 padding. */
    fun signType1(kp: KeyPair, data: ByteArray): ByteArray {
        val k = pub(kp).size
        val em = ByteArray(k)
        em[1] = 1
        val sep = k - data.size - 1
        for (i in 2 until sep) em[i] = 0xFF.toByte()
        data.copyInto(em, sep + 1)
        return RsaPublic.toFixed(BigInteger(1, em).modPow(priv(kp).privateExponent, priv(kp).modulus), k)
    }

    /** RSA_private_decrypt with PKCS#1 type-2 padding; null on bad padding. */
    fun decryptType2(kp: KeyPair, ct: ByteArray): ByteArray? {
        val k = pub(kp).size
        val em = RsaPublic.toFixed(BigInteger(1, ct).modPow(priv(kp).privateExponent, priv(kp).modulus), k)
        if (em[0].toInt() != 0 || em[1].toInt() != 2) return null
        var i = 2
        while (i < k && em[i].toInt() != 0) i++
        if (i - 2 < 8 || i >= k) return null
        return em.copyOfRange(i + 1, k)
    }
}

/**
 * Simulated 1953:1001 device, a port of ik1001_mock.c. It keeps its own CTR
 * state, decrypts/CRC-checks every sealed CDB and applies the same
 * exempt-data rule, so any keystream desync on the host side shows up as a
 * CRC failure.
 */
class MockIronKey(
    private val fw: Int,
    private val ca: KeyPair,
    private val dev: KeyPair,
    private val pw: String,
    /** Fixed attempts reply (the tested hardware answers 0xFF); null = count down from 10. */
    private val fixedAttemptsReply: Int? = null,
) : ScsiTransport {
    private val ctr = AesCtr()
    var enc = false
    private val blob: ByteArray
    private val key0b: ByteArray
    private var src = ByteArray(0)
    private var srcPos = 0
    private var bulk = ByteArray(0)
    private var refreshMode = 0
    private var r1 = ByteArray(32)
    private var r2 = ByteArray(32)
    private var pending: ByteArray? = null
    private var nonce = ByteArray(8)
    private var ulk = ByteArray(0)
    private val rnd = SecureRandom()

    var lastUnlockCdb9 = 0
    var unlocked = false
    var attempts = 10
    var cmds = 0
    var errors = 0
    var exemptSeen = 0

    init {
        val tlv = devTlv()
        val plain = ByteArray(14 + tlv.size)
        tlv.copyInto(plain, 14)
        plain[0] = 1
        plain[4] = tlv.size.toByte()
        plain[5] = (tlv.size ushr 8).toByte()
        blob = TestRsa.signType1(ca, plain)
        check(blob.size == 512)
        key0b = devTlv()
    }

    private fun devTlv(): ByteArray {
        val p = TestRsa.pub(dev)
        val n = RsaPublic.toFixed(p.n, 256)
        val e = p.e.toByteArray().dropWhile { it.toInt() == 0 }.toByteArray()
        return byteArrayOf(2, e.size.toByte()) + e + byteArrayOf(1, 0xFF.toByte(), 0x01, 0x00) + n
    }

    override fun transfer(cdb: ByteArray, dir: Dir, buf: ByteArray, len: Int, timeoutMs: Int): XferResult {
        val c = cdb.copyOf(16)
        if (u8(c[0]) != IronKey.OP_WIRE || u8(c[1]) < IronKey.CLS_BASE) {
            errors++
            return XferResult(-1, 0)
        }
        c[0] = IronKey.OP.toByte()
        val sealed = enc && u8(c[1]) != IronKey.CLS_SESS
        if (sealed) {
            ctr.stepInPlace(c, 2, 14)
            val crc = Crc16.kermit(c, 0, 14)
            if (c[14] != (crc ushr 8).toByte() || c[15] != crc.toByte()) {
                errors++
                System.err.println("mock: CRC mismatch")
                return XferResult(-1, 0)
            }
        }
        cmds++
        val encData = sealed && !IronKey.isExempt(u8(c[2]))
        if (encData && dir == Dir.TO_DEVICE && len > 0) ctr.stepInPlace(buf, 0, len)
        if (sealed && IronKey.isExempt(u8(c[2]))) exemptSeen++
        if (dir == Dir.FROM_DEVICE && len > 0) buf.fill(0, 0, len)
        val served = serve(c, buf, len)
            ?: return XferResult(1, 0, ByteArray(18).also { it[2] = 0x09; it[12] = 0x98.toByte(); it[13] = 0x42 })
        val n = minOf(served, len)
        if (encData && dir == Dir.FROM_DEVICE && n > 0) ctr.stepInPlace(buf, 0, n)
        pending?.let {
            install(it)
            pending = null
        }
        return XferResult(0, if (dir == Dir.FROM_DEVICE) n else len)
    }

    private fun install(mat: ByteArray) {
        ctr.setKey(mat.copyOf(16))
        ctr.setCounter(mat.copyOfRange(16, 22) + ByteArray(10))
        ctr.resetPosition()
    }

    /** Reply length, or null for a protocol failure (sense 09/98/42). */
    private fun serve(c: ByteArray, d: ByteArray, len: Int): Int? {
        val cls = u8(c[1])
        val op = u8(c[2])
        return when {
            cls == IronKey.CLS_SESS && op == 0x2C -> {
                d[2] = fw.toByte(); d[3] = (fw ushr 8).toByte(); 14
            }
            cls == IronKey.CLS_SESS && op == 0x20 && c[3].toInt() == 0 -> {
                d[0] = 0x5A; d[1] = 0x01
                ctr.setKey(IronKey.BOOTSTRAP_KEY)
                enc = false
                2
            }
            cls == IronKey.CLS_SESS && op == 0x20 && c[3].toInt() == 3 ->
                if (c[4].toInt() == 0x5A) { enc = true; ctr.resetPosition(); 0 } else null
            cls == IronKey.CLS_BULK8 -> { bulk += c.copyOfRange(2, 10); 4 }
            cls == IronKey.CLS_BULKN && c[2].toInt() != 0 -> { bulk += c.copyOfRange(3, 3 + u8(c[2])); 4 }
            cls == IronKey.CLS_BULKN -> if (finishBulk()) 4 else null
            cls != IronKey.CLS_BASE -> null
            else -> serveBase(c, d, len)
        }
    }

    private fun finishBulk(): Boolean {
        val p = TestRsa.decryptType2(dev, bulk)
        bulk = ByteArray(0)
        pending = when {
            refreshMode == 2 && p?.size == 32 -> MessageDigest.getInstance("SHA-256").digest(r1 + r2 + p)
            refreshMode == 3 && p?.size == 64 -> p.copyOf(32)
            else -> return false
        }
        return true
    }

    private fun unlockDone(): Boolean {
        val p = TestRsa.decryptType2(dev, ulk)
        ulk = ByteArray(0)
        val want = MessageDigest.getInstance("SHA-256").digest(pw.toByteArray(Charsets.UTF_8))
        if (p != null && p.size == 40 && p.copyOf(32).contentEquals(want) && p.copyOfRange(32, 40).contentEquals(nonce)) {
            unlocked = true
            return true
        }
        attempts--
        return false
    }

    private fun serveBase(c: ByteArray, d: ByteArray, len: Int): Int? {
        val op = u8(c[2])
        return when {
            op == 0x24 -> { d.fill(0, 0, len); d[313] = 0; 512 }
            op == 0x0A -> { d[2] = 0; d[4] = 0; d[5] = 0; 31 }
            op == 0x2A || (op == 0x0B && c[3].toInt() == 0x06) -> {
                src = if (op == 0x2A) blob else key0b
                srcPos = 0
                d[2] = 0
                4
            }
            op == 0x02 -> {
                var k = minOf(src.size - srcPos, u8(c[3]))
                if (k + 4 > len) k = len - 4
                src.copyInto(d, 4, srcPos, srcPos + k)
                srcPos += k
                k + 4
            }
            op == 0x2E -> {
                refreshMode = c[4].toInt()
                when {
                    c[6].toInt() != 0x5A -> null
                    refreshMode == 0 -> { r1 = d.copyOf(32); 0 }
                    refreshMode == 1 -> { rnd.nextBytes(r2); r2.copyInto(d); 32 }
                    else -> 0
                }
            }
            op == 0x25 -> { d[0] = 1; 2 }
            op == 0x2D -> { d[0] = if (unlocked) 1 else 0; 2 }
            op == 0x30 -> { d[2] = (fixedAttemptsReply ?: attempts).toByte(); 4 }
            op == 0x0D -> { rnd.nextBytes(nonce); nonce.copyInto(d); 8 }
            op == 0x0F -> {
                lastUnlockCdb9 = u8(c[9])
                ulk += d.copyOf(len)
                if (u8(c[9]) == 0xFE) { if (unlockDone()) 0 else null } else 0
            }
            else -> null
        }
    }
}
