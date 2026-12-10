package io.github.cyrinux.ironkey1001.core

import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

/** CRC-16/KERMIT: reflected poly 0x8408, init 0 (port of crc_ccitt16). */
object Crc16 {
    fun kermit(data: ByteArray, off: Int = 0, len: Int = data.size - off): Int {
        var crc = 0
        for (i in off until off + len) {
            var b = data[i].toInt() and 0xFF
            repeat(8) {
                crc = if ((b xor crc) and 1 != 0) (crc ushr 1) xor 0x8408 else crc ushr 1
                b = b ushr 1
            }
        }
        return crc and 0xFFFF
    }
}

/**
 * Streaming AES-CTR with one keystream shared by CDBs and data phases
 * (port of t_ctr_ctx / ctr_step). The counter is a 128-bit big-endian
 * increment; the position wraps every 16 bytes.
 */
class AesCtr {
    private var cipher: Cipher? = null
    private val counter = ByteArray(16)
    private val keystream = ByteArray(16)
    private var pos = 0

    fun setKey(key: ByteArray) {
        require(key.size == 16 || key.size == 24 || key.size == 32) { "bad AES key size" }
        cipher = Cipher.getInstance("AES/ECB/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"))
        }
        counter.fill(0)
        keystream.fill(0)
        pos = 0
    }

    fun setCounter(c: ByteArray) {
        require(c.size == 16)
        c.copyInto(counter)
    }

    fun resetPosition() {
        pos = 0
    }

    /** XOR [n] bytes of [input] at [inOff] into [output] at [outOff]. */
    fun step(output: ByteArray, outOff: Int, input: ByteArray, inOff: Int, n: Int) {
        val c = checkNotNull(cipher) { "AES-CTR used before a key was set" }
        for (i in 0 until n) {
            if (pos == 0) {
                c.doFinal(counter, 0, 16, keystream, 0)
                increment()
            }
            output[outOff + i] = (input[inOff + i].toInt() xor keystream[pos].toInt()).toByte()
            pos = (pos + 1) and 0x0F
        }
    }

    fun stepInPlace(buf: ByteArray, off: Int, n: Int) = step(buf, off, buf, off, n)

    private fun increment() {
        for (j in 15 downTo 0) {
            counter[j] = (counter[j] + 1).toByte()
            if (counter[j].toInt() != 0) return
        }
    }
}

/** TLV: type, len (0xFF -> 16-bit big-endian len follows), value (ik_tlv_find). */
object Tlv {
    fun find(buf: ByteArray, off: Int, len: Int, type: Int): ByteArray? {
        var p = 0
        while (p + 2 <= len) {
            var l = buf[off + p + 1].toInt() and 0xFF
            var h = 2
            if (l == 0xFF) {
                if (p + 4 > len) return null
                l = ((buf[off + p + 2].toInt() and 0xFF) shl 8) or (buf[off + p + 3].toInt() and 0xFF)
                h = 4
            }
            if (p + h + l > len) return null
            if ((buf[off + p].toInt() and 0xFF) == type) {
                return buf.copyOfRange(off + p + h, off + p + h + l)
            }
            p += h + l
        }
        return null
    }
}

internal fun u8(b: Byte): Int = b.toInt() and 0xFF

internal fun ByteArray.hex(n: Int = size): String =
    (0 until minOf(n, size)).joinToString(" ") { "%02x".format(this[it].toInt() and 0xFF) }
