package io.github.cyrinux.ironkey1001.core

import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Raw bulk endpoints of a USB mass-storage interface (Android: UsbDeviceConnection). */
interface BulkPipe {
    /** Bytes written, or < 0 on error/stall. */
    fun bulkOut(buf: ByteArray, off: Int, len: Int, timeoutMs: Int): Int

    /** Bytes read (a short read ends the transfer), or < 0 on error/stall. */
    fun bulkIn(buf: ByteArray, off: Int, len: Int, timeoutMs: Int): Int
    fun clearHaltIn(): Boolean
    fun clearHaltOut(): Boolean

    /** Bulk-Only Mass Storage Reset (class request 0xFF) followed by clearing both halts. */
    fun resetRecovery(): Boolean
}

/**
 * USB Mass Storage Bulk-Only Transport (CBW / data / CSW) for one LUN.
 * A failed command (CSW status 1) is followed by REQUEST SENSE so the caller
 * gets the same key/ASC/ASCQ that SG_IO autosense gives on Linux.
 */
class BotTransport(private val pipe: BulkPipe, val lun: Int) : ScsiTransport {
    private var tag = 1

    private class Raw(val status: Int, val transferred: Int)

    override fun transfer(cdb: ByteArray, dir: Dir, buf: ByteArray, len: Int, timeoutMs: Int): XferResult {
        val r = raw(cdb, if (len == 0) Dir.NONE else dir, buf, len, timeoutMs)
        return when (r.status) {
            0 -> XferResult(0, r.transferred)
            1 -> XferResult(1, 0, requestSense())
            else -> {
                pipe.resetRecovery()
                XferResult(-1, 0)
            }
        }
    }

    fun requestSense(): ByteArray {
        val s = ByteArray(18)
        val r = raw(byteArrayOf(0x03, 0, 0, 0, 18, 0), Dir.FROM_DEVICE, s, 18, 5000)
        return if (r.status == 0 && r.transferred >= 14) s.copyOf(r.transferred) else ByteArray(0)
    }

    /** One CBW/data/CSW exchange. status: 0 pass, 1 fail, 2 phase error, -1 transport error. */
    private fun raw(cdb: ByteArray, dir: Dir, buf: ByteArray, len: Int, timeoutMs: Int): Raw {
        require(cdb.size in 1..16)
        val myTag = tag++
        val cbw = ByteBuffer.allocate(CBW_LEN).order(ByteOrder.LITTLE_ENDIAN)
            .putInt(CBW_SIG).putInt(myTag).putInt(len)
            .put(if (dir == Dir.FROM_DEVICE) 0x80.toByte() else 0)
            .put(lun.toByte()).put(cdb.size.toByte()).put(cdb).array()
        if (pipe.bulkOut(cbw, 0, CBW_LEN, timeoutMs) != CBW_LEN) return Raw(-1, 0)
        val moved = when (dir) {
            Dir.FROM_DEVICE -> dataIn(buf, len, timeoutMs)
            Dir.TO_DEVICE -> dataOut(buf, len, timeoutMs)
            Dir.NONE -> 0
        }
        val csw = ByteArray(CSW_LEN)
        var n = pipe.bulkIn(csw, 0, CSW_LEN, timeoutMs)
        if (n < 0) {
            pipe.clearHaltIn()
            n = pipe.bulkIn(csw, 0, CSW_LEN, timeoutMs)
        }
        var got = moved
        if (n != CSW_LEN || !isCsw(csw, 0, myTag)) {
            // A device that sent less than asked without a short packet: the
            // CSW landed at the end of the data buffer.
            if (dir == Dir.FROM_DEVICE && got >= CSW_LEN && isCsw(buf, got - CSW_LEN, myTag)) {
                buf.copyInto(csw, 0, got - CSW_LEN, got)
                got -= CSW_LEN
            } else {
                return Raw(-1, 0)
            }
        }
        val b = ByteBuffer.wrap(csw).order(ByteOrder.LITTLE_ENDIAN)
        val residue = b.getInt(8).coerceIn(0, len)
        val status = u8(csw[12])
        // Like Linux usb-storage: the larger of the observed and reported residues.
        val transferred = minOf(got, len - residue)
        return Raw(if (status > 2) -1 else status, transferred)
    }

    private fun dataIn(buf: ByteArray, len: Int, timeoutMs: Int): Int {
        var got = 0
        while (got < len) {
            val want = minOf(len - got, MAX_CHUNK)
            val n = pipe.bulkIn(buf, got, want, timeoutMs)
            if (n < 0) {
                pipe.clearHaltIn()
                break
            }
            got += n
            if (n < want) break
        }
        return got
    }

    private fun dataOut(buf: ByteArray, len: Int, timeoutMs: Int): Int {
        var put = 0
        while (put < len) {
            val want = minOf(len - put, MAX_CHUNK)
            val n = pipe.bulkOut(buf, put, want, timeoutMs)
            if (n < 0) {
                pipe.clearHaltOut()
                break
            }
            put += n
            if (n < want) break
        }
        return put
    }

    private fun isCsw(b: ByteArray, off: Int, myTag: Int): Boolean {
        val bb = ByteBuffer.wrap(b, off, CSW_LEN).order(ByteOrder.LITTLE_ENDIAN)
        return bb.getInt(off) == CSW_SIG && bb.getInt(off + 4) == myTag
    }

    companion object {
        const val CBW_SIG = 0x43425355
        const val CSW_SIG = 0x53425355
        const val CBW_LEN = 31
        const val CSW_LEN = 13

        /** UsbDeviceConnection.bulkTransfer is limited to 16 KiB before Android 9. */
        const val MAX_CHUNK = 16384
    }
}

/** Standard SCSI commands used around the vendor protocol. */
object Scsi {
    class Inquiry(val raw: ByteArray) {
        val vendor: String get() = ascii(8, 16)
        val product: String get() = ascii(16, 32)
        val revision: String get() = ascii(32, 36)
        val isIronKey: Boolean get() = vendor.startsWith("IronKey")
        val isSecureDrive: Boolean get() = isIronKey && product.contains("Secure Drive")

        /** ik_check_old_protocol: rev "X.YY" with X != '1' is the newer (S200) protocol. */
        val isOldProtocol: Boolean
            get() = !(raw.size > 33 && raw[33] == '.'.code.toByte() && raw[32] != '1'.code.toByte())

        private fun ascii(a: Int, b: Int) =
            if (raw.size < b) "" else String(raw, a, b - a, Charsets.US_ASCII).trim()
    }

    fun inquiry(t: ScsiTransport): Inquiry? {
        val b = ByteArray(96)
        val r = t.transfer(byteArrayOf(0x12, 0, 0, 0, 96, 0), Dir.FROM_DEVICE, b, 96, 5000)
        return if (r.ok && r.transferred >= 36) Inquiry(b.copyOf(maxOf(r.transferred, 36))) else null
    }

    fun testUnitReady(t: ScsiTransport): XferResult =
        t.transfer(ByteArray(6), Dir.NONE, ByteArray(1), 0, 5000)

    /** READ CAPACITY(10): (block count, block size), or null. */
    fun readCapacity(t: ScsiTransport): Pair<Long, Int>? {
        val b = ByteArray(8)
        val cdb = ByteArray(10).also { it[0] = 0x25 }
        val r = t.transfer(cdb, Dir.FROM_DEVICE, b, 8, 5000)
        if (!r.ok || r.transferred < 8) return null
        val bb = ByteBuffer.wrap(b)
        val last = bb.getInt(0).toLong() and 0xFFFFFFFFL
        return (last + 1) to bb.getInt(4)
    }

    fun read10(t: ScsiTransport, lba: Long, blocks: Int, out: ByteArray, blockSize: Int): XferResult {
        val cdb = ByteBuffer.allocate(10).put(0x28).put(0).putInt(lba.toInt()).put(0)
            .putShort(blocks.toShort()).put(0).array()
        return t.transfer(cdb, Dir.FROM_DEVICE, out, blocks * blockSize, 30_000)
    }
}
