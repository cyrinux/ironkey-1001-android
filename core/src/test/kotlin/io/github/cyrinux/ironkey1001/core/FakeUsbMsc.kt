package io.github.cyrinux.ironkey1001.core

import java.nio.ByteBuffer
import java.nio.ByteOrder

/** A logical unit behind the fake USB device: executes one CDB. */
fun interface ScsiTarget {
    fun execute(cdb: ByteArray, dir: Dir, buf: ByteArray, len: Int): XferResult
}

/**
 * A USB mass-storage device speaking Bulk-Only Transport at the BulkPipe
 * level, dispatching to one [ScsiTarget] per LUN and answering REQUEST SENSE
 * itself from the last failure, like a real device.
 */
class FakeUsbMsc(private val luns: Map<Int, ScsiTarget>, private val packet: Int = 512) : BulkPipe {
    private val inQueue = ArrayDeque<ByteArray>()
    private var pendingOut: ByteBuffer? = null
    private var pendingCbw: ByteBuffer? = null
    private val lastSense = HashMap<Int, ByteArray>()
    var cbwSeen = 0

    override fun bulkOut(buf: ByteArray, off: Int, len: Int, timeoutMs: Int): Int {
        val out = pendingOut
        if (out != null) {
            out.put(buf, off, len)
            if (!out.hasRemaining()) {
                pendingOut = null
                run(pendingCbw!!, out.array())
            }
            return len
        }
        require(len == BotTransport.CBW_LEN) { "expected a CBW" }
        val cbw = ByteBuffer.wrap(buf.copyOfRange(off, off + len)).order(ByteOrder.LITTLE_ENDIAN)
        require(cbw.getInt(0) == BotTransport.CBW_SIG)
        cbwSeen++
        val dataLen = cbw.getInt(8)
        val isIn = u8(cbw.get(12)) and 0x80 != 0
        if (!isIn && dataLen > 0) {
            pendingCbw = cbw
            pendingOut = ByteBuffer.allocate(dataLen)
        } else {
            run(cbw, ByteArray(dataLen))
        }
        return len
    }

    private fun run(cbw: ByteBuffer, data: ByteArray) {
        val tag = cbw.getInt(4)
        val dataLen = cbw.getInt(8)
        val isIn = u8(cbw.get(12)) and 0x80 != 0
        val lun = u8(cbw.get(13))
        val cdb = ByteArray(u8(cbw.get(14))).also { for (i in it.indices) it[i] = cbw.get(15 + i) }
        val dir = if (dataLen == 0) Dir.NONE else if (isIn) Dir.FROM_DEVICE else Dir.TO_DEVICE
        val r: XferResult = if (u8(cdb[0]) == 0x03) {
            val s = lastSense.remove(lun) ?: ByteArray(18).also { it[0] = 0x70 }
            s.copyInto(data, 0, 0, minOf(s.size, dataLen))
            XferResult(0, minOf(18, dataLen))
        } else {
            luns[lun]?.execute(cdb, dir, data, dataLen) ?: XferResult(1, 0, illegalRequest())
        }
        if (r.status != 0) lastSense[lun] = r.sense.copyOf(18)
        val moved = if (r.status == 0) r.transferred else 0
        if (isIn && moved > 0) inQueue.add(data.copyOf(moved))
        val residue = dataLen - (if (isIn) moved else dataLen)
        val csw = ByteBuffer.allocate(BotTransport.CSW_LEN).order(ByteOrder.LITTLE_ENDIAN)
            .putInt(BotTransport.CSW_SIG).putInt(tag).putInt(residue)
            .put(if (r.status == 0) 0 else 1).array()
        inQueue.add(csw)
    }

    override fun bulkIn(buf: ByteArray, off: Int, len: Int, timeoutMs: Int): Int {
        val head = inQueue.removeFirstOrNull() ?: return -1
        val n = minOf(len, head.size)
        head.copyInto(buf, off, 0, n)
        if (n < head.size) inQueue.addFirst(head.copyOfRange(n, head.size))
        return n
    }

    override fun clearHaltIn() = true
    override fun clearHaltOut() = true
    override fun resetRecovery(): Boolean {
        inQueue.clear()
        pendingOut = null
        return true
    }

    companion object {
        fun illegalRequest() = ByteArray(18).also { it[0] = 0x70; it[2] = 0x05; it[12] = 0x20 }
    }
}

/** A read-only RAM disk LUN: INQUIRY, TEST UNIT READY, READ CAPACITY(10), READ(10). */
class RamDisk(private val image: ByteArray, private val block: Int = 512) : ScsiTarget {
    override fun execute(cdb: ByteArray, dir: Dir, buf: ByteArray, len: Int): XferResult {
        val bb = ByteBuffer.wrap(cdb)
        return when (u8(cdb[0])) {
            0x00 -> XferResult(0, 0)
            0x12 -> {
                val inq = ByteArray(36)
                "IronKey Secure Drive    1.00".toByteArray().copyInto(inq, 8)
                inq.copyInto(buf, 0, 0, minOf(36, len))
                XferResult(0, minOf(36, len))
            }
            0x25 -> {
                ByteBuffer.wrap(buf).putInt(image.size / block - 1).putInt(block)
                XferResult(0, 8)
            }
            0x28 -> {
                val lba = bb.getInt(2)
                val n = bb.getShort(7).toInt() and 0xFFFF
                image.copyInto(buf, 0, lba * block, (lba + n) * block)
                XferResult(0, n * block)
            }
            else -> XferResult(1, 0, FakeUsbMsc.illegalRequest())
        }
    }
}
