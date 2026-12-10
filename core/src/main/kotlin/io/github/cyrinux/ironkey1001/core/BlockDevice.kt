package io.github.cyrinux.ironkey1001.core

import java.io.IOException
import java.io.RandomAccessFile

interface BlockDevice {
    val blockSize: Int
    val blockCount: Long

    /** Read [count] blocks starting at [lba] into [out] at [off]. */
    fun read(lba: Long, count: Int, out: ByteArray, off: Int)
}

/** The unlocked volume, read with READ(10) over a [ScsiTransport]. Read-only. */
class ScsiBlockDevice private constructor(
    private val t: ScsiTransport,
    override val blockCount: Long,
    override val blockSize: Int,
) : BlockDevice {
    override fun read(lba: Long, count: Int, out: ByteArray, off: Int) {
        require(lba >= 0 && count >= 0 && lba + count <= blockCount) { "read beyond end of device" }
        var done = 0
        val maxBlocks = maxOf(1, MAX_BYTES / blockSize)
        val tmp = ByteArray(minOf(count, maxBlocks) * blockSize)
        while (done < count) {
            val n = minOf(count - done, maxBlocks)
            val r = Scsi.read10(t, lba + done, n, tmp, blockSize)
            if (!r.ok || r.transferred != n * blockSize) {
                throw IOException("READ(10) at block ${lba + done} failed (sense %x/%02x/%02x)".format(r.senseKey, r.asc, r.ascq))
            }
            tmp.copyInto(out, off + done * blockSize, 0, n * blockSize)
            done += n
        }
    }

    companion object {
        private const val MAX_BYTES = 64 * 1024

        /** Waits out the UNIT ATTENTION a freshly unlocked volume reports, then reads its capacity. */
        fun open(t: ScsiTransport, sleeper: (Long) -> Unit = { Thread.sleep(it) }): ScsiBlockDevice {
            repeat(10) {
                if (Scsi.testUnitReady(t).ok) {
                    val cap = Scsi.readCapacity(t)
                    if (cap != null && cap.first > 1 && cap.second in 512..4096) {
                        return ScsiBlockDevice(t, cap.first, cap.second)
                    }
                }
                sleeper(300)
            }
            throw IOException("the unlocked volume did not become ready (is it still locked?)")
        }
    }
}

/** A disk image file; used by the tests and handy for checking an image on a PC. */
class ImageBlockDevice(private val f: RandomAccessFile, override val blockSize: Int = 512) : BlockDevice {
    override val blockCount: Long = f.length() / blockSize

    override fun read(lba: Long, count: Int, out: ByteArray, off: Int) {
        f.seek(lba * blockSize)
        f.readFully(out, off, count * blockSize)
    }
}
