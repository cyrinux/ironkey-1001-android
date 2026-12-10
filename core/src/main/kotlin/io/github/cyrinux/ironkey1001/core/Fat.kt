package io.github.cyrinux.ironkey1001.core

import java.io.IOException
import java.io.InputStream
import java.time.LocalDateTime
import java.time.ZoneId

/**
 * Minimal read-only FAT12/16/32 reader with long file names. Handles a
 * filesystem at block 0 ("superfloppy", as on the IronKey) or in the first
 * FAT partition of an MBR.
 */
class FatVolume private constructor(
    private val dev: BlockDevice,
    private val partStart: Long,
    bpb: ByteArray,
) {
    class Entry(
        val name: String,
        val isDirectory: Boolean,
        val size: Long,
        internal val firstCluster: Long,
        /** Last-modified time in epoch milliseconds (local time on the drive), 0 if unknown. */
        val modified: Long,
        val isRoot: Boolean = false,
    )

    val bytesPerSector = le16(bpb, 11)
    private val sectorsPerCluster = u8(bpb[13])
    private val reserved = le16(bpb, 14)
    private val numFats = u8(bpb[16])
    private val rootEntries = le16(bpb, 17)
    private val fatSize: Long = le16(bpb, 22).toLong().takeIf { it != 0L } ?: le32(bpb, 36)
    private val totalSectors: Long = le16(bpb, 19).toLong().takeIf { it != 0L } ?: le32(bpb, 32)
    private val rootDirSectors = (rootEntries * 32 + bytesPerSector - 1) / bytesPerSector
    private val firstRootSector = reserved + numFats * fatSize
    private val firstDataSector = firstRootSector + rootDirSectors
    val clusterCount: Long = (totalSectors - firstDataSector) / sectorsPerCluster
    val type: Int = when {
        clusterCount < 4085 -> 12
        clusterCount < 65525 -> 16
        else -> 32
    }
    private val rootCluster: Long = if (type == 32) le32(bpb, 44) else 0
    private val clusterBytes = sectorsPerCluster * bytesPerSector
    private val ratio = bytesPerSector / dev.blockSize
    private val fatCache = object : LinkedHashMap<Long, ByteArray>(64, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Long, ByteArray>?) = size > 64
    }

    /** Volume label: the root directory's label entry, else the boot sector's. */
    val label: String by lazy {
        list(root)
        rootLabel ?: String(bpb, if (type == 32) 71 else 43, 11, Charsets.ISO_8859_1).trim()
            .takeUnless { it == "NO NAME" } ?: ""
    }
    private var rootLabel: String? = null

    val root = Entry("", true, 0, rootCluster, 0, isRoot = true)

    init {
        if (bytesPerSector % dev.blockSize != 0) throw IOException("unsupported sector size $bytesPerSector")
        if (clusterCount <= 0) throw IOException("not a FAT filesystem (no clusters)")
    }

    private fun readSectors(sector: Long, count: Int): ByteArray {
        val out = ByteArray(count * bytesPerSector)
        dev.read(partStart + sector * ratio, count * ratio, out, 0)
        return out
    }

    private fun fatSector(s: Long): ByteArray = fatCache.getOrPut(s) { readSectors(reserved + s, 1) }

    private fun fatByte(off: Long): Int = u8(fatSector(off / bytesPerSector)[(off % bytesPerSector).toInt()])

    /** Next cluster in the chain, or -1 at end of chain / bad cluster. */
    private fun next(c: Long): Long {
        val v: Long
        val eoc: Long
        when (type) {
            12 -> {
                val off = c + c / 2
                val w = fatByte(off) or (fatByte(off + 1) shl 8)
                v = (if (c and 1L == 1L) w ushr 4 else w and 0xFFF).toLong()
                eoc = 0xFF7
            }
            16 -> {
                v = (fatByte(c * 2) or (fatByte(c * 2 + 1) shl 8)).toLong()
                eoc = 0xFFF7
            }
            else -> {
                val o = c * 4
                v = (fatByte(o).toLong() or (fatByte(o + 1).toLong() shl 8) or
                    (fatByte(o + 2).toLong() shl 16) or (fatByte(o + 3).toLong() shl 24)) and 0x0FFFFFFF
                eoc = 0x0FFFFFF7
            }
        }
        return if (v < 2 || v >= eoc || v > clusterCount + 1) -1 else v
    }

    private fun readCluster(c: Long): ByteArray {
        if (c < 2 || c > clusterCount + 1) throw IOException("cluster $c out of range")
        return readSectors(firstDataSector + (c - 2) * sectorsPerCluster, sectorsPerCluster)
    }

    /** Raw directory contents, cluster by cluster (or the fixed FAT12/16 root). */
    private fun dirBlocks(dir: Entry): Sequence<ByteArray> = sequence {
        if (dir.isRoot && type != 32) {
            yield(readSectors(firstRootSector, rootDirSectors))
            return@sequence
        }
        var c = dir.firstCluster
        var steps = 0L
        while (c >= 2) {
            yield(readCluster(c))
            c = next(c)
            if (++steps > clusterCount + 2) throw IOException("cluster chain loop")
        }
    }

    fun list(dir: Entry): List<Entry> {
        require(dir.isDirectory)
        val out = ArrayList<Entry>()
        val lfn = arrayOfNulls<CharArray>(21)
        var lfnCount = 0
        var lfnSum = -1
        for (blk in dirBlocks(dir)) {
            var p = 0
            while (p + 32 <= blk.size) {
                val b0 = u8(blk[p])
                if (b0 == 0) return out
                val attr = u8(blk[p + 11])
                when {
                    b0 == 0xE5 -> lfnSum = -1
                    attr and 0x3F == 0x0F -> {
                        val ord = b0 and 0x1F
                        if (b0 and 0x40 != 0) {
                            lfn.fill(null)
                            lfnCount = ord
                            lfnSum = u8(blk[p + 13])
                        }
                        if (ord in 1..20) lfn[ord] = lfnChars(blk, p)
                    }
                    attr and 0x08 != 0 -> {
                        if (dir.isRoot && rootLabel == null) {
                            rootLabel = String(blk, p, 11, Charsets.ISO_8859_1).trim()
                        }
                        lfnSum = -1
                    }
                    else -> {
                        val e = shortEntry(blk, p, attr, longName(lfn, lfnCount, lfnSum, checksum(blk, p)))
                        if (e.name != "." && e.name != "..") out.add(e)
                        lfnSum = -1
                    }
                }
                p += 32
            }
        }
        return out
    }

    private fun shortEntry(b: ByteArray, p: Int, attr: Int, long: String?): Entry {
        val nt = u8(b[p + 12])
        val raw = b.copyOfRange(p, p + 11)
        if (u8(raw[0]) == 0x05) raw[0] = 0xE5.toByte()
        var base = String(raw, 0, 8, Charsets.ISO_8859_1).trimEnd()
        var ext = String(raw, 8, 3, Charsets.ISO_8859_1).trimEnd()
        if (nt and 0x08 != 0) base = base.lowercase()
        if (nt and 0x10 != 0) ext = ext.lowercase()
        val name = long ?: if (ext.isEmpty()) base else "$base.$ext"
        val hi = if (type == 32) le16(b, p + 20).toLong() else 0L
        return Entry(
            name = name,
            isDirectory = attr and 0x10 != 0,
            size = le32(b, p + 28),
            firstCluster = (hi shl 16) or le16(b, p + 26).toLong(),
            modified = dosTime(le16(b, p + 24), le16(b, p + 22)),
        )
    }

    fun open(file: Entry): InputStream {
        require(!file.isDirectory)
        return ChainStream(file.firstCluster, file.size)
    }

    private inner class ChainStream(private var cluster: Long, private var remaining: Long) : InputStream() {
        private var buf = ByteArray(0)
        private var pos = 0
        private var steps = 0L

        private fun fill(): Boolean {
            if (remaining <= 0) return false
            if (cluster < 2) throw IOException("cluster chain ends before the end of the file")
            buf = readCluster(cluster)
            pos = 0
            cluster = next(cluster)
            if (++steps > clusterCount + 2) throw IOException("cluster chain loop")
            return true
        }

        override fun read(): Int {
            val one = ByteArray(1)
            return if (read(one, 0, 1) == 1) u8(one[0]) else -1
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (len == 0) return 0
            if (remaining <= 0) return -1
            if (pos >= buf.size && !fill()) return -1
            val n = minOf(len.toLong(), (buf.size - pos).toLong(), remaining).toInt()
            buf.copyInto(b, off, pos, pos + n)
            pos += n
            remaining -= n
            return n
        }

        override fun available(): Int = minOf((buf.size - pos).toLong(), remaining).toInt()
    }

    companion object {
        fun open(dev: BlockDevice): FatVolume {
            val b0 = ByteArray(maxOf(dev.blockSize, 512))
            dev.read(0, maxOf(1, 512 / dev.blockSize), b0, 0)
            if (isBpb(b0)) return FatVolume(dev, 0, b0)
            if (u8(b0[510]) != 0x55 || u8(b0[511]) != 0xAA) throw IOException("no FAT filesystem or partition table")
            for (i in 0 until 4) {
                val e = 446 + 16 * i
                val t = u8(b0[e + 4])
                val start = le32(b0, e + 8)
                if (t in FAT_TYPES && start > 0 && start < dev.blockCount) {
                    val bpb = ByteArray(maxOf(dev.blockSize, 512))
                    dev.read(start, maxOf(1, 512 / dev.blockSize), bpb, 0)
                    if (isBpb(bpb)) return FatVolume(dev, start, bpb)
                }
            }
            throw IOException("no FAT partition found")
        }

        private val FAT_TYPES = setOf(0x01, 0x04, 0x06, 0x0B, 0x0C, 0x0E)

        private fun isBpb(b: ByteArray): Boolean {
            val jump = (u8(b[0]) == 0xEB && u8(b[2]) == 0x90) || u8(b[0]) == 0xE9
            val bps = le16(b, 11)
            val spc = u8(b[13])
            return jump && bps in setOf(512, 1024, 2048, 4096) &&
                spc in 1..128 && (spc and (spc - 1)) == 0 &&
                le16(b, 14) >= 1 && u8(b[16]) in 1..2 &&
                (le16(b, 22) != 0 || le32(b, 36) != 0L)
        }

        private fun lfnChars(b: ByteArray, p: Int): CharArray {
            val offs = intArrayOf(1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30)
            return CharArray(13) { (u8(b[p + offs[it]]) or (u8(b[p + offs[it] + 1]) shl 8)).toChar() }
        }

        private fun longName(parts: Array<CharArray?>, count: Int, sum: Int, expected: Int): String? {
            if (sum != expected || count !in 1..20) return null
            val sb = StringBuilder()
            for (i in 1..count) {
                for (ch in parts[i] ?: return null) {
                    if (ch == '\u0000') return sb.toString()
                    sb.append(ch)
                }
            }
            return sb.toString()
        }

        private fun checksum(b: ByteArray, p: Int): Int {
            var sum = 0
            for (i in 0 until 11) sum = (((sum and 1) shl 7) + (sum ushr 1) + u8(b[p + i])) and 0xFF
            return sum
        }

        private fun dosTime(date: Int, time: Int): Long {
            if (date == 0) return 0
            return try {
                LocalDateTime.of(
                    1980 + (date ushr 9), (date ushr 5) and 0x0F, date and 0x1F,
                    time ushr 11, (time ushr 5) and 0x3F, (time and 0x1F) * 2,
                ).atZone(ZoneId.systemDefault()).toInstant().toEpochMilli()
            } catch (e: Exception) {
                0
            }
        }

        private fun le16(b: ByteArray, o: Int) = u8(b[o]) or (u8(b[o + 1]) shl 8)
        private fun le32(b: ByteArray, o: Int): Long =
            (le16(b, o).toLong() or (le16(b, o + 2).toLong() shl 16)) and 0xFFFFFFFFL
    }
}
