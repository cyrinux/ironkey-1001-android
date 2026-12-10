package io.github.cyrinux.ironkey1001.core

import java.io.File
import java.io.RandomAccessFile
import java.security.MessageDigest
import java.util.zip.GZIPInputStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class FatTest {
    private fun image(name: String): ByteArray =
        GZIPInputStream(javaClass.getResourceAsStream("/$name.img.gz")!!).use { it.readBytes() }

    private fun volume(name: String): FatVolume {
        val f = File.createTempFile(name, ".img").apply { deleteOnExit(); writeBytes(image(name)) }
        return FatVolume.open(ImageBlockDevice(RandomAccessFile(f, "r")))
    }

    private fun FatVolume.child(dir: FatVolume.Entry, name: String) =
        list(dir).single { it.name == name }

    private fun sha256(b: ByteArray) =
        MessageDigest.getInstance("SHA-256").digest(b).joinToString("") { "%02x".format(it) }

    private fun checkContent(v: FatVolume, type: Int, label: String) {
        assertEquals(type, v.type)
        assertEquals(label, v.label)
        val root = v.list(v.root).associateBy { it.name }
        assertEquals(
            setOf("dir1", "empty.txt", "Long File Name With Spaces – é.txt", "README.TXT"),
            root.keys,
        )
        assertTrue(root.getValue("dir1").isDirectory)
        assertEquals(0, root.getValue("empty.txt").size)
        assertEquals("hello ironkey\n", v.open(root.getValue("README.TXT")).readBytes().decodeToString())
        assertEquals(
            "unicode content é ü 日本\n",
            v.open(root.getValue("Long File Name With Spaces – é.txt")).readBytes().decodeToString(),
        )
        assertEquals(0, v.open(root.getValue("empty.txt")).readBytes().size)
        val sub = v.child(v.child(v.root, "dir1"), "sub dir")
        val big = v.child(sub, "big.bin")
        assertEquals(300_000, big.size)
        val bytes = v.open(big).readBytes()
        assertEquals("5a97e2f2a4bc600a0c16068e0759b5e05c76b87eb450fe4e3c721dc7a85704fb", sha256(bytes))
        assertEquals(setOf("a.txt", "sub dir"), v.list(v.child(v.root, "dir1")).map { it.name }.toSet())
    }

    @Test
    fun fat12Superfloppy() = checkContent(volume("fat12"), 12, "FLOPPY")

    @Test
    fun fat16InMbrPartition() = checkContent(volume("fat16"), 16, "PARTED")

    @Test
    fun fat32SuperfloppyLikeTheIronKey() = checkContent(volume("fat32"), 32, "COFFRE")

    @Test
    fun fat32OverBulkOnlyTransportLun1() {
        val usb = FakeUsbMsc(mapOf(0 to RamDisk(ByteArray(2048)), 1 to RamDisk(image("fat32"))))
        val dev = ScsiBlockDevice.open(BotTransport(usb, lun = 1)) {}
        assertEquals(512, dev.blockSize)
        checkContent(FatVolume.open(dev), 32, "COFFRE")
    }
}
