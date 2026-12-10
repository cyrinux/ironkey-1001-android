package io.github.cyrinux.ironkey1001.core

enum class Dir { NONE, TO_DEVICE, FROM_DEVICE }

/**
 * Result of one SCSI command.
 * @param status 0 = good, 1 = check condition / device error, -1 = transport error
 * @param transferred bytes actually moved in the data phase (len - residue)
 * @param sense fixed-format sense data when status == 1 (may be empty)
 */
class XferResult(val status: Int, val transferred: Int, val sense: ByteArray = ByteArray(0)) {
    val ok: Boolean get() = status == 0
    val senseKey: Int get() = if (sense.size >= 14) u8(sense[2]) and 0x0F else 0
    val asc: Int get() = if (sense.size >= 14) u8(sense[12]) else 0
    val ascq: Int get() = if (sense.size >= 14) u8(sense[13]) else 0
}

/**
 * One SCSI logical unit (the IronKey "Secure Drive"). Implemented over SG_IO
 * on Linux and over USB Bulk-Only Transport on Android.
 */
interface ScsiTransport {
    /**
     * Send [cdb] (any length up to 16) and move [len] bytes of [buf] in
     * direction [dir] (ignored when len == 0).
     */
    fun transfer(cdb: ByteArray, dir: Dir, buf: ByteArray, len: Int, timeoutMs: Int = 20_000): XferResult
}
