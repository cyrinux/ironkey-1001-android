package io.github.cyrinux.ironkey1001.core

import java.security.SecureRandom

/**
 * Original IronKey (USB 1953:1001, firmware rev "1.xx") protocol, ported
 * from the hardware-tested C tool (ik1001_xport.c / ik1001_proto.c). All
 * vendor commands go to the "Secure Drive" logical unit: opcode 0x20 with a
 * class byte 0xE0..0xEF, rewritten to 0x21 on the wire. See PROTOCOL.md.
 */
class IronKey(
    private val transport: ScsiTransport,
    internal val caKeys: List<RsaPublic> = IronKeyCa.keys,
    internal val random: SecureRandom = SecureRandom(),
    private val sleeper: (Long) -> Unit = { Thread.sleep(it) },
    private val clock: () -> Long = { System.nanoTime() / 1_000_000 },
    var log: ((String) -> Unit)? = null,
) {
    var fw: Int = 0
        internal set
    internal val sess = ByteArray(2)
    internal var encOn = false
    internal val ctr = AesCtr()

    var senseKey = 0
        private set
    var asc = 0
        private set
    var ascq = 0
        private set

    /** Result of one vendor command: [ok] and bytes received in the data phase. */
    class Cmd(val ok: Boolean, val got: Int)

    /** Port of ik_cmd (vendor fcn.0805bf18). */
    fun cmd(cdbIn: ByteArray, dir: Dir, data: ByteArray?, len: Int): Cmd {
        require(cdbIn.size <= CDB_MAX && (len == 0 || data != null))
        val cdb = ByteArray(16)
        cdbIn.copyInto(cdb)
        log?.invoke("  cdb " + cdb.hex(10))
        val (encCdb, encData) = classify(cdb)
        if (encCdb) seal(cdb)
        if (u8(cdb[0]) == OP) {
            if (u8(cdb[1]) and CLS_BASE != CLS_BASE) return Cmd(false, 0)
            cdb[0] = OP_WIRE.toByte()
        }
        val tmp = ByteArray(maxOf(len, 1))
        if (dir == Dir.TO_DEVICE && len > 0) {
            data!!.copyInto(tmp, 0, 0, len)
            if (encData) ctr.stepInPlace(tmp, 0, len)
        } else if (len > 0) {
            tmp.fill(0xFF.toByte(), 0, len)
        }
        val r = transport.transfer(cdb, if (len > 0) dir else Dir.NONE, tmp, len, TIMEOUT_MS)
        val n = if (r.ok) r.transferred.coerceIn(0, len) else 0
        if (r.ok && dir == Dir.FROM_DEVICE && len > 0) {
            if (encData && n > 0) ctr.step(data!!, 0, tmp, 0, n) else tmp.copyInto(data!!, 0, 0, n)
            log?.invoke("  rx  " + data.hex(minOf(n, 16)))
        }
        tmp.fill(0)
        senseKey = r.senseKey
        asc = r.asc
        ascq = r.ascq
        if (!r.ok) log?.invoke("  -> failed (status ${r.status}, sense %x/%02x/%02x)".format(senseKey, asc, ascq))
        return Cmd(r.ok, n)
    }

    private fun classify(cdb: ByteArray): Pair<Boolean, Boolean> {
        val cls = u8(cdb[1])
        if (u8(cdb[0]) != OP || cls < CLS_BASE || cls > CLS_MAX || cls == CLS_SESS) return false to false
        return encOn to (encOn && !isExempt(u8(cdb[2])))
    }

    private fun seal(cdb: ByteArray) {
        val crc = Crc16.kermit(cdb, 0, 14)
        cdb[14] = (crc ushr 8).toByte()
        cdb[15] = crc.toByte()
        ctr.stepInPlace(cdb, 2, 14)
    }

    // ── individual commands (ik1001_proto.c) ─────────────────────────

    /** fcn.08052fae: 20 E3 2C 00, FROM 14, fw = r[3]<<8 | r[2]. */
    fun fwVersion(): Int {
        val r = ByteArray(14)
        val c = cmd(cdb(OP, CLS_SESS, 0x2C, 0x00), Dir.FROM_DEVICE, r, r.size)
        if (!c.ok || c.got < 4) throw IronKeyException("firmware version query (20 E3 2C)")
        fw = (u8(r[3]) shl 8) or u8(r[2])
        return fw
    }

    /** fcn.08050da6 + fcn.0804d641: 20 E0 24 01, FROM 512, no session. */
    fun config(): Int {
        val r = ByteArray(512)
        if (!cmd(cdb(OP, CLS_BASE, 0x24, 0x01), Dir.FROM_DEVICE, r, r.size).ok ||
            (u8(r[327]) or (u8(r[328]) shl 8)) == 0xFFFF
        ) throw IronKeyException("config query (20 E0 24 01)")
        return u8(r[313]) or (u8(r[314]) shl 8)
    }

    private fun openOnce(flag: Int): Boolean {
        val r = ByteArray(2)
        val c = cmd(cdb(OP, CLS_SESS, 0x20, 0x00, flag, 0x00), Dir.FROM_DEVICE, r, 2)
        if (!c.ok || c.got < 2) return false
        sess[0] = r[0]
        sess[1] = r[1]
        ctr.setKey(BOOTSTRAP_KEY)
        encOn = false
        return true
    }

    /** fcn.08059c84: poll flag 0x02 for 5 s (250 ms steps), then flag 0x03. */
    fun sessionOpen() {
        val end = clock() + 5000
        while (!openOnce(0x02)) {
            if (clock() >= end) {
                if (openOnce(0x03)) return
                throw IronKeyException("session open (20 E3 20 00 02)")
            }
            sleeper(250)
        }
    }

    private fun commitOnce(retry: Int): Boolean {
        val c = cmd(cdb(OP, CLS_SESS, 0x20, 0x03, u8(sess[0]), u8(sess[1]), retry), Dir.NONE, null, 0)
        if (!c.ok) return false
        encOn = true
        ctr.resetPosition()
        return true
    }

    /** fcn.08058fc0: 20 E3 20 03 s0 s1 retry -> encryption on. */
    fun sessionCommit() {
        val end = clock() + 5000
        while (!commitOnce(0)) {
            if (clock() >= end) {
                if (commitOnce(1)) return
                throw IronKeyException("session commit (20 E3 20 03)")
            }
            sleeper(250)
        }
    }

    /** fcn.08053db8: 20 E0 0A, FROM 31; r[2]==0, mode = r[4]<<8 | r[5]. */
    fun info(): Int {
        val r = ByteArray(31)
        val c = cmd(cdb(OP, CLS_BASE, 0x0A), Dir.FROM_DEVICE, r, r.size)
        if (!c.ok || c.got <= 13 || r[2].toInt() != 0) throw IronKeyException("device info (20 E0 0A)")
        return (u8(r[4]) shl 8) or u8(r[5])
    }

    /**
     * fcn.08055a5d: 20 E0 02 n (n<=60), FROM min(64, rem+4); payload =
     * reply+4, count = transferred-4; stop on 0. Terminator 20 E0 02 00, FROM 4.
     */
    fun chunkedRead(want: Int): ByteArray? {
        val out = ByteArray(want)
        val r = ByteArray(200)
        var total = 0
        var rem = want
        while (rem > 0) {
            val n = minOf(rem, 60)
            val xfer = if (rem > 64) 64 else rem + 4
            val c = cmd(cdb(OP, CLS_BASE, 0x02, n), Dir.FROM_DEVICE, r, xfer)
            if (!c.ok) return null
            if (c.got < 4 || c.got - 4 == 0) break
            val got = minOf(c.got - 4, rem)
            r.copyInto(out, total, 4, 4 + got)
            total += got
            rem -= got
        }
        if (!cmd(cdb(OP, CLS_BASE, 0x02, 0x00), Dir.FROM_DEVICE, r, 4).ok) return null
        return out.copyOf(total)
    }

    /**
     * fcn.08055d9b: 20 E1 d0..d7 while >8 left; then 20 E2 n d.. (n<=7);
     * terminator 20 E2 00. Each with a 4-byte FROM data phase.
     */
    fun bulkWrite(p: ByteArray): Boolean {
        val r = ByteArray(4)
        var off = 0
        var len = p.size
        val c = ByteArray(10)
        c[0] = OP.toByte()
        while (len > 8) {
            c[1] = CLS_BULK8.toByte()
            p.copyInto(c, 2, off, off + 8)
            if (!cmd(c, Dir.FROM_DEVICE, r, 4).ok) return false
            off += 8
            len -= 8
        }
        while (len > 0) {
            val n = if (len > 6) 7 else len
            c.fill(0, 2, 10)
            c[1] = CLS_BULKN.toByte()
            c[2] = n.toByte()
            p.copyInto(c, 3, off, off + n)
            if (!cmd(c, Dir.FROM_DEVICE, r, 4).ok) return false
            off += n
            len -= n
        }
        c.fill(0, 2, 10)
        c[1] = CLS_BULKN.toByte()
        return cmd(c, Dir.FROM_DEVICE, r, 4).ok
    }

    private fun query2(op: Int, what: String): Boolean {
        val r = ByteArray(2)
        if (!cmd(cdb(OP, CLS_BASE, op, 0x00), Dir.FROM_DEVICE, r, 2).ok) throw IronKeyException(what)
        return r[0].toInt() != 0
    }

    /** fcn.0805471f: 20 E0 25 00, FROM 2. */
    fun initialized(): Boolean = query2(0x25, "initialized query (20 E0 25)")

    /** fcn.080529ef: 20 E0 2D, FROM 2. */
    fun unlocked(): Boolean = query2(0x2D, "lock state query (20 E0 2D)")

    /** fcn.08050ab2: 20 E0 30, FROM 4, left = r[3]<<8 | r[2] (0xFF: unknown); null on failure. */
    fun attempts(): Int? {
        val r = ByteArray(4)
        if (!cmd(cdb(OP, CLS_BASE, 0x30), Dir.FROM_DEVICE, r, 4).ok) return null
        return (u8(r[3]) shl 8) or u8(r[2])
    }

    /** fcn.08054b74(h, 8, .., 1): 20 E0 0D 08 01, FROM 8, exactly 8. */
    fun nonce(): ByteArray {
        val r = ByteArray(8)
        val c = cmd(cdb(OP, CLS_BASE, 0x0D, 0x08, 0x01), Dir.FROM_DEVICE, r, 8)
        if (!c.ok || c.got != 8) throw IronKeyException("nonce (20 E0 0D 08 01)")
        return r
    }

    /**
     * fcn.0805aa9a, user id 0x0010:
     *  chunked: 20 E0 0F 06 01 00 10 fh fl FD|FE + <=64 bytes TO (FE = last)
     *  single : 20 E0 0F 06 01 00 10 fh fl FE ro  + 256 bytes TO (14-byte CDB)
     */
    fun unlockSend(ct: ByteArray, flags: Int): Boolean {
        val c = ByteArray(14)
        c[0] = OP.toByte()
        c[1] = CLS_BASE.toByte()
        c[2] = 0x0F
        c[3] = 0x06
        c[4] = 0x01
        c[5] = 0x00
        c[6] = 0x10
        c[7] = (flags ushr 8).toByte()
        c[8] = flags.toByte()
        if (!isUnlockChunked(fw)) {
            c[9] = 0xFE.toByte()
            if (((flags + 7) and 0xFFFF) <= 1) c[10] = 1
            if (flags == 0xFFF9) {
                c[7] = 0xFF.toByte()
                c[8] = 0xFB.toByte()
            }
            return cmd(c, Dir.TO_DEVICE, ct, ct.size).ok
        }
        var off = 0
        while (off < ct.size) {
            val n = minOf(ct.size - off, 64)
            c[9] = if (ct.size - off > 64) 0xFD.toByte() else 0xFE.toByte()
            val chunk = ct.copyOfRange(off, off + n)
            val ok = cmd(c.copyOf(10), Dir.TO_DEVICE, chunk, n).ok
            chunk.fill(0)
            if (!ok) return false
            off += n
        }
        return true
    }

    companion object {
        const val OP = 0x20
        const val OP_WIRE = 0x21
        const val CLS_BASE = 0xE0
        const val CLS_BULK8 = 0xE1
        const val CLS_BULKN = 0xE2
        const val CLS_SESS = 0xE3
        const val CLS_MAX = 0xEF
        const val CDB_MAX = 14
        const val TIMEOUT_MS = 20_000

        /** fw > 0x113: 64-byte random key refresh ("v2"). */
        const val FW_REFRESH_V2_MIN = 0x114

        const val FLAGS_NORMAL = 0x0000
        const val FLAGS_READONLY = 0xFFFA

        internal val BOOTSTRAP_KEY = ByteArray(16) { it.toByte() }

        /** Vendor data-phase exemption (0x805bf97..0x805bfc0, old protocol). */
        fun isExempt(op: Int) = op == 0x26 || op == 0x14 || op == 0x2B

        /** fcn.08055144 / fcn.0805516f: which unlock-send layout this fw takes. */
        fun isUnlockChunked(fw: Int): Boolean =
            (fw in 0x100..0x113) || (fw in 0x114..0x131) || fw <= 0x0F

        internal fun cdb(vararg b: Int) = ByteArray(b.size) { b[it].toByte() }
    }
}

class IronKeyException(val step: String, message: String = "$step failed") : Exception(message)
