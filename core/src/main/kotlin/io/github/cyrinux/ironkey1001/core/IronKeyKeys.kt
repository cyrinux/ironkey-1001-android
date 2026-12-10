package io.github.cyrinux.ironkey1001.core

import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.CodingErrorAction
import java.security.MessageDigest

/** The two 4096-bit CA keys in the vendor binary's .data (0x80ff620, 0x80ff960), tried in order. */
object IronKeyCa {
    private const val CA1 = """-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAxzm+cM3Ama/MxqM6oKuL
GMGSro7+xCnwgrCTxrlqdAgfQqT45eTE9QWcxAYmsDJmNkCDI/Ao3pzb2qB8vtKi
Qsb+cegt0GuBuEF5vDbc1JHMBxSBFQyqppoY65m6RJSU2VJu0P13e6qq5AeMt4k/
FkiyDzdeJ60hd2PySU8gVVsMpUgiZAeXvvf8Ce401QOsNBuSCmM7WcVIOU5mg9EF
M9bqRmXRywLXaZG3HE/oQYCTGv3ygbYBAg5SpePAorngounc2jOUGYIt348oxSjt
hNJOe2UYJbRFk2qZysaTZsz2VnRHPwae9xQ3jsv/lq/xCZqevn+LyFcKbvxWzg+9
xO3FRjsHz0kKsNjl9D0x5SBh0hMyLcQr1iWPTzmI/fg/s3oDgZ/T8znvO137Cr7c
PJh3IXfTFpaIAFsYibwM72bALzmfPWxgnErmqEFdrFwL7cIvXfLjahpe1f3eC5Oi
GdZmpzXIw/4WveW0d+6eG9yY9epf9IVXKIUACXI8wn749qmpuqAgtNXwDOPFcxUP
NMB8bWXR1RMwqTLZNuT+fdgerhIrZWF33DCFq5SMf810MJq2HQDEM3KjK1mi9GGp
L1hiQG+zTSUmufoqUO6muqlni/5QjvdNIH9Tk5KnYUHa766kt8i0uiZV/rkkhF41
CasWG8KcFrQ42eKWuoPIM+0CAwEAAQ==
-----END PUBLIC KEY-----"""

    private const val CA2 = """-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAykAJFU9VhBBFJy+rrt6i
wjhqp0riJP4Fpr8TxVaH63gBMjcOj6Ey8ImVrQQwq7J3Ce4H4GXuI6llv9lJ1cgo
F1/9WZi3++ptfVjYyfxQnz31zICAi/zt+LK+6deNCm4hLe+UwwIUeT8ScSy2/hdO
Nhas1rapoff2p2mi8ZvH/dWe501mJD9phZLpiTDl7vhxIL54zee4xK/6pKaKpcCo
xmQmy3+HdVDX4HgE50kdz9GQCtWUv/0dZx9HaIbZBfrxyYwvymVbRJCNX8UovNBM
RgEm0cqlxWNzfbsAijspsivwRRJjt7D0s33QumKoJOAq1BFcZDohLr34tmbKjo2t
Zkp2o9zXmbdJMvFuG3k7tiESV2Glv1roMMrhb2YeHy2iShNy5Ss+QW+GIpbVKM8e
K2WpwMu05e5R6UzjOhp9+o2HwB6kyqbzP4n70Cq65OHMXCHO3dPN392lZb4eozw3
TjeOhSpDEsjAlM26XuTpS7ct3oiqbr06vU3pWjjBHkrHeX1eooeXsy34MwyinHjJ
6SspSfrAtQ8LxW6pt9VpCw4v2uI0eJ5smr1NPQ5oDS6p3vt+S87w0HAV0RJfnduj
Eyk3n0+/dfTfH8DHI4uwysdd/2dDHsVmmiTaRx7sLubNUiZsZIvvxA0jkhY0uOVK
0XpVIexq/jyfkyDtJzDj778CAwEAAQ==
-----END PUBLIC KEY-----"""

    val keys: List<RsaPublic> by lazy { listOf(RsaPublic.fromPem(CA1), RsaPublic.fromPem(CA2)) }
}

/** Device key from a TLV block: type 2 = e, type 1 = n (fcn.0805276c / fcn.080527e0). */
internal fun pubFromTlv(buf: ByteArray, off: Int, len: Int): RsaPublic? {
    val e = Tlv.find(buf, off, len, 2) ?: return null
    val n = Tlv.find(buf, off, len, 1) ?: return null
    if (n.isEmpty() || e.isEmpty()) return null
    return RsaPublic.fromBytes(n, e)
}

/** fcn.08053b12(h, 6, 1): 20 E0 0B 06 01, FROM 4 (r[2]==0), then chunked 270 B. */
fun IronKey.readUnlockPub(): RsaPublic {
    val step = "unlock key read (20 E0 0B 06 01)"
    val r = ByteArray(4)
    if (!cmd(IronKey.cdb(IronKey.OP, IronKey.CLS_BASE, 0x0B, 0x06, 0x01), Dir.FROM_DEVICE, r, 4).ok ||
        r[2].toInt() != 0
    ) throw IronKeyException(step)
    val raw = chunkedRead(270)
    if (raw == null || raw.isEmpty()) throw IronKeyException(step)
    return pubFromTlv(raw, 0, raw.size) ?: throw IronKeyException(step, "$step: malformed key")
}

/**
 * fcn.08056216 + fcn.08056308: 20 E0 2A (FROM 4) + chunked read of 512 B,
 * CA-verify; if word0 != 0, TLV at +14 with len word at +4. Else fall back to
 * the 0x0B key read.
 */
fun IronKey.readBlobPub(): RsaPublic {
    val step = "device key blob (20 E0 2A)"
    val r = ByteArray(4)
    if (!cmd(IronKey.cdb(IronKey.OP, IronKey.CLS_BASE, 0x2A), Dir.FROM_DEVICE, r, 4).ok) {
        throw IronKeyException(step)
    }
    val blob = chunkedRead(512)
    if (blob == null || blob.size != 512) throw IronKeyException(step)
    val raw = caKeys.firstNotNullOfOrNull { it.recoverPkcs1Type1(blob) }
        ?: throw IronKeyException(step, "device key blob failed CA verification")
    if ((u8(raw[0]) or (u8(raw[1]) shl 8)) == 0) return readUnlockPub()
    if (raw.size < 14) throw IronKeyException(step)
    val tl = minOf(u8(raw[4]) or (u8(raw[5]) shl 8), raw.size - 14)
    return pubFromTlv(raw, 14, tl) ?: throw IronKeyException(step, "$step: malformed key")
}

/** fcn.0805389e / fcn.0805acbf: RSA-2048 PKCS#1 v1.5 public encrypt. */
internal fun IronKey.rsaEncrypt(pub: RsaPublic, msg: ByteArray): ByteArray {
    if (pub.size != 256) throw IronKeyException("RSA encrypt", "device key is not RSA-2048")
    return pub.encryptPkcs1(msg, random)
}

/** fcn.08059939 tail: AES-128 key = m[0..15], counter = m[16..21] || 0^10. */
internal fun IronKey.installKey(material: ByteArray) {
    ctr.setKey(material.copyOfRange(0, 16))
    val c = ByteArray(16)
    material.copyInto(c, 0, 16, 22)
    ctr.setCounter(c)
    ctr.resetPosition()
}

private fun IronKey.refreshCdb(mode: Int, dir: Dir, d: ByteArray?, len: Int): Boolean =
    cmd(IronKey.cdb(IronKey.OP, IronKey.CLS_BASE, 0x2E, 0x00, mode, 0x00, u8(sess[0])), dir, d, len).ok

/** fcn.080592f6, fw <= 0x113: SHA-256(r1 || r2 || r3), r3 sent RSA'd. */
private fun IronKey.refreshV1(pub: RsaPublic): ByteArray? {
    val r = ByteArray(96)
    random.nextBytes(r)
    r.fill(0, 32, 64)
    val r1 = r.copyOfRange(0, 32)
    val r2 = ByteArray(32)
    val ok = refreshCdb(0, Dir.TO_DEVICE, r1, 32) &&
        refreshCdb(1, Dir.FROM_DEVICE, r2, 32) &&
        run {
            r2.copyInto(r, 32)
            val ct = rsaEncrypt(pub, r.copyOfRange(64, 96))
            refreshCdb(2, Dir.NONE, null, 0) && bulkWrite(ct)
        }
    val mat = if (ok) MessageDigest.getInstance("SHA-256").digest(r) else null
    r.fill(0)
    r1.fill(0)
    r2.fill(0)
    return mat
}

/** fcn.080592f6, fw > 0x113: 64 random bytes sent RSA'd, use the first 32. */
private fun IronKey.refreshV2(pub: RsaPublic): ByteArray? {
    val r = ByteArray(64)
    random.nextBytes(r)
    val ct = rsaEncrypt(pub, r)
    val mat = if (refreshCdb(3, Dir.NONE, null, 0) && bulkWrite(ct)) r.copyOf(32) else null
    r.fill(0)
    return mat
}

fun IronKey.keyRefresh() {
    val pub = readBlobPub()
    val mat = (if (fw >= IronKey.FW_REFRESH_V2_MIN) refreshV2(pub) else refreshV1(pub))
        ?: throw IronKeyException("key refresh (20 E0 2E)", "key refresh rejected")
    installKey(mat)
    mat.fill(0)
}

/** UTF-8 bytes of the password without going through a String (vendor: iconv WCHAR_T -> UTF-8). */
fun passwordUtf8(pw: CharArray): ByteArray {
    val enc = Charsets.UTF_8.newEncoder()
        .onMalformedInput(CodingErrorAction.REPORT)
        .onUnmappableCharacter(CodingErrorAction.REPORT)
    val bb: ByteBuffer = enc.encode(CharBuffer.wrap(pw))
    val out = ByteArray(bb.remaining())
    bb.get(out)
    if (bb.hasArray()) bb.array().fill(0)
    return out
}

/** fcn.0805acbf: RSA(SHA-256(pw[0 .. len & 0xFF]) || nonce8). */
fun IronKey.passwordCiphertext(pub: RsaPublic, pwUtf8: ByteArray, nonce: ByteArray): ByteArray {
    val md = MessageDigest.getInstance("SHA-256")
    md.update(pwUtf8, 0, pwUtf8.size and 0xFF)
    val plain = md.digest() + nonce
    val ct = rsaEncrypt(pub, plain)
    plain.fill(0)
    return ct
}
