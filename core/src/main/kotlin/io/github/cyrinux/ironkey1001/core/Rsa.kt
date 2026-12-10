package io.github.cyrinux.ironkey1001.core

import java.math.BigInteger
import java.security.KeyFactory
import java.security.SecureRandom
import java.security.interfaces.RSAPublicKey
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

/**
 * RSA public key with the two PKCS#1 v1.5 operations the protocol uses,
 * done with BigInteger so they behave the same on the JVM and on Android
 * (public-key "decrypt" of a type-1 block is not portable through JCA).
 */
class RsaPublic(val n: BigInteger, val e: BigInteger) {
    val size: Int = (n.bitLength() + 7) / 8

    /** RSA_public_encrypt(..., RSA_PKCS1_PADDING): type-2 padding. */
    fun encryptPkcs1(msg: ByteArray, rnd: SecureRandom = SecureRandom()): ByteArray {
        require(msg.size <= size - 11) { "message too long for RSA-${size * 8}" }
        val em = ByteArray(size)
        em[1] = 0x02
        val psEnd = size - msg.size - 1
        for (i in 2 until psEnd) {
            var b: Int
            do { b = rnd.nextInt(256) } while (b == 0)
            em[i] = b.toByte()
        }
        em[psEnd] = 0
        msg.copyInto(em, psEnd + 1)
        val out = toFixed(BigInteger(1, em).modPow(e, n), size)
        em.fill(0)
        return out
    }

    /** RSA_public_decrypt(..., RSA_PKCS1_PADDING): recover a type-1 block, or null. */
    fun recoverPkcs1Type1(sig: ByteArray): ByteArray? {
        if (sig.size != size) return null
        val c = BigInteger(1, sig)
        if (c >= n) return null
        val em = toFixed(c.modPow(e, n), size)
        if (em[0].toInt() != 0 || em[1].toInt() != 1) return null
        var i = 2
        while (i < em.size && em[i] == 0xFF.toByte()) i++
        if (i - 2 < 8 || i >= em.size || em[i].toInt() != 0) return null
        return em.copyOfRange(i + 1, em.size)
    }

    companion object {
        fun fromBytes(n: ByteArray, e: ByteArray) = RsaPublic(BigInteger(1, n), BigInteger(1, e))

        /** SubjectPublicKeyInfo PEM ("BEGIN PUBLIC KEY"). */
        fun fromPem(pem: String): RsaPublic {
            val b64 = pem.lineSequence().filter { !it.startsWith("-----") }.joinToString("")
            val key = KeyFactory.getInstance("RSA")
                .generatePublic(X509EncodedKeySpec(Base64.getMimeDecoder().decode(b64))) as RSAPublicKey
            return RsaPublic(key.modulus, key.publicExponent)
        }

        fun toFixed(v: BigInteger, size: Int): ByteArray {
            val raw = v.toByteArray()
            if (raw.size == size) return raw
            val out = ByteArray(size)
            if (raw.size > size) {
                raw.copyInto(out, 0, raw.size - size, raw.size)
            } else {
                raw.copyInto(out, size - raw.size)
            }
            return out
        }
    }
}
