package io.github.cyrinux.ironkey1001.core

/** What the handshake and the state queries found (like `ironkey1001 --status`). */
data class IronKeyStatus(
    val fw: Int,
    val config: Int,
    val infoMode: Int,
    val initialized: Boolean,
    val unlocked: Boolean,
    /** Remaining password attempts; null when the query failed, 0xFF = not reported. */
    val attempts: Int?,
    val unlockKeyBits: Int = 0,
) {
    val keyRefreshVariant: String get() = if (fw >= IronKey.FW_REFRESH_V2_MIN) "v2" else "v1"
    val unlockSendLayout: String get() = if (IronKey.isUnlockChunked(fw)) "chunked" else "single-CDB"
    val attemptsKnown: Boolean get() = attempts != null && attempts != 0xFF
}

sealed class UnlockResult {
    data class Success(val readOnly: Boolean) : UnlockResult()
    object AlreadyUnlocked : UnlockResult()

    /** The password was sent and refused. Unplug and replug before trying again. */
    data class Rejected(val senseKey: Int, val asc: Int, val ascq: Int, val attemptsLeft: Int?) : UnlockResult()

    /** The password was NOT sent. */
    data class Refused(val reason: String) : UnlockResult()
}

/**
 * Vendor order (main @ 0x804ef72..0x804f18b): fw version, config (no
 * session), session open, commit, info, key refresh unless info == 1.
 * No password is involved anywhere in here (ik_bringup).
 */
private fun IronKey.bringUp(): Triple<Int, Int, Int> {
    val fw = fwVersion()
    log?.invoke("ok: firmware version 0x%04x".format(fw))
    val config = config()
    log?.invoke("ok: config 0x%04x".format(config))
    if (config and 0x3F.inv() != 0) {
        throw IronKeyException("config query (20 E0 24 01)", "config 0x%04x not supported by the vendor client either".format(config))
    }
    sessionOpen()
    sessionCommit()
    log?.invoke("ok: session %02x %02x (secure channel up)".format(u8(sess[0]), u8(sess[1])))
    val mode = info()
    if (mode != 1) keyRefresh()
    log?.invoke("ok: info mode $mode (${if (mode == 1) "no refresh" else "key refreshed"})")
    return Triple(fw, config, mode)
}

private fun IronKey.readState(): IronKeyStatus {
    val (fw, config, mode) = bringUp()
    val initialized = initialized()
    val unlocked = unlocked()
    return IronKeyStatus(fw, config, mode, initialized, unlocked, attempts())
}

/** ik_run_status: every pre-password step; never sends a password. */
fun IronKey.runStatus(): IronKeyStatus {
    val st = readState()
    val pub = readUnlockPub()
    return st.copy(unlockKeyBits = pub.size * 8)
}

/**
 * ik_run_unlock: the password is only sent after the whole handshake and the
 * state queries succeeded; refuses on the last attempt before self-destruct.
 * [pwUtf8] is wiped before returning.
 */
fun IronKey.runUnlock(pwUtf8: ByteArray, readOnly: Boolean): Pair<IronKeyStatus?, UnlockResult> {
    try {
        if (pwUtf8.isEmpty() || pwUtf8.size > 255) {
            return null to UnlockResult.Refused("empty or over-long password (max 255 UTF-8 bytes)")
        }
        val st = try {
            readState()
        } catch (e: IronKeyException) {
            return null to UnlockResult.Refused("handshake failed at ${e.step}: password NOT sent")
        }
        if (st.unlocked) return st to UnlockResult.AlreadyUnlocked
        if (!st.initialized) return st to UnlockResult.Refused("this IronKey is not initialized")
        val a = st.attempts
        if (a != null && a in 0..1) return st to UnlockResult.Refused("final attempt before self-destruct")
        val flags = if (readOnly) IronKey.FLAGS_READONLY else IronKey.FLAGS_NORMAL
        val ct = try {
            passwordCiphertext(readUnlockPub(), pwUtf8, nonce())
        } catch (e: IronKeyException) {
            // Same failure path as the C tool, but nothing reached the drive yet.
            return st to UnlockResult.Refused("${e.step} failed: password NOT sent")
        }
        val sent = try {
            unlockSend(ct, flags)
        } catch (e: IronKeyException) {
            false
        } finally {
            ct.fill(0)
        }
        val yes = sent && try { unlocked() } catch (e: IronKeyException) { false }
        if (!yes) return st to UnlockResult.Rejected(senseKey, asc, ascq, attempts())
        return st to UnlockResult.Success(readOnly)
    } finally {
        pwUtf8.fill(0)
    }
}
