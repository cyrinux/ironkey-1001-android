package io.github.cyrinux.ironkey1001.app

import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbEndpoint
import android.hardware.usb.UsbInterface
import android.hardware.usb.UsbManager
import io.github.cyrinux.ironkey1001.core.BotTransport
import io.github.cyrinux.ironkey1001.core.BulkPipe
import io.github.cyrinux.ironkey1001.core.Scsi
import java.io.IOException

/**
 * The IronKey's mass-storage interface, claimed from the kernel driver
 * (claimInterface(force = true)) and driven with Bulk-Only Transport.
 */
class UsbMsc private constructor(
    private val conn: UsbDeviceConnection,
    private val iface: UsbInterface,
    private val epIn: UsbEndpoint,
    private val epOut: UsbEndpoint,
) : BulkPipe {
    val maxLun: Int = readMaxLun()

    override fun bulkOut(buf: ByteArray, off: Int, len: Int, timeoutMs: Int): Int =
        conn.bulkTransfer(epOut, buf, off, len, timeoutMs)

    override fun bulkIn(buf: ByteArray, off: Int, len: Int, timeoutMs: Int): Int =
        conn.bulkTransfer(epIn, buf, off, len, timeoutMs)

    override fun clearHaltIn(): Boolean = clearHalt(epIn)

    override fun clearHaltOut(): Boolean = clearHalt(epOut)

    override fun resetRecovery(): Boolean {
        // Bulk-Only Mass Storage Reset (class, interface, request 0xFF).
        val r = conn.controlTransfer(0x21, 0xFF, 0, iface.id, null, 0, 2000)
        return r >= 0 && clearHalt(epIn) && clearHalt(epOut)
    }

    private fun clearHalt(ep: UsbEndpoint): Boolean =
        // CLEAR_FEATURE(ENDPOINT_HALT) on the endpoint.
        conn.controlTransfer(0x02, 0x01, 0, ep.address, null, 0, 2000) >= 0

    private fun readMaxLun(): Int {
        val b = ByteArray(1)
        val r = conn.controlTransfer(0xA1, 0xFE, 0, iface.id, b, 1, 2000)
        return if (r == 1) (b[0].toInt() and 0x0F) else 0
    }

    /** The "Secure Drive" logical unit (LUN 1 on the tested drive), found by INQUIRY. */
    fun secureDrive(): Pair<BotTransport, Scsi.Inquiry> {
        for (lun in 0..maxLun) {
            val t = BotTransport(this, lun)
            val inq = Scsi.inquiry(t) ?: continue
            if (inq.isSecureDrive) return t to inq
        }
        throw IOException("no IronKey \"Secure Drive\" unit found (LUNs 0..$maxLun)")
    }

    fun close() {
        try {
            conn.releaseInterface(iface)
        } finally {
            conn.close()
        }
    }

    companion object {
        const val VENDOR_ID = 0x1953
        const val PRODUCT_ID = 0x1001

        fun isIronKey(d: UsbDevice) = d.vendorId == VENDOR_ID && d.productId == PRODUCT_ID

        fun find(m: UsbManager): UsbDevice? = m.deviceList.values.firstOrNull(::isIronKey)

        fun open(m: UsbManager, d: UsbDevice): UsbMsc {
            val iface = (0 until d.interfaceCount).map(d::getInterface).let { all ->
                all.firstOrNull {
                    it.interfaceClass == UsbConstants.USB_CLASS_MASS_STORAGE &&
                        it.interfaceSubclass == 0x06 && it.interfaceProtocol == 0x50
                } ?: all.firstOrNull { it.interfaceClass == UsbConstants.USB_CLASS_MASS_STORAGE }
            } ?: throw IOException("no mass-storage interface on this device")
            val eps = (0 until iface.endpointCount).map(iface::getEndpoint)
                .filter { it.type == UsbConstants.USB_ENDPOINT_XFER_BULK }
            val epIn = eps.firstOrNull { it.direction == UsbConstants.USB_DIR_IN }
                ?: throw IOException("no bulk IN endpoint")
            val epOut = eps.firstOrNull { it.direction == UsbConstants.USB_DIR_OUT }
                ?: throw IOException("no bulk OUT endpoint")
            val conn = m.openDevice(d) ?: throw IOException("cannot open the USB device (permission?)")
            if (!conn.claimInterface(iface, true)) {
                conn.close()
                throw IOException("cannot claim the mass-storage interface")
            }
            return UsbMsc(conn, iface, epIn, epOut)
        }
    }
}
