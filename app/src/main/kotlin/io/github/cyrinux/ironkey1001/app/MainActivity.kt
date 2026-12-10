package io.github.cyrinux.ironkey1001.app

import android.app.Activity
import android.app.AlertDialog
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.storage.StorageManager
import android.text.InputType
import android.view.View
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.ScrollView
import android.widget.TextView
import androidx.core.content.ContextCompat
import androidx.documentfile.provider.DocumentFile
import io.github.cyrinux.ironkey1001.core.BotTransport
import io.github.cyrinux.ironkey1001.core.FatVolume
import io.github.cyrinux.ironkey1001.core.IronKey
import io.github.cyrinux.ironkey1001.core.IronKeyStatus
import io.github.cyrinux.ironkey1001.core.ScsiBlockDevice
import io.github.cyrinux.ironkey1001.core.UnlockResult
import io.github.cyrinux.ironkey1001.core.passwordUtf8
import io.github.cyrinux.ironkey1001.core.runStatus
import io.github.cyrinux.ironkey1001.core.runUnlock
import java.util.concurrent.Executors

class MainActivity : Activity() {
    private lateinit var usb: UsbManager
    private val worker = Executors.newSingleThreadExecutor()
    private val ui = Handler(Looper.getMainLooper())

    // Touched only on the worker thread.
    private var msc: UsbMsc? = null
    private var volume: FatVolume? = null

    // Touched only on the UI thread.
    private var lockedOut = false
    private var pendingAction: (() -> Unit)? = null
    private val path = ArrayList<FatVolume.Entry>()
    private var entries: List<FatVolume.Entry> = emptyList()
    private var pendingFile: FatVolume.Entry? = null

    private lateinit var logView: TextView
    private lateinit var logScroll: ScrollView
    private lateinit var pwField: EditText
    private lateinit var readOnly: CheckBox
    private lateinit var verbose: CheckBox
    private lateinit var buttons: List<Button>
    private lateinit var browser: LinearLayout
    private lateinit var pathText: TextView
    private lateinit var listView: ListView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        usb = getSystemService(Context.USB_SERVICE) as UsbManager
        buildUi()
        val f = IntentFilter().apply {
            addAction(ACTION_PERMISSION)
            addAction(UsbManager.ACTION_USB_DEVICE_DETACHED)
        }
        ContextCompat.registerReceiver(this, receiver, f, ContextCompat.RECEIVER_NOT_EXPORTED)
        log("IronKey 1001 unlocker. Supported: original IronKey Basic/Personal, USB 1953:1001.")
        log("Start with \"Status\": it never sends the password.")
        handleIntent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIntent(intent)
    }

    override fun onDestroy() {
        unregisterReceiver(receiver)
        worker.execute { closeSession() }
        worker.shutdown()
        super.onDestroy()
    }

    private fun handleIntent(i: Intent?) {
        if (i?.action == UsbManager.ACTION_USB_DEVICE_ATTACHED) log("IronKey plugged in.")
    }

    // ── UI ───────────────────────────────────────────────────────────

    private fun buildUi() {
        val pad = (12 * resources.displayMetrics.density).toInt()
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad, pad, pad)
        }
        val statusBtn = button("Status (no password)") { withDevice(::doStatus) }
        pwField = EditText(this).apply {
            hint = "IronKey password"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD or
                InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
        }
        readOnly = CheckBox(this).apply { text = "Unlock read-only (recommended)"; isChecked = true }
        verbose = CheckBox(this).apply { text = "Trace every command"; isChecked = false }
        val unlockBtn = button("Unlock") { confirmUnlock() }
        val releaseBtn = button("Release to Android") { releaseToAndroid() }
        root.addView(statusBtn)
        root.addView(pwField)
        root.addView(readOnly)
        root.addView(verbose)
        root.addView(row(unlockBtn, releaseBtn))

        browser = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; visibility = View.GONE }
        pathText = TextView(this)
        val upBtn = button("Up") { if (path.isNotEmpty()) { path.removeAt(path.size - 1); showDir() } }
        val exportBtn = button("Export this folder…") {
            startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT_TREE), REQ_TREE)
        }
        listView = ListView(this).apply {
            setOnItemClickListener { _, _, pos, _ -> onEntry(entries[pos]) }
        }
        browser.addView(pathText)
        browser.addView(row(upBtn, exportBtn))
        browser.addView(listView, LinearLayout.LayoutParams(MATCH_PARENT, 0, 1f))
        root.addView(browser, LinearLayout.LayoutParams(MATCH_PARENT, 0, 2f))

        logView = TextView(this).apply { setTextIsSelectable(true); typeface = android.graphics.Typeface.MONOSPACE }
        logScroll = ScrollView(this).apply { addView(logView) }
        root.addView(logScroll, LinearLayout.LayoutParams(MATCH_PARENT, 0, 1f))
        buttons = listOf(statusBtn, unlockBtn, releaseBtn, upBtn, exportBtn)
        setContentView(root)
    }

    private fun button(text: String, onClick: () -> Unit) = Button(this).apply {
        this.text = text
        setOnClickListener { onClick() }
    }

    private fun row(vararg v: View) = LinearLayout(this).apply {
        v.forEach { addView(it, LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f)) }
    }

    private fun log(s: String) {
        if (Looper.myLooper() != Looper.getMainLooper()) {
            ui.post { log(s) }
            return
        }
        logView.append(s + "\n")
        logScroll.post { logScroll.fullScroll(View.FOCUS_DOWN) }
    }

    private fun busy(b: Boolean) = ui.post { buttons.forEach { it.isEnabled = !b } }

    /** Runs [block] on the USB worker thread with the buttons disabled. */
    private fun background(block: () -> Unit) {
        busy(true)
        worker.execute {
            try {
                block()
            } catch (e: Exception) {
                log("Error: ${e.message ?: e.javaClass.simpleName}")
                closeSession()
            } finally {
                busy(false)
            }
        }
    }

    // ── USB access ───────────────────────────────────────────────────

    private val receiver = object : BroadcastReceiver() {
        override fun onReceive(c: Context, i: Intent) {
            val dev = usbDevice(i)
            when (i.action) {
                ACTION_PERMISSION -> {
                    val action = pendingAction
                    pendingAction = null
                    if (i.getBooleanExtra(UsbManager.EXTRA_PERMISSION_GRANTED, false)) action?.invoke()
                    else log("USB permission denied.")
                }
                UsbManager.ACTION_USB_DEVICE_DETACHED -> if (dev != null && UsbMsc.isIronKey(dev)) {
                    worker.execute { closeSession() }
                    lockedOut = false
                    path.clear()
                    browser.visibility = View.GONE
                    log("IronKey unplugged: it is locked again.")
                }
            }
        }
    }

    private fun usbDevice(i: Intent): UsbDevice? =
        if (Build.VERSION.SDK_INT >= 33) {
            i.getParcelableExtra(UsbManager.EXTRA_DEVICE, UsbDevice::class.java)
        } else {
            @Suppress("DEPRECATION")
            i.getParcelableExtra(UsbManager.EXTRA_DEVICE)
        }

    private fun withDevice(action: () -> Unit) {
        val d = UsbMsc.find(usb)
        if (d == null) {
            log("No IronKey 1953:1001 found. Plug it in with a USB-OTG adapter.")
            return
        }
        if (usb.hasPermission(d)) {
            action()
            return
        }
        pendingAction = action
        val pi = PendingIntent.getBroadcast(
            this, 0, Intent(ACTION_PERMISSION).setPackage(packageName),
            PendingIntent.FLAG_MUTABLE,
        )
        usb.requestPermission(d, pi)
    }

    /** Worker thread only. */
    private fun session(): UsbMsc {
        msc?.let { return it }
        val d = UsbMsc.find(usb) ?: throw IllegalStateException("IronKey not connected")
        return UsbMsc.open(usb, d).also {
            msc = it
            log("USB interface claimed (max LUN ${it.maxLun}).")
        }
    }

    /** Worker thread only. */
    private fun closeSession() {
        volume = null
        try {
            msc?.close()
        } catch (e: Exception) {
            // already gone
        }
        msc = null
    }

    /** Worker thread only: the "Secure Drive" unit, refusing anything but the 1.xx protocol. */
    private fun secureDrive(): Pair<BotTransport, IronKey> {
        val (t, inq) = session().secureDrive()
        log("LUN ${t.lun}: ${inq.vendor} ${inq.product}, firmware rev ${inq.revision}")
        if (!inq.isOldProtocol) {
            throw IllegalStateException("firmware rev ${inq.revision} uses the newer (S200) protocol: not supported")
        }
        val k = IronKey(t, log = if (verbose.isChecked) ::log else null)
        return t to k
    }

    // ── actions ──────────────────────────────────────────────────────

    private fun doStatus() = background {
        val (_, k) = secureDrive()
        printStatus(k.runStatus())
        log("Status OK: every pre-password step of the protocol worked.")
    }

    private fun printStatus(st: IronKeyStatus) {
        log("Firmware word   : 0x%04x (%s key refresh, %s unlock send)".format(st.fw, st.keyRefreshVariant, st.unlockSendLayout))
        log("Config word     : 0x%04x".format(st.config))
        log("Initialized     : ${if (st.initialized) "yes" else "NO"}")
        log("State           : ${if (st.unlocked) "unlocked" else "locked"}")
        log("Attempts left   : ${if (st.attemptsKnown) st.attempts.toString() else "unknown"}")
        if (st.unlockKeyBits > 0) log("Unlock key      : RSA-${st.unlockKeyBits}")
    }

    private fun confirmUnlock() {
        if (lockedOut) {
            log("The last password was rejected. Unplug and replug the IronKey before trying again.")
            return
        }
        val ed = pwField.text
        val chars = CharArray(ed.length)
        ed.getChars(0, ed.length, chars, 0)
        ed.clear()
        if (chars.isEmpty()) {
            log("Type the password first.")
            return
        }
        val ro = readOnly.isChecked
        AlertDialog.Builder(this)
            .setTitle("Send the password?")
            .setMessage(
                "A wrong password counts toward the IronKey's self-erase limit, " +
                    "and this drive may not report how many attempts are left.\n\n" +
                    "Unlock ${if (ro) "read-only" else "READ-WRITE"}?",
            )
            .setPositiveButton("Unlock") { _, _ -> withDevice { doUnlock(chars, ro) } }
            .setNegativeButton("Cancel") { _, _ -> chars.fill('\u0000') }
            .setOnCancelListener { chars.fill('\u0000') }
            .show()
    }

    private fun doUnlock(chars: CharArray, ro: Boolean) = background {
        val pw = try {
            passwordUtf8(chars)
        } finally {
            chars.fill('\u0000')
        }
        val (t, k) = secureDrive()
        val (st, r) = k.runUnlock(pw, ro)
        st?.let(::printStatus)
        when (r) {
            is UnlockResult.Success -> {
                log("Unlock successful${if (r.readOnly) " (read-only)" else ""}.")
                openVolume(t)
            }
            is UnlockResult.AlreadyUnlocked -> {
                log("This IronKey is already unlocked.")
                openVolume(t)
            }
            is UnlockResult.Refused -> log("Not unlocked: ${r.reason}.")
            is UnlockResult.Rejected -> {
                ui.post { lockedOut = true }
                log("Unlock REJECTED (sense %x/%02x/%02x).".format(r.senseKey, r.asc, r.ascq))
                r.attemptsLeft?.takeIf { it != 0xFF }?.let { log("Attempts remaining: $it") }
                log("Unplug and replug the IronKey before trying again. Check the password first.")
                closeSession()
            }
        }
    }

    /** Worker thread only. */
    private fun openVolume(t: BotTransport) {
        val dev = ScsiBlockDevice.open(t)
        val v = FatVolume.open(dev)
        volume = v
        log("Volume \"${v.label}\": FAT${v.type}, ${dev.blockCount * dev.blockSize / (1024 * 1024)} MiB")
        ui.post {
            path.clear()
            browser.visibility = View.VISIBLE
            showDir()
        }
    }

    private fun currentDir(v: FatVolume) = path.lastOrNull() ?: v.root

    private fun showDir() {
        val names = path.joinToString("/", prefix = "/") { it.name }
        worker.execute {
            val v = volume ?: return@execute
            val list = try {
                v.list(currentDir(v)).sortedWith(compareBy({ !it.isDirectory }, { it.name.lowercase() }))
            } catch (e: Exception) {
                log("Error: ${e.message}")
                return@execute
            }
            ui.post {
                entries = list
                pathText.text = names
                listView.adapter = ArrayAdapter(
                    this, android.R.layout.simple_list_item_1,
                    list.map { if (it.isDirectory) "[${it.name}]" else "${it.name}  (${it.size} B)" },
                )
            }
        }
    }

    private fun onEntry(e: FatVolume.Entry) {
        if (e.isDirectory) {
            path.add(e)
            showDir()
            return
        }
        pendingFile = e
        val i = Intent(Intent.ACTION_CREATE_DOCUMENT)
            .addCategory(Intent.CATEGORY_OPENABLE)
            .setType("application/octet-stream")
            .putExtra(Intent.EXTRA_TITLE, e.name)
        startActivityForResult(i, REQ_FILE)
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        val uri = data?.data
        if (resultCode != RESULT_OK || uri == null) return
        val dir = path.lastOrNull()
        val file = pendingFile
        background {
            val v = volume ?: throw IllegalStateException("the volume is not open any more")
            val ex = Exporter(contentResolver, v, ::log)
            when (requestCode) {
                REQ_FILE -> file?.let { ex.exportFile(it, uri) }
                REQ_TREE -> {
                    val tree = DocumentFile.fromTreeUri(this, uri) ?: throw IllegalStateException("bad folder")
                    ex.exportTree(dir ?: v.root, tree, includeSelf = dir != null)
                }
            }
            log("Export done: ${ex.files} file(s), ${ex.bytes} bytes.")
        }
    }

    /** Gives the device back to Android's own USB storage handling, then lists its volumes. */
    private fun releaseToAndroid() {
        background { closeSession() }
        browser.visibility = View.GONE
        log("USB interface released. Checking Android's storage volumes in 4 s…")
        ui.postDelayed({
            val sm = getSystemService(Context.STORAGE_SERVICE) as StorageManager
            sm.storageVolumes.forEach {
                log("  ${it.getDescription(this)}: ${it.state}${if (it.isRemovable) ", removable" else ""}")
            }
        }, 4000)
    }

    companion object {
        private const val ACTION_PERMISSION = "io.github.cyrinux.ironkey1001.USB_PERMISSION"
        private const val REQ_FILE = 1
        private const val REQ_TREE = 2
    }
}
