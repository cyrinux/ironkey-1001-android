# ironkey-1001-android

Android app that unlocks the **original IronKey Basic / Personal**
encrypted USB drives (the 2009–2011 models sold by IronKey Inc., before
Kingston and Imation) and lets you copy files off them. No root needed:
the phone talks to the drive directly over USB-OTG.

It is a port of [cyrinux/ironkey-1001](https://github.com/cyrinux/ironkey-1001),
the native Linux unlocker. That tool's protocol was recovered from the
vendor's 2010 Linux unlocker and tested on a real drive.

> **⚠️ Status: this app has not been tested on real hardware yet.** The
> protocol code is the same as the hardware-tested Linux tool, and it passes the
> same tests against a simulated drive, including over a simulated USB link.
> The USB link layer (Bulk-Only Transport on Android) and the file reader are
> new, and have only been checked against simulations and disk images.

## Supported drives

| | |
|---|---|
| USB ID | `1953:1001` (vendor "IronKey") |
| SCSI units | `IronKey CD-ROM` (LUN 0) + `IronKey Secure Drive` (LUN 1) |
| Firmware | rev `1.xx`; both key-refresh variants (fw word ≤ `0x113` and > `0x113`) and both password-send layouts are implemented |
| Tested on hardware | not yet with this app. The Linux tool was tested on fw word `0x0139`. |

**Not supported:**
- Kingston IronKey drives (USB vendor `0951`).
- IronKey S200 (`1953:0202`): the app refuses drives with firmware rev `2.x`.
- Enterprise login policy, initialising a drive and changing the password.
- Writing to the drive. The app only reads.

## ⚠️ Read this first

These drives **erase themselves for good after too many wrong passwords**
(10 on this generation). The tested drive reports its remaining attempts as
"unknown", so the app cannot always warn you before the last one.

- Always tap **Status** first. It runs the whole handshake but **never sends a
  password**.
- After a rejected password, the app locks the Unlock button until you unplug
  and replug the drive. Check the password before trying again.
- The app refuses to try when the drive says only 1 attempt is left.
- If your data matters, consider imaging the drive once with the vendor tool on
  an x86 PC first.

## Install

Download `ironkey-1001.apk` from the latest
[release](https://github.com/cyrinux/ironkey-1001-android/releases), check its
`.sha256`, and sideload it. You'll need to allow installing apps from your
browser or file manager.

Since v0.1.2, releases are signed with a stable release key. Its certificate
SHA-256 is:

```
34:11:E6:8F:67:98:E6:A1:31:7D:C8:51:C0:25:7D:47:F4:E4:C5:B0:1B:67:A5:5F:88:38:E3:F4:7B:7E:36:20
```

Check it with `apksigner verify --print-certs ironkey-1001.apk`. Versions
before v0.1.2 were signed with throwaway debug keys: uninstall them once
before installing v0.1.2 or later. Updates then install normally.

Requirements: Android 8.0+ and a phone with USB host (OTG) support, plus a
USB-OTG adapter or a USB-C-to-A adapter.

## Use

1. Plug the IronKey in through the OTG adapter. Android offers to open the app;
   accept and grant USB access.
2. Tap **Status (no password)**. You should see the firmware word, `Initialized
   : yes`, `State : locked` and `Status OK`. If you see an error instead, stop
   there.
3. Type the password, leave **Unlock read-only** ticked, and tap **Unlock**.
4. Browse the files. Tap a file to save it, or **Export this folder…** to copy a
   whole folder to a place you pick (phone storage, SD card, cloud folder…).
5. Unplug the drive when done. Losing power locks it again.

**Release to Android** hands the USB device back to Android and lists the
storage volumes Android then sees. Some phones may mount the unlocked drive
themselves this way.

## How it works

- `:core` is plain Kotlin with no Android dependencies, and has unit tests:
  - the vendor protocol: a 16-byte CDB `0x21 0xE0…`, an AES-CTR secure channel,
    RSA key refresh, and the password sent as RSA-2048(SHA-256(UTF-8
    password) ‖ nonce). See [PROTOCOL.md](PROTOCOL.md);
  - USB Mass Storage Bulk-Only Transport, with REQUEST SENSE after a failed
    command;
  - a read-only FAT12/16/32 reader with long file names.
- `:app` opens the drive with `UsbManager`, claims its mass-storage interface,
  and finds the "Secure Drive" unit with INQUIRY.

Build: `./gradlew :core:test :app:assembleRelease` (needs the Android SDK;
`:core:test` alone runs anywhere with a JDK 17+).

## Credits and licence

GPL-2.0-only. This is a port of
[cyrinux/ironkey-1001](https://github.com/cyrinux/ironkey-1001), which
builds on [meikster/ironkey-linux](https://github.com/meikster/ironkey-linux).
IronKey is a trademark of its owner. This project is not affiliated with
IronKey, Imation or Kingston.
