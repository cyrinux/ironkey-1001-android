package io.github.cyrinux.ironkey1001.app

import android.content.ContentResolver
import android.net.Uri
import androidx.documentfile.provider.DocumentFile
import io.github.cyrinux.ironkey1001.core.FatVolume
import java.io.IOException

/** Copies files and folders from the unlocked FAT volume through the Storage Access Framework. */
class Exporter(
    private val resolver: ContentResolver,
    private val volume: FatVolume,
    private val progress: (String) -> Unit,
) {
    var files = 0
        private set
    var bytes = 0L
        private set

    fun exportFile(entry: FatVolume.Entry, target: Uri) {
        val out = resolver.openOutputStream(target) ?: throw IOException("cannot write ${entry.name}")
        out.use { o -> volume.open(entry).use { bytes += it.copyTo(o) } }
        files++
    }

    /** Recreates [dir] (its contents, or the folder itself when [includeSelf]) under [tree]. */
    fun exportTree(dir: FatVolume.Entry, tree: DocumentFile, includeSelf: Boolean) {
        val dest = if (includeSelf && !dir.isRoot) {
            tree.createDirectory(dir.name) ?: throw IOException("cannot create folder ${dir.name}")
        } else {
            tree
        }
        for (e in volume.list(dir)) {
            if (e.isDirectory) {
                exportTree(e, dest, includeSelf = true)
            } else {
                val f = dest.createFile("application/octet-stream", e.name)
                    ?: throw IOException("cannot create ${e.name}")
                exportFile(e, f.uri)
                progress("copied ${e.name} (${e.size} B)")
            }
        }
    }
}
