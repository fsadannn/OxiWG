package io.github.fsadannn.oxiwg

import android.content.Context
import java.io.File

/**
 * The saved tunnels, one `name.conf` each, in a folder only the app can read and no backup
 * includes.
 */
class TunnelStore(context: Context) {
    private val dir = File(context.noBackupFilesDir, "tunnels")
    private val prefs = context.getSharedPreferences("tunnels", Context.MODE_PRIVATE)

    init {
        dir.mkdirs()
        adoptOnlyTunnel(context.noBackupFilesDir)
    }

    val names: List<String>
        get() =
            dir.list().orEmpty().filter { it.endsWith(SUFFIX) }.map { it.removeSuffix(SUFFIX) }
                .sortedWith(String.CASE_INSENSITIVE_ORDER)

    /** The one to connect to: what the user chose, or else the first one. */
    var selected: String?
        get() = prefs.getString(SELECTED, null)?.takeIf { file(it).exists() } ?: names.firstOrNull()
        set(name) {
            // Written now: Android can start the tunnel by itself right after this.
            prefs.edit().putString(SELECTED, name).commit()
        }

    fun load(name: String): String = file(name).readText()

    /** Throws if [text] isn't a valid `.conf`. */
    fun add(
        name: String,
        text: String,
    ) {
        checkName(name)
        Engine.describe(text)
        // Whole or not at all, also if the phone turns off halfway.
        val new = File(dir, ".new")
        new.outputStream().use {
            it.write(text.toByteArray())
            it.fd.sync()
        }
        check(new.renameTo(file(name))) { "Could not save the tunnel" }
    }

    fun rename(
        from: String,
        to: String,
    ) {
        checkName(to)
        val wasSelected = selected == from
        check(file(from).renameTo(file(to))) { "Could not rename the tunnel" }
        val last = lastConnected(from)
        prefs.edit().remove(LAST + from).apply { if (last != null) putLong(LAST + to, last) }.commit()
        if (wasSelected) selected = to
    }

    fun remove(name: String) {
        check(file(name).delete()) { "Could not remove the tunnel" }
        prefs.edit().remove(LAST + name).commit()
    }

    /** Milliseconds since 1970. */
    fun lastConnected(name: String): Long? = prefs.getLong(LAST + name, 0).takeIf { it > 0 }

    fun connectedNow(name: String) {
        if (file(name).exists()) prefs.edit().putLong(LAST + name, System.currentTimeMillis()).apply()
    }

    private fun file(name: String) = File(dir, name + SUFFIX)

    /** The name is a file's, so it can't leave the folder. `Model.nameProblem` says it sooner. */
    private fun checkName(name: String) {
        check(name.isNotBlank() && !name.startsWith(".") && name.none { it == '/' || it.isISOControl() }) {
            "That name can't be used"
        }
        check(name.length <= MAX_NAME) { "That name is too long" }
        check(!file(name).exists()) { "You already have a tunnel with this name" }
    }

    /** The first test builds had a single tunnel, in two files. */
    private fun adoptOnlyTunnel(old: File) {
        val conf = File(old, "tunnel.conf").takeIf { it.exists() } ?: return
        val label = File(old, "tunnel.name")
        val name = if (label.exists()) cleanName(label.readText()) else FALLBACK
        conf.renameTo(file(name))
        label.delete()
    }

    companion object {
        private const val SUFFIX = ".conf"
        private const val SELECTED = "selected"
        private const val LAST = "last:"
        private const val FALLBACK = "Tunnel"

        /** In UTF-16 units. The file system allows 255 bytes. */
        private const val MAX_NAME = 40

        /** The closest name to [text] that a tunnel can have. */
        fun cleanName(text: String): String =
            text.removeSuffix(SUFFIX).filterNot { it == '/' || it.isISOControl() }.trimStart('.', ' ')
                .take(MAX_NAME).trim().ifEmpty { FALLBACK }
    }
}
