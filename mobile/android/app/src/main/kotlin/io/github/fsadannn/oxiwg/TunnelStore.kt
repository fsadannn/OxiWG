package io.github.fsadannn.oxiwg

import android.content.Context
import java.io.File

/** The one tunnel this test app has. In a folder only the app can read and no backup includes. */
class TunnelStore(context: Context) {
    private val conf = File(context.noBackupFilesDir, "tunnel.conf")
    private val label = File(context.noBackupFilesDir, "tunnel.name")

    val name: String? get() = if (conf.exists()) label.takeIf { it.exists() }?.readText() ?: "Tunnel" else null

    fun load(): String? = conf.takeIf { it.exists() }?.readText()

    /** Throws if [text] isn't a valid `.conf`; the current tunnel stays then. */
    fun save(name: String, text: String) {
        Engine.describe(text)
        conf.writeText(text)
        label.writeText(name)
    }
}
