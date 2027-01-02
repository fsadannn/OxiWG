package io.github.fsadannn.oxiwg

import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService

/** The button in Android's quick settings: connects the chosen tunnel, or disconnects. */
class ConnectTile : TileService() {
    override fun onStartListening() {
        visible = this
        update()
    }

    override fun onStopListening() {
        visible = null
    }

    override fun onClick() {
        when {
            // With the phone locked, only its owner can take the tunnel down.
            TunnelService.state != "disconnected" -> unlocked { TunnelService.disconnect(this, "the tile") }
            TunnelStore(this).selected == null || VpnService.prepare(this) != null -> unlocked(::openApp)
            else -> TunnelService.connect(this, "the tile")
        }
    }

    private fun unlocked(action: () -> Unit) = if (isLocked) unlockAndRun(action) else action()

    /** It says what is missing: a tunnel, or the permission to create a VPN. */
    @Suppress("DEPRECATION")
    private fun openApp() {
        val app = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startActivityAndCollapse(PendingIntent.getActivity(this, 0, app, PendingIntent.FLAG_IMMUTABLE))
        } else {
            startActivityAndCollapse(app)
        }
    }

    private fun update() {
        val tile = qsTile ?: return
        val state = TunnelService.state
        tile.state = if (state == "disconnected") Tile.STATE_INACTIVE else Tile.STATE_ACTIVE
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle =
                when (state) {
                    "disconnected" -> "Off"
                    "connecting" -> "Connecting"
                    "connected" -> TunnelService.tunnel
                    "reconnecting" -> "Reconnecting"
                    else -> "Not answering"
                }
        }
        tile.updateTile()
    }

    companion object {
        /** Only while the user has the quick settings open. */
        @Volatile private var visible: ConnectTile? = null

        fun refresh() {
            visible?.run { mainExecutor.execute(::update) }
        }
    }
}
