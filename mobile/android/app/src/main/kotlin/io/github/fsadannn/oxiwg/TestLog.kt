package io.github.fsadannn.oxiwg

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.BatteryManager
import android.os.Build
import android.os.Handler
import android.os.PowerManager
import android.telephony.TelephonyManager
import java.io.File
import kotlin.concurrent.thread

/**
 * The detailed log of the test builds: what the phone was doing around whatever happened to the
 * tunnel. Only while connected. The timer doesn't count time asleep, so it never wakes the
 * phone up.
 */
class TestLog(
    private val context: Context,
    private val handler: Handler,
    private val network: () -> Network?,
    private val pingTarget: String,
) {
    private val battery = context.getSystemService(BatteryManager::class.java)
    private val power = context.getSystemService(PowerManager::class.java)
    private val telephony = context.getSystemService(TelephonyManager::class.java)
    private val connectivity = context.getSystemService(ConnectivityManager::class.java)
    private val sample = Runnable { sample() }

    private val changes =
        object : BroadcastReceiver() {
            override fun onReceive(
                context: Context,
                intent: Intent,
            ) {
                Engine.log("${intent.action?.substringAfterLast('.')} ${phone()}")
            }
        }

    fun start() {
        Engine.log("connected; ${Measurement.phone()}; ${phone()}")
        val filter =
            IntentFilter().apply {
                addAction(Intent.ACTION_SCREEN_ON)
                addAction(Intent.ACTION_SCREEN_OFF)
                addAction(Intent.ACTION_POWER_CONNECTED)
                addAction(Intent.ACTION_POWER_DISCONNECTED)
                addAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED)
                addAction(PowerManager.ACTION_POWER_SAVE_MODE_CHANGED)
            }
        // Only the system sends these.
        context.registerReceiver(changes, filter, null, handler)
        sample()
        thread(name = "ping-test") { pingBySize() }
    }

    fun stop() {
        handler.removeCallbacks(sample)
        context.unregisterReceiver(changes)
        Engine.log("disconnecting; ${phone()}")
    }

    /**
     * Pings through the tunnel with small and full packets, alone and three at once: tells packets
     * lost for their size from packets lost for coming in a batch. Once per connection.
     */
    private fun pingBySize() {
        try {
            Thread.sleep(PING_DELAY_MS)
            for ((size, burst) in listOf(56 to 1, 1000 to 1, FULL_PING to 1, FULL_PING to 3)) {
                val ping =
                    ProcessBuilder("ping", "-n", "-c", "6", "-i", "0.3", "-W", "2", "-l", "$burst", "-s", "$size", pingTarget)
                        .redirectErrorStream(true)
                        .start()
                val said = ping.inputStream.bufferedReader().readLines().filter { it.isNotBlank() }
                ping.waitFor()
                Engine.log("ping $pingTarget bytes=$size burst=$burst: ${said.takeLast(2).joinToString("; ")}")
            }
        } catch (e: Exception) {
            Engine.log("ping test failed: $e")
        }
    }

    private fun sample() {
        Engine.log("sample ${Engine.status()} signal=${signal()} current=${current()}uA")
        handler.postDelayed(sample, SAMPLE_MS)
    }

    /** In dBm; `level` is the bars Android shows, 0 to 4. */
    private fun signal(): String {
        val network = network() ?: return "no network"
        val capabilities = connectivity.getNetworkCapabilities(network) ?: return "unknown"
        if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
            val dbm = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) capabilities.signalStrength else null
            return "wifi/$dbm"
        }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) return "mobile"
        val strength = telephony.signalStrength ?: return "mobile/unknown"
        val dbm = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) strength.cellSignalStrengths.map { it.dbm } else null
        return "mobile/$dbm/level=${strength.level}"
    }

    private fun current() = battery.getIntProperty(BatteryManager.BATTERY_PROPERTY_CURRENT_NOW)

    private fun phone() =
        "battery=${battery.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY)}% " +
            "charge=${battery.getLongProperty(BatteryManager.BATTERY_PROPERTY_CHARGE_COUNTER)}uAh " +
            "charging=${battery.isCharging} screen=${power.isInteractive} idle=${power.isDeviceIdleMode} " +
            "saver=${power.isPowerSaveMode} unrestricted=${power.isIgnoringBatteryOptimizations(context.packageName)}"

    companion object {
        private const val SAMPLE_MS = 10_000L
        private const val PING_DELAY_MS = 5_000L

        /** With its headers, 1280 bytes: a full packet at the default MTU. */
        private const val FULL_PING = 1252

        fun open(context: Context) = Engine.initLogging(File(context.noBackupFilesDir, "app.log").path)
    }
}
