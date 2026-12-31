package io.github.fsadannn.oxiwg

import android.content.Context
import android.os.BatteryManager
import android.os.Build
import android.os.PowerManager
import android.os.Process
import android.os.SystemClock
import org.json.JSONObject

/** What a connection cost: the reason this test app exists. Nothing leaves the phone. */
class Measurement(context: Context) {
    private val battery = context.getSystemService(BatteryManager::class.java)
    private val power = context.getSystemService(PowerManager::class.java)
    private val start = sample()
    private var end: Sample? = null
    private var traffic = JSONObject()

    private class Sample(
        val elapsedMs: Long,
        val awakeMs: Long,
        val cpuMs: Long,
        val percent: Int,
        val chargeUah: Long,
    )

    private fun sample() =
        Sample(
            SystemClock.elapsedRealtime(),
            SystemClock.uptimeMillis(),
            Process.getElapsedCpuTime(),
            battery.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY),
            battery.getLongProperty(BatteryManager.BATTERY_PROPERTY_CHARGE_COUNTER),
        )

    fun finish(lastStatus: String?) {
        lastStatus?.let { traffic = JSONObject(it) }
        end = sample()
    }

    fun toMap(): Map<String, Any?> {
        val now = end ?: sample()
        val status = if (end == null) Engine.status()?.let(::JSONObject) ?: traffic else traffic
        val charge = start.chargeUah - now.chargeUah
        return mapOf(
            "seconds" to (now.elapsedMs - start.elapsedMs) / 1000,
            "awakeSeconds" to (now.awakeMs - start.awakeMs) / 1000,
            "cpuMs" to now.cpuMs - start.cpuMs,
            "batteryStart" to start.percent,
            "batteryEnd" to now.percent,
            // The whole phone, not only this app. Some phones don't report it.
            "usedMah" to if (start.chargeUah > 0 && now.chargeUah > 0) charge / 1000.0 else null,
            "charging" to battery.isCharging,
            "powerSave" to power.isPowerSaveMode,
            "rxBytes" to status.optLong("rxBytes"),
            "txBytes" to status.optLong("txBytes"),
            "rebuilds" to status.optInt("rebuilds"),
            "engineMs" to
                status.optJSONObject("cpu")?.let { cpu -> cpu.keys().asSequence().associateWith(cpu::getInt) },
        )
    }

    companion object {
        fun phone(): String =
            "${Build.MANUFACTURER} ${Build.MODEL}, Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT}), " +
                "${Build.SUPPORTED_ABIS.joinToString()}, Linux ${System.getProperty("os.version")}"
    }
}
