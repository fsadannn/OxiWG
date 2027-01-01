package io.github.fsadannn.oxiwg

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.PowerManager
import android.provider.OpenableColumns
import android.provider.Settings
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import org.json.JSONObject
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** The window. Everything it shows, it asks [TunnelService] and the engine for. */
class MainActivity : FlutterActivity() {
    private lateinit var store: TunnelStore
    private var scanner: QrScanner? = null

    /** What [saveReport] writes before the log. */
    private var report = ""

    /** The call waiting for the file picker or for Android's VPN question. */
    private var waiting: MethodChannel.Result? = null

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        TestLog.open(this)
        store = TunnelStore(this)
        scanner = QrScanner(this, flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "oxiwg").setMethodCallHandler { call, result ->
            try {
                handle(call, result)
            } catch (e: Exception) {
                result.error("failed", e.message ?: e.toString(), null)
            }
        }
    }

    override fun cleanUpFlutterEngine(flutterEngine: FlutterEngine) {
        scanner?.dispose()
        scanner = null
        super.cleanUpFlutterEngine(flutterEngine)
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray,
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == QrScanner.PERMISSION) {
            scanner?.onPermission(grantResults.firstOrNull() == PackageManager.PERMISSION_GRANTED)
        }
    }

    private fun handle(
        call: MethodCall,
        result: MethodChannel.Result,
    ) {
        when (call.method) {
            "status" -> result.success(status())
            "tunnels" -> result.success(tunnels())
            "describe" -> result.success(Engine.describe(call.arguments as String))
            "save" -> {
                val name = call.argument<String>("name")!!
                store.add(name, call.argument<String>("conf")!!)
                // It would be odd to change over to it with another one running.
                if (TunnelService.state == "disconnected") store.selected = name
                result.success(null)
            }
            "select" -> {
                store.selected = call.arguments as String
                if (TunnelService.state != "disconnected") TunnelService.connect(this, "the app")
                result.success(null)
            }
            "rename" -> {
                val (from, to) = call.argument<String>("from")!! to call.argument<String>("to")!!
                store.rename(from, to)
                TunnelService.renamed(from, to)
                result.success(null)
            }
            "remove" -> {
                val name = call.arguments as String
                if (TunnelService.state != "disconnected" && TunnelService.tunnel == name) TunnelService.disconnect(this, "the app")
                store.remove(name)
                result.success(null)
            }
            "settings" ->
                result.success(mapOf("batteryAllowed" to batteryAllowed(), "animations" to preferences.getString(ANIMATIONS, null)))
            "animations" -> {
                preferences.edit().putString(ANIMATIONS, call.arguments as String).apply()
                result.success(null)
            }
            "vpnSettings" -> {
                startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
                result.success(null)
            }
            "batterySettings" -> {
                startActivity(
                    if (batteryAllowed()) {
                        Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
                    } else {
                        Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:$packageName"))
                    },
                )
                result.success(null)
            }
            "retry" -> {
                Engine.networkChanged()
                result.success(null)
            }
            "report" -> {
                report = call.arguments as String
                val name = "oxiwg-" + SimpleDateFormat("yyyyMMdd-HHmm", Locale.US).format(Date()) + ".txt"
                val where =
                    Intent(Intent.ACTION_CREATE_DOCUMENT)
                        .addCategory(Intent.CATEGORY_OPENABLE)
                        .setType("text/plain")
                        .putExtra(Intent.EXTRA_TITLE, name)
                ask(where, SAVE_REPORT, result)
            }
            "open" -> {
                val pick = Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*")
                ask(pick, PICK_FILE, result)
            }
            "connect" -> {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), NOTIFICATIONS)
                }
                val question = VpnService.prepare(this)
                if (question != null) {
                    ask(question, ALLOW_VPN, result)
                } else {
                    TunnelService.connect(this, "the app")
                    result.success(null)
                }
            }
            "disconnect" -> {
                TunnelService.disconnect(this, "the app")
                result.success(null)
            }
            else -> result.notImplemented()
        }
    }

    private fun status(): Map<String, Any?> {
        val engine = Engine.status()?.let(::JSONObject)
        val state = TunnelService.state
        val active = state != "disconnected"
        return mapOf(
            "tunnel" to (TunnelService.tunnel.takeIf { active } ?: store.selected),
            "state" to state,
            "error" to TunnelService.error,
            "revoked" to TunnelService.revoked,
            "otherVpn" to (!active && TunnelService.revoked && otherVpn()),
            "lockdown" to TunnelService.lockdown(this),
            "offline" to (active && TunnelService.offline),
            "move" to TunnelService.move?.toMap(),
            "phone" to Measurement.phone(),
            "handshakeAge" to engine?.takeUnless { it.isNull("handshakeAge") }?.getLong("handshakeAge"),
            "measurement" to TunnelService.measurement?.toMap(),
        )
    }

    private val preferences by lazy { TunnelService.settings(this) }

    /** Whether Android leaves the app alone when it saves battery. */
    private fun batteryAllowed() =
        getSystemService(PowerManager::class.java).isIgnoringBatteryOptimizations(packageName)

    private fun tunnels(): List<Map<String, Any?>> =
        store.names.map {
            // A newer version can be stricter than the one that saved it. The others still work.
            val profile = runCatching { Engine.describe(store.load(it)) }
            mapOf(
                "name" to it,
                "profile" to profile.getOrNull(),
                "problem" to profile.exceptionOrNull()?.run { message ?: toString() },
                "lastConnected" to store.lastConnected(it),
            )
        }

    /** Whether some app has a VPN connected. Only asked while ours isn't. */
    private fun otherVpn(): Boolean {
        val connectivity = getSystemService(ConnectivityManager::class.java)
        val capabilities = connectivity.getNetworkCapabilities(connectivity.activeNetwork)
        return capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
    }

    private fun ask(
        intent: Intent,
        code: Int,
        result: MethodChannel.Result,
    ) {
        startActivityForResult(intent, code)
        waiting?.success(null)
        waiting = result
    }

    @Deprecated("The replacement needs a ComponentActivity, which FlutterActivity isn't")
    override fun onActivityResult(
        requestCode: Int,
        resultCode: Int,
        data: Intent?,
    ) {
        super.onActivityResult(requestCode, resultCode, data)
        val result = waiting ?: return
        waiting = null
        try {
            val file = data?.data?.takeIf { resultCode == Activity.RESULT_OK }
            when (requestCode) {
                PICK_FILE -> result.success(file?.let(::read))
                SAVE_REPORT -> {
                    file?.let(::saveReport)
                    result.success(null)
                }
                ALLOW_VPN ->
                    if (resultCode == Activity.RESULT_OK) {
                        TunnelService.connect(this, "the app")
                        result.success(null)
                    } else {
                        result.error("denied", "Android needs your permission to create the VPN", null)
                    }
            }
        } catch (e: Exception) {
            result.error("failed", e.message ?: e.toString(), null)
        }
    }

    /** What the window measured, then the whole log. */
    private fun saveReport(file: Uri) {
        val stream = contentResolver.openOutputStream(file, "wt") ?: error("Could not write the file")
        stream.bufferedWriter().use {
            it.write("${TunnelService.version(this)}\n")
            it.write(report)
            it.write("\nLog times are UTC; this phone is at ${SimpleDateFormat("Z", Locale.US).format(Date())}\n\n")
            it.write(Engine.readLog())
        }
    }

    private fun read(file: Uri): Map<String, String> {
        val text =
            contentResolver.openInputStream(file)?.use { stream ->
                val bytes = ByteArray(MAX_CONF)
                var n = 0
                while (n < MAX_CONF) {
                    val read = stream.read(bytes, n, MAX_CONF - n)
                    if (read < 0) break
                    n += read
                }
                check(n < MAX_CONF) { "That file is too big for a WireGuard .conf" }
                String(bytes, 0, n)
            } ?: error("Could not open the file")
        val name =
            contentResolver.query(file, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use {
                if (it.moveToFirst()) it.getString(0) else null
            }
        return mapOf("name" to TunnelStore.cleanName(name.orEmpty()), "conf" to text)
    }

    private companion object {
        const val ANIMATIONS = "animations"

        /** A permission; the scanner has another one. */
        const val NOTIFICATIONS = 0

        const val PICK_FILE = 1
        const val ALLOW_VPN = 2
        const val SAVE_REPORT = 3
        const val MAX_CONF = 64 * 1024
    }
}
