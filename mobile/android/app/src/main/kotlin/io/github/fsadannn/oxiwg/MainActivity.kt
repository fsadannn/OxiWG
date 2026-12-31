package io.github.fsadannn.oxiwg

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.provider.OpenableColumns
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

    /** What [saveReport] writes before the log. */
    private var report = ""

    /** The call waiting for the file picker or for Android's VPN question. */
    private var waiting: MethodChannel.Result? = null

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        TestLog.open(this)
        store = TunnelStore(this)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "oxiwg").setMethodCallHandler { call, result ->
            try {
                handle(call, result)
            } catch (e: Exception) {
                result.error("failed", e.message ?: e.toString(), null)
            }
        }
    }

    private fun handle(
        call: MethodCall,
        result: MethodChannel.Result,
    ) {
        when (call.method) {
            "status" -> result.success(status())
            "save" -> {
                report = call.arguments as String
                val name = "oxiwg-" + SimpleDateFormat("yyyyMMdd-HHmm", Locale.US).format(Date()) + ".txt"
                val where =
                    Intent(Intent.ACTION_CREATE_DOCUMENT)
                        .addCategory(Intent.CATEGORY_OPENABLE)
                        .setType("text/plain")
                        .putExtra(Intent.EXTRA_TITLE, name)
                ask(where, SAVE_REPORT, result)
            }
            "import" -> {
                val pick = Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*")
                ask(pick, PICK_FILE, result)
            }
            "connect" -> {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 0)
                }
                val question = VpnService.prepare(this)
                if (question != null) {
                    ask(question, ALLOW_VPN, result)
                } else {
                    TunnelService.connect(this)
                    result.success(null)
                }
            }
            "disconnect" -> {
                TunnelService.disconnect(this)
                result.success(null)
            }
            else -> result.notImplemented()
        }
    }

    private fun status(): Map<String, Any?> {
        val engine = Engine.status()?.let(::JSONObject)
        return mapOf(
            "tunnel" to store.name,
            "state" to TunnelService.state,
            "error" to TunnelService.error,
            "phone" to Measurement.phone(),
            "handshakeAge" to engine?.takeUnless { it.isNull("handshakeAge") }?.getLong("handshakeAge"),
            "measurement" to TunnelService.measurement?.toMap(),
        )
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
            when (requestCode) {
                PICK_FILE -> data?.data?.takeIf { resultCode == Activity.RESULT_OK }?.let(::import)
                SAVE_REPORT -> data?.data?.takeIf { resultCode == Activity.RESULT_OK }?.let(::saveReport)
                ALLOW_VPN -> {
                    check(resultCode == Activity.RESULT_OK) { "Android needs your permission to create the VPN" }
                    TunnelService.connect(this)
                }
            }
            result.success(null)
        } catch (e: Exception) {
            result.error("failed", e.message ?: e.toString(), null)
        }
    }

    /** What the window measured, then the whole log. */
    private fun saveReport(file: Uri) {
        val stream = contentResolver.openOutputStream(file, "wt") ?: error("Could not write the file")
        stream.bufferedWriter().use {
            it.write(report)
            it.write("\nLog times are UTC; this phone is at ${SimpleDateFormat("Z", Locale.US).format(Date())}\n\n")
            it.write(Engine.readLog())
        }
    }

    private fun import(file: Uri) {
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
        store.save(name?.removeSuffix(".conf") ?: "Tunnel", text)
    }

    private companion object {
        const val PICK_FILE = 1
        const val ALLOW_VPN = 2
        const val SAVE_REPORT = 3
        const val MAX_CONF = 64 * 1024
    }
}
