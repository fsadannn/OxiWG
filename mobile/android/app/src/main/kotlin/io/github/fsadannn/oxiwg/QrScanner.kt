package io.github.fsadannn.oxiwg

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.Settings
import android.util.Size
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.core.resolutionselector.ResolutionSelector
import androidx.camera.core.resolutionselector.ResolutionStrategy
import androidx.camera.lifecycle.ProcessCameraProvider
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.common.HybridBinarizer
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import io.flutter.view.TextureRegistry
import java.util.concurrent.Executors

/**
 * Shows the camera in the window and looks for a QR code in it. ZXing decodes on the phone: a
 * tunnel's code has its private key, so no picture is saved nor leaves the app.
 */
class QrScanner(
    private val activity: FlutterActivity,
    private val engine: FlutterEngine,
) {
    private val channel = MethodChannel(engine.dartExecutor.binaryMessenger, "oxiwg/scanner")
    private val decoding = Executors.newSingleThreadExecutor()
    private var texture: TextureRegistry.SurfaceProducer? = null
    private var cameras: ProcessCameraProvider? = null

    /** The call waiting for the permission or for the camera's first picture. */
    private var starting: MethodChannel.Result? = null

    /** After a code, until the window asks again. */
    @Volatile private var paused = false

    init {
        channel.setMethodCallHandler(::handle)
    }

    private fun handle(
        call: MethodCall,
        result: MethodChannel.Result,
    ) {
        when (call.method) {
            "start" -> {
                if (cameras != null && starting == null) {
                    // Still open, waiting after a code. The window has its picture already.
                    paused = false
                    result.success(null)
                    return
                }
                // An older call has nobody waiting for it any more.
                starting?.success(null)
                starting = result
                if (activity.checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
                    open()
                } else {
                    activity.requestPermissions(arrayOf(Manifest.permission.CAMERA), PERMISSION)
                }
            }
            "stop" -> {
                close()
                result.success(null)
            }
            "settings" -> {
                val app = Uri.fromParts("package", activity.packageName, null)
                activity.startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, app))
                result.success(null)
            }
            else -> result.notImplemented()
        }
    }

    fun onPermission(granted: Boolean) {
        if (starting == null) return
        if (granted) open() else fail("denied", "Android didn't allow the camera")
    }

    /** The window is gone. */
    fun dispose() {
        channel.setMethodCallHandler(null)
        close()
        decoding.shutdown()
    }

    private fun fail(
        code: String,
        message: String?,
    ) {
        starting?.error(code, message, null)
        starting = null
    }

    private fun close() {
        starting?.success(null)
        starting = null
        cameras?.unbindAll()
        cameras = null
        texture?.release()
        texture = null
    }

    private fun open() {
        paused = false
        val provider = ProcessCameraProvider.getInstance(activity)
        provider.addListener({
            // Closed in the meantime.
            if (starting == null) return@addListener
            try {
                show(provider.get())
            } catch (e: Exception) {
                fail("failed", e.message ?: e.toString())
            }
        }, activity.mainExecutor)
    }

    private fun show(cameras: ProcessCameraProvider) {
        this.cameras?.unbindAll()
        texture?.release()
        this.cameras = cameras
        val texture = engine.renderer.createSurfaceProducer().also { this.texture = it }

        // The default, 640x480, is too little for the many small squares of a tunnel's code.
        val size =
            ResolutionSelector.Builder()
                .setResolutionStrategy(
                    ResolutionStrategy(
                        Size(1280, 720),
                        ResolutionStrategy.FALLBACK_RULE_CLOSEST_HIGHER_THEN_LOWER,
                    ),
                ).build()
        val preview = Preview.Builder().setResolutionSelector(size).build()
        preview.setSurfaceProvider(activity.mainExecutor) { request ->
            val (width, height) = request.resolution.run { width to height }
            texture.setSize(width, height)
            request.provideSurface(texture.surface, activity.mainExecutor) {}
            request.setTransformationInfoListener(activity.mainExecutor) { info ->
                val turns = info.rotationDegrees / 90
                val sideways = turns % 2 == 1
                starting?.success(
                    mapOf(
                        "texture" to texture.id(),
                        "width" to if (sideways) height else width,
                        "height" to if (sideways) width else height,
                        "turns" to if (texture.handlesCropAndRotation()) 0 else turns,
                    ),
                )
                starting = null
            }
        }
        val analysis =
            ImageAnalysis.Builder()
                .setResolutionSelector(size)
                .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                .build()
        analysis.setAnalyzer(decoding) { image -> image.use(::look) }
        val camera =
            if (cameras.hasCamera(CameraSelector.DEFAULT_BACK_CAMERA)) {
                CameraSelector.DEFAULT_BACK_CAMERA
            } else {
                CameraSelector.DEFAULT_FRONT_CAMERA
            }
        cameras.bindToLifecycle(activity, camera, preview, analysis)
    }

    private fun look(image: ImageProxy) {
        if (paused) return
        val gray = image.planes[0]
        val data = ByteArray(gray.rowStride * image.height)
        gray.buffer.get(data, 0, minOf(data.size, gray.buffer.remaining()))
        val text = decode(data, gray.rowStride, image.width, image.height) ?: return
        paused = true
        activity.runOnUiThread { if (cameras != null) channel.invokeMethod("scanned", text) }
    }

    private fun decode(
        gray: ByteArray,
        stride: Int,
        width: Int,
        height: Int,
    ): String? {
        val picture = PlanarYUVLuminanceSource(gray, stride, height, 0, 0, width, height, false)
        return try {
            MultiFormatReader().decode(BinaryBitmap(HybridBinarizer(picture)), HINTS).text
        } catch (_: ReaderException) {
            // No code in this picture, or not a clear one.
            null
        }
    }

    companion object {
        const val PERMISSION = 1

        private val HINTS =
            mapOf(
                DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
                DecodeHintType.TRY_HARDER to true,
                // Light on dark, as some terminals draw them.
                DecodeHintType.ALSO_INVERTED to true,
                DecodeHintType.CHARACTER_SET to "UTF-8",
            )
    }
}
