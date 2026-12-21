package com.p2pvault.p2pvault_app

import android.Manifest
import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import com.journeyapps.barcodescanner.CaptureActivity
import java.io.File
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel

/**
 * Host activity exposing `com.p2pvault/native` to Flutter.
 *
 * Security invariants:
 * - Never logs keys, seeds, invite links, URI fragments, QR payloads, or plaintext filenames.
 * - Opens vault files exclusively via `VaultContentProvider` (`MODE_READ_ONLY`,
 *   `FLAG_GRANT_READ_URI_PERMISSION`, zero plaintext written to disk).
 * - Accepts `p2pvault://pair` deep links only when the Base64URL payload is placed
 *   in the URI `#fragment` (never in a query string).
 */
class MainActivity : FlutterActivity() {

    private var nativeChannel: MethodChannel? = null
    private var pendingInviteUri: String? = null
    private var pendingOpenTransfers: Boolean = false
    private var pendingQrResult: MethodChannel.Result? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        requestNotificationPermissionIfNeeded()
        captureIncomingIntent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        captureIncomingIntent(intent)
        flushPendingNativeEvents()
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        LocalNotificationHelper.ensureChannel(applicationContext)

        val channel = MethodChannel(flutterEngine.dartExecutor.binaryMessenger, CHANNEL_NAME)
        channel.setMethodCallHandler(::handleMethodCall)
        nativeChannel = channel

        flushPendingNativeEvents()
    }

    override fun cleanUpFlutterEngine(flutterEngine: FlutterEngine) {
        nativeChannel?.setMethodCallHandler(null)
        nativeChannel = null
        pendingQrResult?.success(null)
        pendingQrResult = null
        super.cleanUpFlutterEngine(flutterEngine)
    }

    private fun handleMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            METHOD_OPEN_VAULT_FILE -> handleOpenVaultFile(call, result)
            METHOD_SAVE_SEED -> handleSaveSeed(call, result)
            METHOD_LOAD_SEED -> handleLoadSeed(result)
            METHOD_SHOW_NOTIFICATION -> handleShowNotification(call, result)
            METHOD_CHECK_WINFSP -> result.success(false)
            METHOD_SCAN_QR_CODE, METHOD_SCAN_QR_CODE_NATIVE -> handleScanQrCode(result)
            METHOD_UPDATE_TRAY_STATUS -> result.success(null)
            METHOD_GET_APP_DATA_DIR -> {
                val dir = File(filesDir, "p2pvault_data")
                if (!dir.exists() && !dir.mkdirs()) {
                    result.error("IO_ERROR", "Impossibile creare la cartella dati dell'app.", null)
                } else {
                    result.success(dir.absolutePath)
                }
            }
            else -> result.notImplemented()
        }
    }

    private fun handleOpenVaultFile(call: MethodCall, result: MethodChannel.Result) {
        val fileIdHex = call.argument<String>("fileIdHex")
        if (fileIdHex.isNullOrBlank() || !VaultContentProvider.isValidOpaqueId(fileIdHex)) {
            result.success(openFailure("ID file opaco non valido."))
            return
        }
        if (!RustVaultBridge.validateOpaqueId(fileIdHex)) {
            result.success(openFailure("File vault non valido o libreria nativa non disponibile."))
            return
        }

        val mimeType = call.argument<String>("mimeType")
        val displayName = call.argument<String>("displayName")
        val metadata = VaultContentProvider.registerBlobMetadata(fileIdHex, mimeType, displayName)
        val uri = VaultContentProvider.buildContentUri(applicationContext, fileIdHex)

        val viewIntent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, metadata.mimeType)
            clipData = ClipData.newRawUri(metadata.displayName, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }

        try {
            startActivity(viewIntent)
            result.success(
                mapOf(
                    "opened" to true,
                    "usedWinFspFallback" to false,
                ),
            )
        } catch (_: ActivityNotFoundException) {
            result.success(openFailure("Nessuna app di sistema disponibile per aprire questo tipo di file."))
        } catch (_: SecurityException) {
            result.success(openFailure("Permesso negato durante l'apertura sicura del file."))
        }
    }

    private fun handleSaveSeed(call: MethodCall, result: MethodChannel.Result) {
        val rawBytes = call.argument<ByteArray>("bytes")
        if (rawBytes == null) {
            result.success(false)
            return
        }
        val copy = rawBytes.copyOf()
        val saved = try {
            KeystoreSeedManager.saveSeed(applicationContext, copy)
        } finally {
            copy.fill(0)
        }
        result.success(saved)
    }

    private fun handleLoadSeed(result: MethodChannel.Result) {
        val loaded = KeystoreSeedManager.loadSeed(applicationContext)
        result.success(loaded)
    }

    private fun handleShowNotification(call: MethodCall, result: MethodChannel.Result) {
        val title = call.argument<String>("title")
        val body = call.argument<String>("body")
        LocalNotificationHelper.showPrivacyNotification(applicationContext, title, body)
        result.success(null)
    }

    private fun handleScanQrCode(result: MethodChannel.Result) {
        pendingQrResult?.success(null)
        pendingQrResult = result

        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf(Manifest.permission.CAMERA), REQUEST_CODE_CAMERA)
            return
        }

        launchEmbeddedQrScanner()
    }

    private fun launchEmbeddedQrScanner() {
        val scanIntent = Intent(this, CaptureActivity::class.java).apply {
            action = ACTION_ZXING_SCAN
            putExtra("SCAN_MODE", "QR_CODE_MODE")
            putExtra("PROMPT_MESSAGE", "Inquadra il QR Code di invito P2PVault")
            putExtra("BEEP_ENABLED", false)
            putExtra("SCAN_ORIENTATION_LOCKED", false)
        }
        try {
            @Suppress("DEPRECATION")
            startActivityForResult(scanIntent, REQUEST_CODE_QR_SCAN)
        } catch (_: ActivityNotFoundException) {
            pendingQrResult?.success(null)
            pendingQrResult = null
        } catch (_: SecurityException) {
            pendingQrResult?.success(null)
            pendingQrResult = null
        }
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray,
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == REQUEST_CODE_CAMERA) {
            val granted = grantResults.isNotEmpty() &&
                grantResults[0] == PackageManager.PERMISSION_GRANTED
            if (granted) {
                launchEmbeddedQrScanner()
            } else {
                pendingQrResult?.success(null)
                pendingQrResult = null
            }
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (requestCode == REQUEST_CODE_QR_SCAN) {
            val callback = pendingQrResult
            pendingQrResult = null
            if (resultCode == Activity.RESULT_OK) {
                val scanned = data?.getStringExtra("SCAN_RESULT")
                callback?.success(scanned)
            } else {
                callback?.success(null)
            }
            return
        }
        @Suppress("DEPRECATION")
        super.onActivityResult(requestCode, resultCode, data)
    }

    private fun captureIncomingIntent(intent: Intent?) {
        if (intent?.action == ACTION_OPEN_TRANSFERS) {
            pendingOpenTransfers = true
            return
        }
        captureInviteDeepLink(intent)
    }

    private fun flushPendingNativeEvents() {
        val channel = nativeChannel ?: return
        if (pendingOpenTransfers) {
            pendingOpenTransfers = false
            channel.invokeMethod(
                "onNativeAction",
                mapOf("action" to ACTION_OPEN_TRANSFERS_DART),
            )
        }
        flushPendingInviteLink()
    }

    private fun captureInviteDeepLink(intent: Intent?) {
        if (intent?.action != Intent.ACTION_VIEW) return
        val uri: Uri = intent.data ?: return
        if (uri.scheme != INVITE_SCHEME || uri.host != INVITE_HOST) return

        // Security invariant: invite payload MUST be in the #fragment, never in query string
        // (reject even an empty query marker such as `p2pvault://pair?#...`).
        val beforeFragment = uri.toString().substringBefore('#')
        val rawQuery = uri.encodedQuery
        val rawFragment = uri.encodedFragment
        if (rawQuery != null || beforeFragment.contains('?') || rawFragment.isNullOrEmpty()) {
            intent.data = null
            return
        }

        pendingInviteUri = uri.toString()
        intent.data = null
    }

    private fun flushPendingInviteLink() {
        val channel = nativeChannel ?: return
        val inviteUri = pendingInviteUri ?: return
        pendingInviteUri = null

        val payloadBytes = inviteUri.toByteArray(Charsets.UTF_8)
        runOnUiThread {
            channel.invokeMethod(
                "onNativeAction",
                mapOf(
                    "action" to ACTION_INVITE_LINK,
                    "payload" to payloadBytes,
                ),
            )
        }
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) ==
                PackageManager.PERMISSION_GRANTED
            if (!granted) {
                requestPermissions(
                    arrayOf(Manifest.permission.POST_NOTIFICATIONS),
                    REQUEST_CODE_POST_NOTIFICATIONS,
                )
            }
        }
    }

    private fun openFailure(message: String): Map<String, Any> = mapOf(
        "opened" to false,
        "usedWinFspFallback" to false,
        "errorMessage" to message,
    )

    companion object {
        private const val CHANNEL_NAME = "com.p2pvault/native"

        private const val METHOD_OPEN_VAULT_FILE = "openVaultFileWithSystemApp"
        private const val METHOD_SAVE_SEED = "saveProtectedSeed"
        private const val METHOD_LOAD_SEED = "loadProtectedSeed"
        private const val METHOD_SHOW_NOTIFICATION = "showNativeNotification"
        private const val METHOD_CHECK_WINFSP = "checkWinFspAvailable"
        private const val METHOD_SCAN_QR_CODE = "scanQrCode"
        private const val METHOD_SCAN_QR_CODE_NATIVE = "scanQrCodeNative"
        private const val METHOD_UPDATE_TRAY_STATUS = "updateTrayStatus"
        private const val METHOD_GET_APP_DATA_DIR = "getAppDataDir"

        private const val ACTION_ZXING_SCAN = "com.google.zxing.client.android.SCAN"
        private const val ACTION_INVITE_LINK = "invite_link"
        const val ACTION_OPEN_TRANSFERS = "com.p2pvault.ACTION_OPEN_TRANSFERS"
        private const val ACTION_OPEN_TRANSFERS_DART = "open_transfers"
        private const val INVITE_SCHEME = "p2pvault"
        private const val INVITE_HOST = "pair"

        private const val REQUEST_CODE_QR_SCAN = 4001
        private const val REQUEST_CODE_POST_NOTIFICATIONS = 4002
        private const val REQUEST_CODE_CAMERA = 4003
    }
}
