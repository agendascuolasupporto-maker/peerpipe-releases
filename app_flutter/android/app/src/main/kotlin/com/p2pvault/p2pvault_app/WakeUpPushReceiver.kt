package com.p2pvault.p2pvault_app

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import java.util.concurrent.atomic.AtomicInteger

/**
 * Shared processor for encrypted 256-byte `WakeUpPush` envelopes arriving from either
 * UnifiedPush or the optional FCM hook.
 *
 * Security invariants:
 * - Enforces exact 256-byte fixed packet size.
 * - Decrypts solely through `core_rust::p2pvault_decrypt_wakeup`.
 * - Silently drops invalid packets or failed AEAD tags without logging payloads.
 * - Notifications never include filenames, sizes, or sender/target identifiers.
 */
object WakeUpPushHandler {
    fun handleEncryptedWakeUp(context: Context, rawPacket: ByteArray): Boolean {
        if (rawPacket.size != RustVaultBridge.WAKEUP_PACKET_SIZE) {
            return false
        }

        val packetCopy = rawPacket.copyOf()
        return try {
            val decoded = RustVaultBridge.decryptWakeUp(packetCopy) ?: return false
            when (decoded.kind) {
                RustVaultBridge.WakeUpKind.FILE_OFFER -> {
                    LocalNotificationHelper.showPrivacyNotification(
                        context = context,
                        title = "P2PVault",
                        body = "Nuovo file in attesa nel vault",
                    )
                    true
                }
                RustVaultBridge.WakeUpKind.GROUP_OFFER -> {
                    LocalNotificationHelper.showPrivacyNotification(
                        context = context,
                        title = "P2PVault",
                        body = "Nuovo file cifrato nel gruppo",
                    )
                    true
                }
                RustVaultBridge.WakeUpKind.GROUP_CONTROL -> {
                    LocalNotificationHelper.showPrivacyNotification(
                        context = context,
                        title = "P2PVault",
                        body = "Aggiornamento gruppo cifrato",
                    )
                    true
                }
                RustVaultBridge.WakeUpKind.PING -> {
                    // Silent wake-up ping; do not display a user-visible notification.
                    true
                }
            }
        } finally {
            packetCopy.fill(0)
        }
    }
}

/**
 * Helper for privacy-first local notifications using Android framework APIs (API 26+).
 */
object LocalNotificationHelper {
    private const val CHANNEL_ID = "p2pvault_wakeup_channel"
    private const val CHANNEL_NAME = "P2PVault Aggiornamenti"
    private const val CHANNEL_DESCRIPTION = "Notifiche cifrate senza metadati sensibili"
    private const val DEFAULT_TITLE = "P2PVault"
    private const val DEFAULT_BODY = "Nuovo aggiornamento in attesa nel vault"

    private val nextNotificationId = AtomicInteger(1000)

    fun ensureChannel(context: Context) {
        val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
            ?: return
        if (manager.getNotificationChannel(CHANNEL_ID) != null) {
            return
        }
        val channel = NotificationChannel(
            CHANNEL_ID,
            CHANNEL_NAME,
            NotificationManager.IMPORTANCE_DEFAULT,
        ).apply {
            description = CHANNEL_DESCRIPTION
            setShowBadge(true)
            enableVibration(true)
        }
        manager.createNotificationChannel(channel)
    }

    fun showPrivacyNotification(
        context: Context,
        title: String?,
        body: String?,
    ): Boolean {
        val appContext = context.applicationContext
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = appContext.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) ==
                PackageManager.PERMISSION_GRANTED
            if (!granted) {
                return false
            }
        }

        ensureChannel(appContext)
        val manager = appContext.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
            ?: return false

        val launchIntent = Intent(appContext, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pendingIntent = PendingIntent.getActivity(
            appContext,
            0,
            launchIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val safeTitle = if (title.isNullOrBlank()) DEFAULT_TITLE else title
        val safeBody = if (body.isNullOrBlank()) DEFAULT_BODY else body

        val notification = Notification.Builder(appContext, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle(safeTitle)
            .setContentText(safeBody)
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setAutoCancel(true)
            .setContentIntent(pendingIntent)
            .build()

        return try {
            manager.notify(nextNotificationId.getAndIncrement(), notification)
            true
        } catch (_: SecurityException) {
            false
        }
    }
}

/**
 * Standard UnifiedPush connector `BroadcastReceiver`.
 *
 * Registered with `android:exported="true"` so external UnifiedPush distributor apps
 * can deliver wake-up broadcasts (`MESSAGE`, `NEW_ENDPOINT`, `UNREGISTERED`,
 * `REGISTRATION_FAILED`). Never logs push endpoints, tokens, or message bytes.
 */
class WakeUpPushReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        when (action) {
            ACTION_MESSAGE -> {
                val payload = intent.getByteArrayExtra(EXTRA_BYTES_MESSAGE) ?: return
                try {
                    WakeUpPushHandler.handleEncryptedWakeUp(context.applicationContext, payload)
                } finally {
                    payload.fill(0)
                }
            }
            ACTION_NEW_ENDPOINT -> {
                val endpoint = intent.getStringExtra(EXTRA_ENDPOINT)
                if (!endpoint.isNullOrBlank()) {
                    saveEndpoint(context.applicationContext, endpoint)
                }
            }
            ACTION_UNREGISTERED, ACTION_REGISTRATION_FAILED -> {
                clearEndpoint(context.applicationContext)
            }
        }
    }

    private fun saveEndpoint(context: Context, endpoint: String) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(PREF_ENDPOINT, endpoint)
            .apply()
    }

    private fun clearEndpoint(context: Context) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .remove(PREF_ENDPOINT)
            .apply()
    }

    companion object {
        const val ACTION_NEW_ENDPOINT = "org.unifiedpush.android.connector.NEW_ENDPOINT"
        const val ACTION_REGISTRATION_FAILED = "org.unifiedpush.android.connector.REGISTRATION_FAILED"
        const val ACTION_UNREGISTERED = "org.unifiedpush.android.connector.UNREGISTERED"
        const val ACTION_MESSAGE = "org.unifiedpush.android.connector.MESSAGE"

        private const val EXTRA_BYTES_MESSAGE = "bytesMessage"
        private const val EXTRA_ENDPOINT = "endpoint"

        private const val PREFS_NAME = "p2pvault_unifiedpush"
        private const val PREF_ENDPOINT = "up_endpoint"

        fun getStoredEndpoint(context: Context): String? =
            context.applicationContext
                .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getString(PREF_ENDPOINT, null)
    }
}
