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
import android.net.Uri
import android.os.Build
import java.security.MessageDigest
import java.security.SecureRandom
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
            action = MainActivity.ACTION_OPEN_TRANSFERS
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or
                Intent.FLAG_ACTIVITY_CLEAR_TOP or
                Intent.FLAG_ACTIVITY_NEW_TASK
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
 * `REGISTRATION_FAILED`).
 *
 * Security hardening:
 * - `ACTION_MESSAGE` enforces fixed 256-byte size and AEAD verification via `core_rust`.
 * - Lifecycle broadcasts (`NEW_ENDPOINT`, `UNREGISTERED`, `REGISTRATION_FAILED`) are
 *   fail-closed: they are silently discarded unless the opaque `instance` extra matches
 *   the app-initiated `expected_instance` token (constant-time check), `NEW_ENDPOINT`
 *   and `REGISTRATION_FAILED` require an active `registration_pending` session, and on
 *   Android 14+ (API 34+) `sentFromPackage` must match `expected_distributor_pkg` when set.
 * - Never logs push endpoints, tokens, instance IDs, or message bytes.
 */
class WakeUpPushReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        val appContext = context.applicationContext
        when (action) {
            ACTION_MESSAGE -> {
                val payload = intent.getByteArrayExtra(EXTRA_BYTES_MESSAGE) ?: return
                try {
                    WakeUpPushHandler.handleEncryptedWakeUp(appContext, payload)
                } finally {
                    payload.fill(0)
                }
            }
            ACTION_NEW_ENDPOINT -> handleNewEndpoint(appContext, intent)
            ACTION_UNREGISTERED -> handleUnregistered(appContext, intent)
            ACTION_REGISTRATION_FAILED -> handleRegistrationFailed(appContext, intent)
        }
    }

    private fun handleNewEndpoint(context: Context, intent: Intent) {
        val prefs = prefs(context)
        if (!prefs.getBoolean(PREF_REGISTRATION_PENDING, false)) {
            return
        }
        if (!verifyRegistrationOrigin(prefs, intent)) {
            return
        }

        val endpoint = intent.getStringExtra(EXTRA_ENDPOINT)
        if (!isValidHttpsEndpoint(endpoint)) {
            return
        }

        prefs.edit()
            .putString(PREF_ENDPOINT, endpoint)
            .putBoolean(PREF_REGISTRATION_PENDING, false)
            .apply()
    }

    private fun handleUnregistered(context: Context, intent: Intent) {
        val prefs = prefs(context)
        if (!verifyRegistrationOrigin(prefs, intent)) {
            return
        }

        prefs.edit()
            .remove(PREF_ENDPOINT)
            .putBoolean(PREF_REGISTRATION_PENDING, false)
            .apply()
    }

    private fun handleRegistrationFailed(context: Context, intent: Intent) {
        val prefs = prefs(context)
        if (!prefs.getBoolean(PREF_REGISTRATION_PENDING, false)) {
            return
        }
        if (!verifyRegistrationOrigin(prefs, intent)) {
            return
        }

        prefs.edit()
            .remove(PREF_ENDPOINT)
            .putBoolean(PREF_REGISTRATION_PENDING, false)
            .apply()
    }

    private fun verifyRegistrationOrigin(
        prefs: android.content.SharedPreferences,
        intent: Intent,
    ): Boolean {
        val expectedInstance = prefs.getString(PREF_EXPECTED_INSTANCE, null)
        if (expectedInstance.isNullOrBlank()) {
            return false
        }
        val incomingInstance = intent.getStringExtra(EXTRA_INSTANCE)
        if (incomingInstance.isNullOrBlank()) {
            return false
        }
        if (!constantTimeEquals(expectedInstance, incomingInstance)) {
            return false
        }

        val expectedDistributor = prefs.getString(PREF_EXPECTED_DISTRIBUTOR, null)
        if (!expectedDistributor.isNullOrBlank() && Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val senderPackage = sentFromPackage
            if (senderPackage.isNullOrBlank() || senderPackage != expectedDistributor) {
                return false
            }
        }
        return true
    }

    companion object {
        const val ACTION_NEW_ENDPOINT = "org.unifiedpush.android.connector.NEW_ENDPOINT"
        const val ACTION_REGISTRATION_FAILED = "org.unifiedpush.android.connector.REGISTRATION_FAILED"
        const val ACTION_UNREGISTERED = "org.unifiedpush.android.connector.UNREGISTERED"
        const val ACTION_MESSAGE = "org.unifiedpush.android.connector.MESSAGE"

        private const val EXTRA_BYTES_MESSAGE = "bytesMessage"
        private const val EXTRA_ENDPOINT = "endpoint"
        private const val EXTRA_INSTANCE = "instance"

        private const val PREFS_NAME = "p2pvault_unifiedpush"
        private const val PREF_ENDPOINT = "up_endpoint"
        private const val PREF_EXPECTED_INSTANCE = "expected_instance"
        private const val PREF_EXPECTED_DISTRIBUTOR = "expected_distributor_pkg"
        private const val PREF_REGISTRATION_PENDING = "registration_pending"

        private const val INSTANCE_TOKEN_BYTES = 16
        private val secureRandom = SecureRandom()

        private fun prefs(context: Context): android.content.SharedPreferences =
            context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

        /**
         * Starts a new app-initiated UnifiedPush registration session and returns the
         * opaque random `instance` token that must be passed to the distributor.
         */
        fun beginRegistration(
            context: Context,
            distributorPackage: String? = null,
        ): String {
            val tokenBytes = ByteArray(INSTANCE_TOKEN_BYTES)
            secureRandom.nextBytes(tokenBytes)
            val hex = CharArray(INSTANCE_TOKEN_BYTES * 2)
            val alphabet = "0123456789abcdef"
            for (i in tokenBytes.indices) {
                val b = tokenBytes[i].toInt() and 0xFF
                hex[i * 2] = alphabet[b ushr 4]
                hex[i * 2 + 1] = alphabet[b and 0x0F]
            }
            tokenBytes.fill(0)
            val instance = String(hex)
            setExpectedDistributor(context, distributorPackage, instance)
            return instance
        }

        /**
         * Configures the expected UnifiedPush distributor package and opaque `instance`
         * token and marks a registration session as pending.
         */
        fun setExpectedDistributor(
            context: Context,
            distributorPackage: String?,
            expectedInstance: String,
        ) {
            if (expectedInstance.isBlank()) {
                return
            }
            val editor = prefs(context).edit()
                .putString(PREF_EXPECTED_INSTANCE, expectedInstance)
                .putBoolean(PREF_REGISTRATION_PENDING, true)
            if (distributorPackage.isNullOrBlank()) {
                editor.remove(PREF_EXPECTED_DISTRIBUTOR)
            } else {
                editor.putString(PREF_EXPECTED_DISTRIBUTOR, distributorPackage.trim())
            }
            editor.commit()
        }

        /**
         * Clears stored endpoint and pending registration state.
         */
        fun clearRegistration(context: Context) {
            prefs(context).edit()
                .remove(PREF_ENDPOINT)
                .remove(PREF_EXPECTED_INSTANCE)
                .remove(PREF_EXPECTED_DISTRIBUTOR)
                .putBoolean(PREF_REGISTRATION_PENDING, false)
                .commit()
        }

        fun getStoredEndpoint(context: Context): String? =
            prefs(context).getString(PREF_ENDPOINT, null)

        fun getExpectedInstance(context: Context): String? =
            prefs(context).getString(PREF_EXPECTED_INSTANCE, null)

        fun isRegistrationPending(context: Context): Boolean =
            prefs(context).getBoolean(PREF_REGISTRATION_PENDING, false)

        private fun isValidHttpsEndpoint(endpoint: String?): Boolean {
            if (endpoint.isNullOrBlank()) return false
            val parsed = try {
                Uri.parse(endpoint)
            } catch (_: Exception) {
                return false
            }
            return parsed.scheme.equals("https", ignoreCase = true) && !parsed.host.isNullOrBlank()
        }

        private fun constantTimeEquals(a: String, b: String): Boolean {
            val aBytes = a.toByteArray(Charsets.UTF_8)
            val bBytes = b.toByteArray(Charsets.UTF_8)
            return try {
                MessageDigest.isEqual(aBytes, bBytes)
            } finally {
                aBytes.fill(0)
                bBytes.fill(0)
            }
        }
    }
}
