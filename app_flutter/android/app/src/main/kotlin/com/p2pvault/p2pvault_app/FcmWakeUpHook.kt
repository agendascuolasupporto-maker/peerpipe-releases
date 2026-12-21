package com.p2pvault.p2pvault_app

import android.content.Context

/**
 * Optional transport contract for integrating Firebase Cloud Messaging (FCM) as a
 * fallback wake-up channel without introducing a hard Gradle/Firebase dependency or
 * requiring `google-services.json`.
 *
 * When a build flavor adds FCM, its `FirebaseMessagingService.onMessageReceived` can
 * decode the fixed-size 256-byte binary payload and forward it to
 * [FcmWakeUpHook.onFcmPayload].
 */
interface FcmWakeUpTransport {
    fun isAvailable(): Boolean
    fun onFcmPayload(context: Context, payload: ByteArray): Boolean
}

object FcmWakeUpHook : FcmWakeUpTransport {
    @Volatile
    private var delegate: FcmWakeUpTransport? = null

    fun registerTransport(transport: FcmWakeUpTransport?) {
        delegate = transport
    }

    override fun isAvailable(): Boolean = delegate?.isAvailable() ?: false

    override fun onFcmPayload(context: Context, payload: ByteArray): Boolean {
        val custom = delegate
        if (custom != null && custom.isAvailable()) {
            return custom.onFcmPayload(context.applicationContext, payload)
        }
        return WakeUpPushHandler.handleEncryptedWakeUp(context.applicationContext, payload)
    }
}
