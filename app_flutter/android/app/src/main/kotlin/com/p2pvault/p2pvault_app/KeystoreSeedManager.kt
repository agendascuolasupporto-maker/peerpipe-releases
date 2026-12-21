package com.p2pvault.p2pvault_app

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.GeneralSecurityException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Protects the 32-byte `DeviceRootSeed` using a hardware-backed (when available)
 * AES-256-GCM key stored in the Android Keystore.
 *
 * Ciphertext and IV are persisted in private SharedPreferences (`MODE_PRIVATE`),
 * with `android:allowBackup="false"` enforced in `AndroidManifest.xml`.
 * Sensitive byte buffers are scrubbed with zeros immediately after use.
 */
object KeystoreSeedManager {
    private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
    private const val KEY_ALIAS = "com.p2pvault.device_root_seed_key"
    private const val CIPHER_TRANSFORMATION = "AES/GCM/NoPadding"
    private const val GCM_TAG_BITS = 128
    private const val SEED_LENGTH_BYTES = 32

    private const val PREFS_NAME = "p2pvault_secure_seed"
    private const val PREF_IV = "seed_iv"
    private const val PREF_CIPHERTEXT = "seed_ct"

    @Synchronized
    fun saveSeed(context: Context, seedBytes: ByteArray): Boolean {
        if (seedBytes.size != SEED_LENGTH_BYTES) return false

        val key = getOrCreateKey() ?: return false
        var iv: ByteArray? = null
        var ciphertext: ByteArray? = null

        return try {
            val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, key)
            iv = cipher.iv
            ciphertext = cipher.doFinal(seedBytes)

            val ivB64 = Base64.encodeToString(iv, Base64.NO_WRAP)
            val ctB64 = Base64.encodeToString(ciphertext, Base64.NO_WRAP)

            context.applicationContext
                .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putString(PREF_IV, ivB64)
                .putString(PREF_CIPHERTEXT, ctB64)
                .commit()
        } catch (_: GeneralSecurityException) {
            false
        } catch (_: IllegalArgumentException) {
            false
        } finally {
            iv?.fill(0)
            ciphertext?.fill(0)
        }
    }

    @Synchronized
    fun loadSeed(context: Context): ByteArray? {
        val prefs = context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val ivB64 = prefs.getString(PREF_IV, null) ?: return null
        val ctB64 = prefs.getString(PREF_CIPHERTEXT, null) ?: return null

        val key = getExistingKey() ?: return null
        var iv: ByteArray? = null
        var ciphertext: ByteArray? = null
        var plaintext: ByteArray? = null

        return try {
            iv = Base64.decode(ivB64, Base64.NO_WRAP)
            ciphertext = Base64.decode(ctB64, Base64.NO_WRAP)
            if (iv.isEmpty() || ciphertext.isEmpty()) return null

            val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
            plaintext = cipher.doFinal(ciphertext)

            if (plaintext.size != SEED_LENGTH_BYTES) {
                plaintext.fill(0)
                return null
            }

            val result = plaintext
            plaintext = null
            result
        } catch (_: GeneralSecurityException) {
            null
        } catch (_: IllegalArgumentException) {
            null
        } finally {
            iv?.fill(0)
            ciphertext?.fill(0)
            plaintext?.fill(0)
        }
    }

    @Synchronized
    fun clearSeed(context: Context): Boolean {
        return context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .remove(PREF_IV)
            .remove(PREF_CIPHERTEXT)
            .commit()
    }

    private fun getExistingKey(): SecretKey? {
        return try {
            val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            val entry = keyStore.getEntry(KEY_ALIAS, null) as? KeyStore.SecretKeyEntry
            entry?.secretKey
        } catch (_: GeneralSecurityException) {
            null
        } catch (_: Exception) {
            null
        }
    }

    private fun getOrCreateKey(): SecretKey? {
        getExistingKey()?.let { return it }
        return try {
            val keyGenerator = KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_AES,
                KEYSTORE_PROVIDER,
            )
            val spec = KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .build()
            keyGenerator.init(spec)
            keyGenerator.generateKey()
        } catch (_: GeneralSecurityException) {
            null
        } catch (_: Exception) {
            null
        }
    }
}
