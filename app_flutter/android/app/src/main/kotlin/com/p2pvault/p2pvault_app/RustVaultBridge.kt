package com.p2pvault.p2pvault_app

/**
 * Thin JNI bridge to `libcore_rust.so` via `libp2pvault_jni.so`.
 *
 * Security invariants:
 * - Zero logging of keys, secrets, tokens, or plaintext filenames.
 * - Opaque file IDs are validated both in Kotlin (strict 32-hex regex) and Rust.
 * - Reads happen strictly in memory (`p2pvault_read_at`) with Poly1305 verification.
 * - WakeUpPush packets must be fixed-size 256 bytes.
 */
object RustVaultBridge {
    const val WAKEUP_PACKET_SIZE = 256
    private const val DECODED_WAKEUP_SIZE = 25
    private const val ERR_INVALID_ARG = -1
    private const val ERR_LIB_UNAVAILABLE = -100

    private val OPAQUE_HEX_REGEX = Regex("^[0-9a-fA-F]{32}$")

    @Volatile
    private var nativeLoaded: Boolean = false

    init {
        nativeLoaded = try {
            System.loadLibrary("core_rust")
            System.loadLibrary("p2pvault_jni")
            true
        } catch (_: UnsatisfiedLinkError) {
            false
        } catch (_: SecurityException) {
            false
        }
    }

    enum class WakeUpKind(val wireValue: Int) {
        FILE_OFFER(1),
        GROUP_OFFER(2),
        GROUP_CONTROL(3),
        PING(4);

        companion object {
            fun fromWire(value: Int): WakeUpKind? = entries.firstOrNull { it.wireValue == value }
        }
    }

    data class WakeUpResult(
        val kind: WakeUpKind,
        val targetIdHex: String,
        val groupEpoch: Long,
    )

    fun isAvailable(): Boolean = nativeLoaded

    /**
     * Pure format check for opaque 16-byte (32 hex chars) IDs.
     * Rejects `..`, `/`, `\`, `%`, whitespace, query chars, and any wrong length.
     */
    fun isValidOpaqueFormat(fileIdHex: String): Boolean = OPAQUE_HEX_REGEX.matches(fileIdHex)

    /**
     * Dual validation: strict Kotlin regex AND Rust `p2pvault_validate_opaque_id`.
     * Fails closed when the native library is unavailable.
     */
    fun validateOpaqueId(fileIdHex: String): Boolean {
        if (!isValidOpaqueFormat(fileIdHex)) return false
        if (!nativeLoaded) return false
        return try {
            nativeValidateOpaqueId(fileIdHex) == 0
        } catch (_: UnsatisfiedLinkError) {
            false
        }
    }

    /**
     * Returns the authenticated plaintext byte length of a vault blob, or `null` if unavailable.
     */
    fun getFileSize(fileIdHex: String): Long? {
        if (!validateOpaqueId(fileIdHex)) return null
        return try {
            val size = nativeGetFileSize(fileIdHex)
            if (size >= 0L) size else null
        } catch (_: UnsatisfiedLinkError) {
            null
        }
    }

    /**
     * Reads and Poly1305-authenticates up to `len` bytes from `offset` directly into `outBuf`.
     * Returns the number of bytes written (`>= 0`, where `0` means EOF) or a negative error code.
     */
    fun readAt(fileIdHex: String, offset: Long, len: Int, outBuf: ByteArray): Int {
        if (offset < 0L || len < 0 || len > outBuf.size) return ERR_INVALID_ARG
        if (!validateOpaqueId(fileIdHex)) return ERR_INVALID_ARG
        if (len == 0) return 0
        return try {
            nativeReadAt(fileIdHex, offset, len, outBuf)
        } catch (_: UnsatisfiedLinkError) {
            ERR_LIB_UNAVAILABLE
        }
    }

    /**
     * Decrypts a fixed-size 256-byte `WakeUpPush` envelope using the unlocked node DH key.
     * Returns `null` if size != 256, library unavailable, node locked, or AEAD auth fails.
     */
    fun decryptWakeUp(packet: ByteArray): WakeUpResult? {
        if (packet.size != WAKEUP_PACKET_SIZE) return null
        if (!nativeLoaded) return null

        val decoded = ByteArray(DECODED_WAKEUP_SIZE)
        return try {
            val rc = nativeDecryptWakeUp(packet, decoded)
            if (rc != 0) return null

            val kind = WakeUpKind.fromWire(decoded[0].toInt() and 0xFF) ?: return null
            var epoch = 0L
            for (i in 0 until 8) {
                epoch = (epoch shl 8) or (decoded[1 + i].toLong() and 0xFFL)
            }
            val hexChars = CharArray(32)
            val alphabet = "0123456789abcdef"
            for (i in 0 until 16) {
                val b = decoded[9 + i].toInt() and 0xFF
                hexChars[i * 2] = alphabet[b ushr 4]
                hexChars[i * 2 + 1] = alphabet[b and 0x0F]
            }
            WakeUpResult(
                kind = kind,
                targetIdHex = String(hexChars),
                groupEpoch = epoch,
            )
        } catch (_: UnsatisfiedLinkError) {
            null
        } finally {
            decoded.fill(0)
        }
    }

    /**
     * Retrieves the last thread-local safe error message from Rust (never contains secrets).
     */
    fun lastError(): String {
        if (!nativeLoaded) return "native library unavailable"
        return try {
            nativeLastError() ?: ""
        } catch (_: UnsatisfiedLinkError) {
            "native library unavailable"
        }
    }

    private external fun nativeValidateOpaqueId(fileIdHex: String): Int
    private external fun nativeGetFileSize(fileIdHex: String): Long
    private external fun nativeReadAt(fileIdHex: String, offset: Long, len: Int, outBuf: ByteArray): Int
    private external fun nativeDecryptWakeUp(packet: ByteArray, outDecoded: ByteArray): Int
    private external fun nativeLastError(): String?
}
