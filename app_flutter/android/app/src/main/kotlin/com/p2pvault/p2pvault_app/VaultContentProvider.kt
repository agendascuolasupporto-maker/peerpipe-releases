package com.p2pvault.p2pvault_app

import android.content.ContentProvider
import android.content.ContentResolver
import android.content.ContentValues
import android.content.Context
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.Handler
import android.os.HandlerThread
import android.os.ParcelFileDescriptor
import android.os.ProxyFileDescriptorCallback
import android.os.storage.StorageManager
import android.provider.OpenableColumns
import android.system.ErrnoException
import android.system.OsConstants
import java.io.FileNotFoundException
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap

/**
 * Strictly private, read-only `ContentProvider` serving decrypted vault file ranges
 * directly from RAM through `StorageManager.openProxyFileDescriptor()`.
 *
 * Security invariants:
 * - Declared with `android:exported="false"` and `android:grantUriPermissions="true"`.
 * - Zero plaintext bytes ever written to temporary storage on disk.
 * - Accepts only opaque URIs matching `content://<authority>/blob/<32-hex-chars>`.
 * - Rejects `..`, `/`, `\`, percent-encoding, unexpected queries/fragments, and write modes.
 * - Performs dual validation in Kotlin AND Rust (`p2pvault_validate_opaque_id`).
 */
class VaultContentProvider : ContentProvider() {

    private var proxyThread: HandlerThread? = null
    private var proxyHandler: Handler? = null
    private val threadLock = Any()

    override fun onCreate(): Boolean {
        ensureProxyHandler()
        return true
    }

    override fun shutdown() {
        synchronized(threadLock) {
            proxyThread?.quitSafely()
            proxyThread = null
            proxyHandler = null
        }
        clearMetadata()
        super.shutdown()
    }

    private fun ensureProxyHandler(): Handler {
        synchronized(threadLock) {
            proxyHandler?.let { return it }
            val thread = HandlerThread("P2PVaultProxyFd").apply { start() }
            val handler = Handler(thread.looper)
            proxyThread = thread
            proxyHandler = handler
            return handler
        }
    }

    override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor {
        // Strictly enforce read-only access ("r" only).
        if (mode != "r") {
            throw SecurityException("VaultContentProvider is strictly read-only")
        }

        val fileIdHex = extractValidatedFileId(uri)
        if (RustVaultBridge.getFileSize(fileIdHex) == null) {
            throw FileNotFoundException("Vault file unavailable")
        }

        val ctx = context ?: throw FileNotFoundException("Provider context unavailable")
        val storageManager = ctx.getSystemService(Context.STORAGE_SERVICE) as? StorageManager
            ?: throw FileNotFoundException("StorageManager unavailable")

        val callback = VaultProxyCallback(fileIdHex)
        return storageManager.openProxyFileDescriptor(
            ParcelFileDescriptor.MODE_READ_ONLY,
            callback,
            ensureProxyHandler(),
        )
    }

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?,
    ): Cursor {
        val fileIdHex = extractValidatedFileId(uri)
        val fileSize = RustVaultBridge.getFileSize(fileIdHex)
        val columns = if (projection != null && projection.isNotEmpty()) {
            projection
        } else {
            DEFAULT_PROJECTION
        }

        val cursor = MatrixCursor(columns, if (fileSize != null) 1 else 0)
        if (fileSize == null) {
            return cursor
        }

        val metadata = metadataMap[fileIdHex]
        val row = Array<Any?>(columns.size) { index ->
            when (columns[index]) {
                OpenableColumns.DISPLAY_NAME -> metadata?.displayName ?: fileIdHex
                OpenableColumns.SIZE -> fileSize
                else -> null
            }
        }
        cursor.addRow(row)
        return cursor
    }

    override fun getType(uri: Uri): String {
        val fileIdHex = extractValidatedFileId(uri)
        return metadataMap[fileIdHex]?.mimeType ?: DEFAULT_MIME_TYPE
    }

    override fun insert(uri: Uri, values: ContentValues?): Uri? {
        throw UnsupportedOperationException("VaultContentProvider is read-only")
    }

    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int {
        throw UnsupportedOperationException("VaultContentProvider is read-only")
    }

    override fun update(
        uri: Uri,
        values: ContentValues?,
        selection: String?,
        selectionArgs: Array<out String>?,
    ): Int {
        throw UnsupportedOperationException("VaultContentProvider is read-only")
    }

    /**
     * Strictly parses and validates an opaque vault content URI, returning the normalized
     * lowercase 32-char hex `file_id`.
     */
    private fun extractValidatedFileId(uri: Uri): String {
        val ctx = context ?: throw SecurityException("Provider context unavailable")
        val expectedAuthority = authority(ctx)

        if (uri.scheme != ContentResolver.SCHEME_CONTENT) {
            throw SecurityException("Invalid URI scheme")
        }
        if (uri.authority != expectedAuthority) {
            throw SecurityException("Invalid URI authority")
        }
        if (uri.encodedQuery != null || uri.query != null) {
            throw SecurityException("Unexpected URI query")
        }
        if (uri.encodedFragment != null || uri.fragment != null) {
            throw SecurityException("Unexpected URI fragment")
        }

        val rawPath = uri.encodedPath ?: throw SecurityException("Missing URI path")
        if (rawPath.contains('%') || rawPath.contains('\\') || rawPath.contains("..") || rawPath.contains('\u0000')) {
            throw SecurityException("Forbidden characters in URI path")
        }
        if (!ENCODED_PATH_REGEX.matches(rawPath)) {
            throw SecurityException("Invalid URI path structure")
        }

        val segments = uri.pathSegments
        if (segments == null || segments.size != 2 || segments[0] != PATH_SEGMENT_BLOB) {
            throw SecurityException("Invalid URI path segments")
        }

        val candidate = segments[1]
        if (!RustVaultBridge.isValidOpaqueFormat(candidate)) {
            throw SecurityException("Invalid opaque file ID format")
        }
        if (!RustVaultBridge.validateOpaqueId(candidate)) {
            throw SecurityException("Opaque file ID rejected by core")
        }
        return candidate.lowercase(Locale.ROOT)
    }

    /**
     * Zero-disk `ProxyFileDescriptorCallback` backed directly by `core_rust::p2pvault_read_at`.
     */
    private class VaultProxyCallback(
        private val fileIdHex: String,
    ) : ProxyFileDescriptorCallback() {

        override fun onGetSize(): Long {
            return RustVaultBridge.getFileSize(fileIdHex)
                ?: throw ErrnoException("fstat", OsConstants.EIO)
        }

        override fun onRead(offset: Long, size: Int, data: ByteArray): Int {
            if (offset < 0L || size < 0) {
                throw ErrnoException("read", OsConstants.EINVAL)
            }
            if (size == 0) {
                return 0
            }
            val requested = minOf(size, data.size)
            val bytesRead = RustVaultBridge.readAt(fileIdHex, offset, requested, data)
            if (bytesRead < 0) {
                data.fill(0)
                throw ErrnoException("read", OsConstants.EIO)
            }
            return bytesRead
        }

        override fun onWrite(offset: Long, size: Int, data: ByteArray): Int {
            throw ErrnoException("write", OsConstants.EROFS)
        }

        override fun onFsync() {
            throw ErrnoException("fsync", OsConstants.EROFS)
        }

        override fun onRelease() {
            // Nothing to delete: decrypted bytes are never written to disk.
        }
    }

    data class BlobMetadata(
        val mimeType: String,
        val displayName: String,
    )

    companion object {
        private const val AUTHORITY_SUFFIX = ".vaultprovider"
        private const val PATH_SEGMENT_BLOB = "blob"
        private const val DEFAULT_MIME_TYPE = "application/octet-stream"
        private const val MAX_DISPLAY_NAME_LEN = 128

        private val ENCODED_PATH_REGEX = Regex("^/blob/[0-9a-fA-F]{32}$")
        private val SAFE_MIME_REGEX = Regex("^[a-zA-Z0-9.+\\-]+/[a-zA-Z0-9.+\\-]+$")
        private val DEFAULT_PROJECTION = arrayOf(
            OpenableColumns.DISPLAY_NAME,
            OpenableColumns.SIZE,
        )

        private val metadataMap = ConcurrentHashMap<String, BlobMetadata>()

        fun authority(context: Context): String = "${context.packageName}$AUTHORITY_SUFFIX"

        fun isValidOpaqueId(fileIdHex: String): Boolean =
            RustVaultBridge.isValidOpaqueFormat(fileIdHex)

        fun buildContentUri(context: Context, fileIdHex: String): Uri {
            require(RustVaultBridge.isValidOpaqueFormat(fileIdHex)) {
                "Invalid opaque file ID"
            }
            val normalized = fileIdHex.lowercase(Locale.ROOT)
            return Uri.Builder()
                .scheme(ContentResolver.SCHEME_CONTENT)
                .authority(authority(context))
                .appendPath(PATH_SEGMENT_BLOB)
                .appendPath(normalized)
                .build()
        }

        fun registerBlobMetadata(
            fileIdHex: String,
            mimeType: String?,
            displayName: String?,
        ): BlobMetadata {
            require(RustVaultBridge.isValidOpaqueFormat(fileIdHex)) {
                "Invalid opaque file ID"
            }
            val normalizedId = fileIdHex.lowercase(Locale.ROOT)
            val safeMime = sanitizeMimeType(mimeType)
            val safeName = sanitizeDisplayName(displayName, normalizedId)
            val entry = BlobMetadata(mimeType = safeMime, displayName = safeName)
            metadataMap[normalizedId] = entry
            return entry
        }

        fun removeMetadata(fileIdHex: String) {
            if (RustVaultBridge.isValidOpaqueFormat(fileIdHex)) {
                metadataMap.remove(fileIdHex.lowercase(Locale.ROOT))
            }
        }

        fun clearMetadata() {
            metadataMap.clear()
        }

        fun sanitizeMimeType(raw: String?): String {
            val candidate = raw?.trim() ?: return DEFAULT_MIME_TYPE
            return if (SAFE_MIME_REGEX.matches(candidate)) candidate else DEFAULT_MIME_TYPE
        }

        fun sanitizeDisplayName(raw: String?, fallback: String): String {
            if (raw.isNullOrBlank()) return fallback
            val stripped = raw
                .replace('/', '_')
                .replace('\\', '_')
                .replace("..", "_")
                .filter { ch -> ch.code >= 0x20 && ch.code != 0x7F }
                .trim()
                .trimStart('.')
            if (stripped.isEmpty()) return fallback
            return if (stripped.length > MAX_DISPLAY_NAME_LEN) {
                stripped.substring(0, MAX_DISPLAY_NAME_LEN)
            } else {
                stripped
            }
        }
    }
}
