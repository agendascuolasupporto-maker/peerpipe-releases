#include <dlfcn.h>
#include <jni.h>

#include <cstddef>
#include <cstdint>
#include <limits>
#include <mutex>

namespace {

constexpr jint kErrInvalidArg = -1;
constexpr jint kErrLibUnavailable = -100;
constexpr jsize kWakeUpPacketSize = 256;
constexpr jsize kDecodedWakeUpSize = 25;

using ValidateOpaqueIdFn = int32_t (*)(const char*);
using GetFileSizeFn = int32_t (*)(const char*, uint64_t*);
using ReadAtFn = int32_t (*)(const char*, uint64_t, uint32_t, uint8_t*, size_t*);
using DecryptWakeUpFn = int32_t (*)(const uint8_t*, size_t, uint8_t*, uint8_t*, uint64_t*);
using LastErrorFn = size_t (*)(uint8_t*, size_t);

struct RustSymbols {
    void* handle = nullptr;
    ValidateOpaqueIdFn validate_opaque_id = nullptr;
    GetFileSizeFn get_file_size = nullptr;
    ReadAtFn read_at = nullptr;
    DecryptWakeUpFn decrypt_wakeup = nullptr;
    LastErrorFn last_error = nullptr;
    bool ready = false;
};

std::mutex g_symbols_mutex;
RustSymbols g_symbols;

void secure_zero(void* ptr, size_t len) {
    if (ptr == nullptr || len == 0) {
        return;
    }
    volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
    while (len-- > 0) {
        *p++ = 0;
    }
}

bool ensure_rust_loaded() {
    std::lock_guard<std::mutex> lock(g_symbols_mutex);
    if (g_symbols.ready) {
        return true;
    }

    // Attach to the exact libcore_rust.so instance already loaded via System.loadLibrary
    // so the shared Rust RUNTIME state is preserved. Fall back to RTLD_NOW if needed.
    void* handle = dlopen("libcore_rust.so", RTLD_NOW | RTLD_NOLOAD);
    if (handle == nullptr) {
        handle = dlopen("libcore_rust.so", RTLD_NOW);
    }
    if (handle == nullptr) {
        return false;
    }

    auto validate_fn =
        reinterpret_cast<ValidateOpaqueIdFn>(dlsym(handle, "p2pvault_validate_opaque_id"));
    auto size_fn =
        reinterpret_cast<GetFileSizeFn>(dlsym(handle, "p2pvault_get_file_size"));
    auto read_fn =
        reinterpret_cast<ReadAtFn>(dlsym(handle, "p2pvault_read_at"));
    auto wakeup_fn =
        reinterpret_cast<DecryptWakeUpFn>(dlsym(handle, "p2pvault_decrypt_wakeup"));
    auto err_fn =
        reinterpret_cast<LastErrorFn>(dlsym(handle, "p2pvault_last_error"));

    if (validate_fn == nullptr || size_fn == nullptr || read_fn == nullptr ||
        wakeup_fn == nullptr || err_fn == nullptr) {
        dlclose(handle);
        return false;
    }

    g_symbols.handle = handle;
    g_symbols.validate_opaque_id = validate_fn;
    g_symbols.get_file_size = size_fn;
    g_symbols.read_at = read_fn;
    g_symbols.decrypt_wakeup = wakeup_fn;
    g_symbols.last_error = err_fn;
    g_symbols.ready = true;
    return true;
}

}  // namespace

extern "C" {

JNIEXPORT jint JNICALL
Java_com_p2pvault_p2pvault_1app_RustVaultBridge_nativeValidateOpaqueId(
    JNIEnv* env,
    jobject /* thiz */,
    jstring file_id_hex) {
    if (env == nullptr || file_id_hex == nullptr) {
        return kErrInvalidArg;
    }
    if (!ensure_rust_loaded()) {
        return kErrLibUnavailable;
    }

    const char* id_chars = env->GetStringUTFChars(file_id_hex, nullptr);
    if (id_chars == nullptr) {
        return kErrInvalidArg;
    }

    const int32_t rc = g_symbols.validate_opaque_id(id_chars);
    env->ReleaseStringUTFChars(file_id_hex, id_chars);
    return static_cast<jint>(rc);
}

JNIEXPORT jlong JNICALL
Java_com_p2pvault_p2pvault_1app_RustVaultBridge_nativeGetFileSize(
    JNIEnv* env,
    jobject /* thiz */,
    jstring file_id_hex) {
    if (env == nullptr || file_id_hex == nullptr) {
        return static_cast<jlong>(kErrInvalidArg);
    }
    if (!ensure_rust_loaded()) {
        return static_cast<jlong>(kErrLibUnavailable);
    }

    const char* id_chars = env->GetStringUTFChars(file_id_hex, nullptr);
    if (id_chars == nullptr) {
        return static_cast<jlong>(kErrInvalidArg);
    }

    uint64_t out_size = 0;
    const int32_t rc = g_symbols.get_file_size(id_chars, &out_size);
    env->ReleaseStringUTFChars(file_id_hex, id_chars);

    if (rc != 0) {
        return static_cast<jlong>(rc);
    }
    if (out_size > static_cast<uint64_t>(std::numeric_limits<jlong>::max())) {
        return static_cast<jlong>(kErrInvalidArg);
    }
    return static_cast<jlong>(out_size);
}

JNIEXPORT jint JNICALL
Java_com_p2pvault_p2pvault_1app_RustVaultBridge_nativeReadAt(
    JNIEnv* env,
    jobject /* thiz */,
    jstring file_id_hex,
    jlong offset,
    jint len,
    jbyteArray out_buf) {
    if (env == nullptr || file_id_hex == nullptr || out_buf == nullptr) {
        return kErrInvalidArg;
    }
    if (offset < 0 || len < 0) {
        return kErrInvalidArg;
    }
    const jsize array_len = env->GetArrayLength(out_buf);
    if (array_len < len) {
        return kErrInvalidArg;
    }
    if (len == 0) {
        return 0;
    }
    if (!ensure_rust_loaded()) {
        return kErrLibUnavailable;
    }

    const char* id_chars = env->GetStringUTFChars(file_id_hex, nullptr);
    if (id_chars == nullptr) {
        return kErrInvalidArg;
    }

    jbyte* elems = env->GetByteArrayElements(out_buf, nullptr);
    if (elems == nullptr) {
        env->ReleaseStringUTFChars(file_id_hex, id_chars);
        return kErrInvalidArg;
    }

    const size_t req_len = static_cast<size_t>(len);
    size_t actual_len = req_len;
    const int32_t rc = g_symbols.read_at(
        id_chars,
        static_cast<uint64_t>(offset),
        static_cast<uint32_t>(len),
        reinterpret_cast<uint8_t*>(elems),
        &actual_len);

    env->ReleaseStringUTFChars(file_id_hex, id_chars);

    if (rc != 0 || actual_len > req_len) {
        secure_zero(elems, req_len);
        env->ReleaseByteArrayElements(out_buf, elems, 0);
        return rc != 0 ? static_cast<jint>(rc) : kErrInvalidArg;
    }

    if (actual_len < req_len) {
        secure_zero(reinterpret_cast<uint8_t*>(elems) + actual_len, req_len - actual_len);
    }

    env->ReleaseByteArrayElements(out_buf, elems, 0);
    return static_cast<jint>(actual_len);
}

JNIEXPORT jint JNICALL
Java_com_p2pvault_p2pvault_1app_RustVaultBridge_nativeDecryptWakeUp(
    JNIEnv* env,
    jobject /* thiz */,
    jbyteArray packet,
    jbyteArray out_decoded) {
    if (env == nullptr || packet == nullptr || out_decoded == nullptr) {
        return kErrInvalidArg;
    }
    if (env->GetArrayLength(packet) != kWakeUpPacketSize) {
        return kErrInvalidArg;
    }
    if (env->GetArrayLength(out_decoded) < kDecodedWakeUpSize) {
        return kErrInvalidArg;
    }
    if (!ensure_rust_loaded()) {
        return kErrLibUnavailable;
    }

    uint8_t packet_copy[kWakeUpPacketSize];
    env->GetByteArrayRegion(
        packet,
        0,
        kWakeUpPacketSize,
        reinterpret_cast<jbyte*>(packet_copy));
    if (env->ExceptionCheck()) {
        secure_zero(packet_copy, sizeof(packet_copy));
        return kErrInvalidArg;
    }

    uint8_t kind = 0;
    uint8_t target_id[16];
    uint64_t epoch = 0;
    secure_zero(target_id, sizeof(target_id));

    const int32_t rc = g_symbols.decrypt_wakeup(
        packet_copy,
        sizeof(packet_copy),
        &kind,
        target_id,
        &epoch);

    secure_zero(packet_copy, sizeof(packet_copy));

    if (rc != 0) {
        secure_zero(target_id, sizeof(target_id));
        return static_cast<jint>(rc);
    }

    uint8_t encoded[kDecodedWakeUpSize];
    encoded[0] = kind;
    for (int i = 0; i < 8; ++i) {
        encoded[1 + i] = static_cast<uint8_t>((epoch >> (56 - i * 8)) & 0xFFu);
    }
    for (int i = 0; i < 16; ++i) {
        encoded[9 + i] = target_id[i];
    }

    env->SetByteArrayRegion(
        out_decoded,
        0,
        kDecodedWakeUpSize,
        reinterpret_cast<const jbyte*>(encoded));

    secure_zero(target_id, sizeof(target_id));
    secure_zero(encoded, sizeof(encoded));

    if (env->ExceptionCheck()) {
        return kErrInvalidArg;
    }
    return 0;
}

JNIEXPORT jstring JNICALL
Java_com_p2pvault_p2pvault_1app_RustVaultBridge_nativeLastError(
    JNIEnv* env,
    jobject /* thiz */) {
    if (env == nullptr || !ensure_rust_loaded()) {
        return env != nullptr ? env->NewStringUTF("") : nullptr;
    }
    uint8_t buf[256];
    secure_zero(buf, sizeof(buf));
    const size_t n = g_symbols.last_error(buf, sizeof(buf) - 1);
    const size_t safe_len = n < sizeof(buf) ? n : (sizeof(buf) - 1);
    buf[safe_len] = 0;
    jstring result = env->NewStringUTF(reinterpret_cast<const char*>(buf));
    secure_zero(buf, sizeof(buf));
    return result;
}

}  // extern "C"
