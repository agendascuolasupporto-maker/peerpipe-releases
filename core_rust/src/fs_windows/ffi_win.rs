//! Windows-specific C ABI entrypoints exported from `core_rust.dll`.
//!
//! All functions avoid panicking across FFI boundaries, never leak plaintext secrets or filenames,
//! and zeroize temporary plaintext buffers before returning.

use std::ffi::{c_char, CStr};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::sync::{LazyLock, Mutex};

use crate::api::{internal_get_file_size, internal_read_at};
use crate::ffi::{FFI_ERR_BUFFER_TOO_SMALL, FFI_ERR_INVALID_ARG, FFI_ERR_OP_FAILED, FFI_ERR_PANIC, FFI_OK};
use crate::fs_windows::dpapi::{DpapiKeystore, DPAPI_ENTROPY};
use crate::fs_windows::mount::{
    apply_current_user_only_acl, is_winfsp_installed, AclTempFallback, MountError,
};
use crate::vault::validate_opaque_hex_id;

static GLOBAL_FALLBACK: LazyLock<Mutex<Option<AclTempFallback>>> =
    LazyLock::new(|| Mutex::new(None));

/// Returns `1` if WinFsp is installed on this Windows machine, `0` otherwise.
#[no_mangle]
pub extern "C" fn p2pvault_win_is_winfsp_installed() -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if is_winfsp_installed() {
            1
        } else {
            0
        }
    }))
    .unwrap_or(0)
}

/// Protects `in_ptr[..in_len]` using Windows DPAPI (`CRYPTPROTECT_UI_FORBIDDEN`) with P2PVault's
/// application entropy. On entry `*out_len` holds `out_buf` capacity; on return it holds written
/// bytes (or required size when returning `FFI_ERR_BUFFER_TOO_SMALL`).
///
/// # Safety
/// - `out_len` must be a valid writable pointer.
/// - `in_ptr` must be readable for `in_len` bytes when `in_len > 0`.
/// - `out_buf` must be writable for `*out_len` bytes when `*out_len > 0`.
#[no_mangle]
pub unsafe extern "C" fn p2pvault_win_dpapi_protect(
    in_ptr: *const u8,
    in_len: usize,
    out_buf: *mut u8,
    out_len: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if out_len.is_null() || (in_len > 0 && in_ptr.is_null()) {
            return FFI_ERR_INVALID_ARG;
        }
        let capacity = unsafe { *out_len };
        if capacity > 0 && out_buf.is_null() {
            return FFI_ERR_INVALID_ARG;
        }
        let input = if in_len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(in_ptr, in_len) }
        };

        match DpapiKeystore::protect_bytes(input, DPAPI_ENTROPY) {
            Ok(protected) => {
                if protected.len() > capacity {
                    unsafe { *out_len = protected.len() };
                    return FFI_ERR_BUFFER_TOO_SMALL;
                }
                if !protected.is_empty() {
                    let dst = unsafe { std::slice::from_raw_parts_mut(out_buf, protected.len()) };
                    dst.copy_from_slice(&protected);
                }
                unsafe { *out_len = protected.len() };
                FFI_OK
            }
            Err(_) => FFI_ERR_OP_FAILED,
        }
    }))
    .unwrap_or(FFI_ERR_PANIC)
}

/// Unprotects a Windows DPAPI blob created by [`p2pvault_win_dpapi_protect`].
/// Zeroizes intermediate plaintext allocations before returning.
///
/// # Safety
/// - `in_ptr` must be readable for `in_len` bytes.
/// - `out_len` must be a valid writable pointer.
/// - `out_buf` must be writable for `*out_len` bytes when `*out_len > 0`.
#[no_mangle]
pub unsafe extern "C" fn p2pvault_win_dpapi_unprotect(
    in_ptr: *const u8,
    in_len: usize,
    out_buf: *mut u8,
    out_len: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if in_ptr.is_null() || in_len == 0 || out_len.is_null() {
            return FFI_ERR_INVALID_ARG;
        }
        let capacity = unsafe { *out_len };
        if capacity > 0 && out_buf.is_null() {
            return FFI_ERR_INVALID_ARG;
        }
        let input = unsafe { std::slice::from_raw_parts(in_ptr, in_len) };

        match DpapiKeystore::unprotect_bytes(input, DPAPI_ENTROPY) {
            Ok(plain) => {
                if plain.len() > capacity {
                    unsafe { *out_len = plain.len() };
                    return FFI_ERR_BUFFER_TOO_SMALL;
                }
                if !plain.is_empty() {
                    let dst = unsafe { std::slice::from_raw_parts_mut(out_buf, plain.len()) };
                    dst.copy_from_slice(&plain);
                }
                unsafe { *out_len = plain.len() };
                FFI_OK
            }
            Err(_) => FFI_ERR_OP_FAILED,
        }
    }))
    .unwrap_or(FFI_ERR_PANIC)
}

/// Streams a decrypted vault file into the global ACL-protected `%TEMP%` fallback directory.
/// Requires `user_ack_fallback != 0`. Writes the resulting UTF-8 absolute path into
/// `out_path_utf8` and its byte length (without NUL) into `*out_path_len`.
///
/// # Safety
/// - `file_id_hex` must be a valid NUL-terminated UTF-8 C string.
/// - `display_name_utf8` may be null or a valid NUL-terminated UTF-8 C string.
/// - `out_path_len` must be a valid writable pointer.
/// - `out_path_utf8` must be writable for `*out_path_len` bytes when `*out_path_len > 0`.
#[no_mangle]
pub unsafe extern "C" fn p2pvault_win_open_fallback(
    file_id_hex: *const c_char,
    display_name_utf8: *const c_char,
    user_ack_fallback: i32,
    out_path_utf8: *mut u8,
    out_path_len: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if user_ack_fallback == 0 {
            return FFI_ERR_INVALID_ARG;
        }
        if file_id_hex.is_null() || out_path_len.is_null() {
            return FFI_ERR_INVALID_ARG;
        }
        let capacity = unsafe { *out_path_len };
        if capacity > 0 && out_path_utf8.is_null() {
            return FFI_ERR_INVALID_ARG;
        }
        let Ok(id_str) = (unsafe { CStr::from_ptr(file_id_hex) }).to_str() else {
            return FFI_ERR_INVALID_ARG;
        };
        let Ok(file_id) = validate_opaque_hex_id(id_str) else {
            return FFI_ERR_INVALID_ARG;
        };
        let display_name = if display_name_utf8.is_null() {
            ""
        } else {
            (unsafe { CStr::from_ptr(display_name_utf8) })
                .to_str()
                .unwrap_or("")
        };

        let Ok(total_size) = internal_get_file_size(&file_id) else {
            return FFI_ERR_OP_FAILED;
        };

        let Ok(mut guard) = GLOBAL_FALLBACK.lock() else {
            return FFI_ERR_OP_FAILED;
        };
        if guard.is_none() {
            match AclTempFallback::create_session_dir() {
                Ok(fb) => *guard = Some(fb),
                Err(_) => return FFI_ERR_OP_FAILED,
            }
        }
        let Some(fb) = guard.as_mut() else {
            return FFI_ERR_OP_FAILED;
        };

        let normalized_hex = hex::encode(file_id);
        let written_path = match fb.write_from_chunk_fn(
            &normalized_hex,
            display_name,
            total_size,
            true,
            |offset, len| {
                internal_read_at(&file_id, offset, len)
                    .map_err(|_| MountError::NotFound)
            },
        ) {
            Ok(p) => p,
            Err(_) => return FFI_ERR_OP_FAILED,
        };

        let path_str = written_path.to_string_lossy();
        let path_bytes = path_str.as_bytes();
        if path_bytes.len() > capacity {
            unsafe { *out_path_len = path_bytes.len() };
            return FFI_ERR_BUFFER_TOO_SMALL;
        }
        if !path_bytes.is_empty() {
            let dst = unsafe { std::slice::from_raw_parts_mut(out_path_utf8, path_bytes.len()) };
            dst.copy_from_slice(path_bytes);
        }
        unsafe { *out_path_len = path_bytes.len() };
        FFI_OK
    }))
    .unwrap_or(FFI_ERR_PANIC)
}

/// Securely wipes and removes all temporary fallback files and the session directory.
#[no_mangle]
pub extern "C" fn p2pvault_win_cleanup_temp() -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let Ok(mut guard) = GLOBAL_FALLBACK.lock() else {
            return FFI_ERR_OP_FAILED;
        };
        if let Some(mut fb) = guard.take() {
            let _ = fb.cleanup();
        }
        FFI_OK
    }))
    .unwrap_or(FFI_ERR_PANIC)
}

/// Applies a protected current-user-only DACL to an existing file or directory.
///
/// # Safety
/// `path_utf8` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn p2pvault_win_protect_path_acl(
    path_utf8: *const c_char,
    is_directory: i32,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if path_utf8.is_null() {
            return FFI_ERR_INVALID_ARG;
        }
        let Ok(s) = (unsafe { CStr::from_ptr(path_utf8) }).to_str() else {
            return FFI_ERR_INVALID_ARG;
        };
        match apply_current_user_only_acl(Path::new(s), is_directory != 0) {
            Ok(()) => FFI_OK,
            Err(_) => FFI_ERR_OP_FAILED,
        }
    }))
    .unwrap_or(FFI_ERR_PANIC)
}
