use std::cell::RefCell;
use std::ffi::{c_char, CStr};
use std::panic::{catch_unwind, AssertUnwindSafe};

use zeroize::Zeroizing;

use crate::api::{internal_decrypt_wakeup, internal_get_file_size, internal_read_at};
use crate::net::WAKEUP_PUSH_SIZE;
use crate::vault::validate_opaque_hex_id;

/// Maximum permitted plaintext read size per single C-ABI `p2pvault_read_at` call (16 MiB).
pub const MAX_FFI_READ_LEN: usize = 16 * 1024 * 1024;

/// FFI return codes (never leak secrets or plaintext filenames).
pub const FFI_OK: i32 = 0;
pub const FFI_ERR_INVALID_ARG: i32 = -1;
pub const FFI_ERR_OP_FAILED: i32 = -2;
pub const FFI_ERR_BUFFER_TOO_SMALL: i32 = -3;
pub const FFI_ERR_PANIC: i32 = -99;

thread_local! {
    static LAST_ERROR: RefCell<String> = const { RefCell::new(String::new()) };
}

fn set_last_error(msg: impl Into<String>) {
    LAST_ERROR.with(|slot| {
        if let Ok(mut guard) = slot.try_borrow_mut() {
            *guard = msg.into();
        }
    });
}

fn clear_last_error() {
    set_last_error(String::new());
}

/// Validates an opaque 16-byte hex `file_id` (anti path-traversal check).
///
/// # Safety
/// `id_ptr` must be null or point to a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn p2pvault_validate_opaque_id(id_ptr: *const c_char) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if id_ptr.is_null() {
            set_last_error("null id pointer");
            return FFI_ERR_INVALID_ARG;
        }
        let Ok(cstr) = (unsafe { CStr::from_ptr(id_ptr) }).to_str() else {
            set_last_error("invalid UTF-8 id");
            return FFI_ERR_INVALID_ARG;
        };
        match validate_opaque_hex_id(cstr) {
            Ok(_) => {
                clear_last_error();
                FFI_OK
            }
            Err(_) => {
                set_last_error("invalid opaque file id");
                FFI_ERR_INVALID_ARG
            }
        }
    }))
    .unwrap_or(FFI_ERR_PANIC)
}

/// Retrieves the authenticated plaintext byte size of a vault file.
///
/// # Safety
/// `file_id_hex` must be a valid NUL-terminated UTF-8 C string and `out_size` must be writable.
#[no_mangle]
pub unsafe extern "C" fn p2pvault_get_file_size(
    file_id_hex: *const c_char,
    out_size: *mut u64,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if file_id_hex.is_null() || out_size.is_null() {
            set_last_error("null pointer argument");
            return FFI_ERR_INVALID_ARG;
        }
        let Ok(cstr) = (unsafe { CStr::from_ptr(file_id_hex) }).to_str() else {
            set_last_error("invalid UTF-8 file id");
            return FFI_ERR_INVALID_ARG;
        };
        let Ok(file_id) = validate_opaque_hex_id(cstr) else {
            set_last_error("invalid opaque file id");
            return FFI_ERR_INVALID_ARG;
        };
        match internal_get_file_size(&file_id) {
            Ok(size) => {
                unsafe { *out_size = size };
                clear_last_error();
                FFI_OK
            }
            Err(_) => {
                set_last_error("vault file unavailable");
                FFI_ERR_OP_FAILED
            }
        }
    }))
    .unwrap_or(FFI_ERR_PANIC)
}

/// Reads and Poly1305-authenticates up to `len` plaintext bytes from `file_id_hex` at `offset`
/// into the caller-provided buffer `out_buf`. On entry `*out_len` must hold the capacity of
/// `out_buf`; on return it holds the actual byte count written (or required size on `-3`).
///
/// # Safety
/// `file_id_hex` must be a valid NUL-terminated C string, `out_len` must be a valid writable
/// pointer, and `out_buf` must be writable for `*out_len` bytes when non-empty.
#[no_mangle]
pub unsafe extern "C" fn p2pvault_read_at(
    file_id_hex: *const c_char,
    offset: u64,
    len: u32,
    out_buf: *mut u8,
    out_len: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if file_id_hex.is_null() || out_len.is_null() {
            set_last_error("null pointer argument");
            return FFI_ERR_INVALID_ARG;
        }
        let capacity = unsafe { *out_len };
        if (len as usize) > MAX_FFI_READ_LEN {
            set_last_error("requested read length exceeds limit");
            return FFI_ERR_INVALID_ARG;
        }
        if (len as usize) > capacity {
            unsafe { *out_len = len as usize };
            set_last_error("output buffer too small");
            return FFI_ERR_BUFFER_TOO_SMALL;
        }
        if capacity > 0 && out_buf.is_null() {
            set_last_error("null output buffer with non-zero capacity");
            return FFI_ERR_INVALID_ARG;
        }
        let Ok(cstr) = (unsafe { CStr::from_ptr(file_id_hex) }).to_str() else {
            set_last_error("invalid UTF-8 file id");
            return FFI_ERR_INVALID_ARG;
        };
        let Ok(file_id) = validate_opaque_hex_id(cstr) else {
            set_last_error("invalid opaque file id");
            return FFI_ERR_INVALID_ARG;
        };

        match internal_read_at(&file_id, offset, len as usize) {
            Ok(data) => {
                let data = Zeroizing::new(data);
                if data.len() > capacity {
                    unsafe { *out_len = data.len() };
                    set_last_error("output buffer too small");
                    return FFI_ERR_BUFFER_TOO_SMALL;
                }
                if !data.is_empty() {
                    let dst = unsafe { std::slice::from_raw_parts_mut(out_buf, data.len()) };
                    dst.copy_from_slice(&data);
                }
                unsafe { *out_len = data.len() };
                clear_last_error();
                FFI_OK
            }
            Err(_) => {
                set_last_error("vault read or authentication failed");
                FFI_ERR_OP_FAILED
            }
        }
    }))
    .unwrap_or(FFI_ERR_PANIC)
}

/// Decrypts a fixed-size 256-byte `WakeUpPush` packet using the unlocked node's `NodeDhKey`.
///
/// # Safety
/// - `packet_ptr` must be readable for `packet_len` bytes.
/// - `out_kind` and `out_epoch` must be valid writable pointers.
/// - `out_target_id` must be writable for exactly 16 bytes.
#[no_mangle]
pub unsafe extern "C" fn p2pvault_decrypt_wakeup(
    packet_ptr: *const u8,
    packet_len: usize,
    out_kind: *mut u8,
    out_target_id: *mut u8,
    out_epoch: *mut u64,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if packet_ptr.is_null()
            || out_kind.is_null()
            || out_target_id.is_null()
            || out_epoch.is_null()
        {
            set_last_error("null pointer argument");
            return FFI_ERR_INVALID_ARG;
        }
        if packet_len != WAKEUP_PUSH_SIZE {
            set_last_error("invalid wakeup push packet length");
            return FFI_ERR_INVALID_ARG;
        }
        let packet = unsafe { std::slice::from_raw_parts(packet_ptr, packet_len) };
        match internal_decrypt_wakeup(packet) {
            Ok((kind, target_id, epoch)) => {
                unsafe {
                    *out_kind = kind;
                    let dst = std::slice::from_raw_parts_mut(out_target_id, 16);
                    dst.copy_from_slice(&target_id);
                    *out_epoch = epoch;
                }
                clear_last_error();
                FFI_OK
            }
            Err(_) => {
                set_last_error("invalid wakeup push packet");
                FFI_ERR_OP_FAILED
            }
        }
    }))
    .unwrap_or(FFI_ERR_PANIC)
}

/// Copies the last thread-local safe error message (UTF-8, never containing secrets or filenames)
/// into `out_buf` and returns the number of bytes written (excluding any trailing NUL).
///
/// # Safety
/// If `buf_len > 0`, `out_buf` must be writable for `buf_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn p2pvault_last_error(out_buf: *mut u8, buf_len: usize) -> usize {
    catch_unwind(AssertUnwindSafe(|| {
        if out_buf.is_null() || buf_len == 0 {
            return 0;
        }
        LAST_ERROR.with(|slot| {
            let Ok(guard) = slot.try_borrow() else {
                return 0;
            };
            let bytes = guard.as_bytes();
            let to_copy = bytes.len().min(buf_len);
            if to_copy > 0 {
                let dst = unsafe { std::slice::from_raw_parts_mut(out_buf, to_copy) };
                dst.copy_from_slice(&bytes[..to_copy]);
            }
            to_copy
        })
    }))
    .unwrap_or(0)
}
