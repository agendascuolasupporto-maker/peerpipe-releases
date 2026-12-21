//! Windows DPAPI wrapper for protecting `DeviceRootSeed` and sensitive blobs.
//!
//! Uses direct minimal FFI bindings to `crypt32.dll` and `kernel32.dll` with zero extra crate
//! dependencies. All decrypted buffers are zeroized in RAM before being freed.

use std::ffi::c_void;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::ptr;

use thiserror::Error;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::DeviceRootSeed;

/// Application-specific DPAPI entropy binding protected blobs to P2PVault v1.
pub const DPAPI_ENTROPY: &[u8] = b"p2pvault/dpapi/v1";

const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

#[repr(C)]
struct DataBlob {
    cb_data: u32,
    pb_data: *mut u8,
}

#[link(name = "crypt32")]
extern "system" {
    fn CryptProtectData(
        p_data_in: *const DataBlob,
        sz_data_descr: *const u16,
        p_optional_entropy: *const DataBlob,
        pv_reserved: *mut c_void,
        p_prompt_struct: *const c_void,
        dw_flags: u32,
        p_data_out: *mut DataBlob,
    ) -> i32;

    fn CryptUnprotectData(
        p_data_in: *const DataBlob,
        ppsz_data_descr: *mut *mut u16,
        p_optional_entropy: *const DataBlob,
        pv_reserved: *mut c_void,
        p_prompt_struct: *const c_void,
        dw_flags: u32,
        p_data_out: *mut DataBlob,
    ) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    fn GetLastError() -> u32;
}

/// Typed errors returned by Windows DPAPI operations.
#[derive(Debug, Error)]
pub enum DpapiError {
    #[error("input data exceeds DPAPI 32-bit length limit")]
    InputTooLarge,

    #[error("DPAPI protect failed (win32 error {0})")]
    ProtectFailed(u32),

    #[error("DPAPI unprotect failed (win32 error {0})")]
    UnprotectFailed(u32),

    #[error("invalid decrypted seed length: expected 32 bytes, got {0}")]
    InvalidSeedLength(usize),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// RAII guard for buffers allocated by `crypt32.dll` (`LocalAlloc`), optionally zeroizing the
/// plaintext contents before releasing via `LocalFree`.
struct LocalBlobGuard {
    ptr: *mut u8,
    len: usize,
    zeroize_on_drop: bool,
}

impl LocalBlobGuard {
    fn new(ptr: *mut u8, len: usize, zeroize_on_drop: bool) -> Self {
        Self {
            ptr,
            len,
            zeroize_on_drop,
        }
    }

    fn as_slice(&self) -> &[u8] {
        if self.ptr.is_null() || self.len == 0 {
            &[]
        } else {
            // Safety: `ptr` was returned by `CryptProtectData`/`CryptUnprotectData` with length `len`.
            unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
        }
    }
}

impl Drop for LocalBlobGuard {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            if self.zeroize_on_drop && self.len > 0 {
                // Safety: buffer is exclusively owned by this guard and writable for `len` bytes.
                let slice = unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) };
                slice.zeroize();
            }
            // Safety: buffer was allocated by Windows LocalAlloc via crypt32.
            unsafe {
                LocalFree(self.ptr.cast::<c_void>());
            }
            self.ptr = ptr::null_mut();
            self.len = 0;
        }
    }
}

/// High-level Windows DPAPI keystore scoped to the current OS user profile.
pub struct DpapiKeystore;

impl DpapiKeystore {
    /// Protects arbitrary bytes with Windows DPAPI (`CRYPTPROTECT_UI_FORBIDDEN`) and the given
    /// optional entropy slice.
    pub fn protect_bytes(plaintext: &[u8], entropy: &[u8]) -> Result<Vec<u8>, DpapiError> {
        let in_len = u32::try_from(plaintext.len()).map_err(|_| DpapiError::InputTooLarge)?;
        let entropy_len = u32::try_from(entropy.len()).map_err(|_| DpapiError::InputTooLarge)?;

        let data_in = DataBlob {
            cb_data: in_len,
            // Win32 CryptProtectData does not mutate `p_data_in`.
            pb_data: plaintext.as_ptr().cast_mut(),
        };
        let entropy_blob = DataBlob {
            cb_data: entropy_len,
            pb_data: entropy.as_ptr().cast_mut(),
        };
        let entropy_ptr = if entropy.is_empty() {
            ptr::null()
        } else {
            &entropy_blob
        };

        let mut data_out = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };

        // Safety: pointers reference valid stack/slice memory for the duration of the synchronous call.
        let ok = unsafe {
            CryptProtectData(
                &data_in,
                ptr::null(),
                entropy_ptr,
                ptr::null_mut(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut data_out,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(DpapiError::ProtectFailed(err));
        }

        let guard = LocalBlobGuard::new(data_out.pb_data, data_out.cb_data as usize, false);
        Ok(guard.as_slice().to_vec())
    }

    /// Unprotects a DPAPI blob created for the current user and matching entropy.
    /// The returned buffer is wrapped in [`Zeroizing`] and the temporary Win32 allocation is
    /// zeroized before `LocalFree`.
    pub fn unprotect_bytes(
        ciphertext: &[u8],
        entropy: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, DpapiError> {
        if ciphertext.is_empty() {
            return Err(DpapiError::UnprotectFailed(0));
        }
        let in_len = u32::try_from(ciphertext.len()).map_err(|_| DpapiError::InputTooLarge)?;
        let entropy_len = u32::try_from(entropy.len()).map_err(|_| DpapiError::InputTooLarge)?;

        let data_in = DataBlob {
            cb_data: in_len,
            pb_data: ciphertext.as_ptr().cast_mut(),
        };
        let entropy_blob = DataBlob {
            cb_data: entropy_len,
            pb_data: entropy.as_ptr().cast_mut(),
        };
        let entropy_ptr = if entropy.is_empty() {
            ptr::null()
        } else {
            &entropy_blob
        };

        let mut data_out = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };

        // Safety: pointers reference valid stack/slice memory for the duration of the synchronous call.
        let ok = unsafe {
            CryptUnprotectData(
                &data_in,
                ptr::null_mut(),
                entropy_ptr,
                ptr::null_mut(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut data_out,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(DpapiError::UnprotectFailed(err));
        }

        let guard = LocalBlobGuard::new(data_out.pb_data, data_out.cb_data as usize, true);
        Ok(Zeroizing::new(guard.as_slice().to_vec()))
    }

    /// Protects a 32-byte `DeviceRootSeed` using the default P2PVault DPAPI entropy.
    pub fn protect_seed(seed: &DeviceRootSeed) -> Result<Vec<u8>, DpapiError> {
        Self::protect_seed_with_entropy(seed, DPAPI_ENTROPY)
    }

    /// Protects a 32-byte `DeviceRootSeed` using caller-supplied entropy.
    pub fn protect_seed_with_entropy(
        seed: &DeviceRootSeed,
        entropy: &[u8],
    ) -> Result<Vec<u8>, DpapiError> {
        Self::protect_bytes(seed.as_bytes(), entropy)
    }

    /// Unprotects a 32-byte `DeviceRootSeed` using the default P2PVault DPAPI entropy.
    pub fn unprotect_seed(protected: &[u8]) -> Result<DeviceRootSeed, DpapiError> {
        Self::unprotect_seed_with_entropy(protected, DPAPI_ENTROPY)
    }

    /// Unprotects a 32-byte `DeviceRootSeed` using caller-supplied entropy.
    pub fn unprotect_seed_with_entropy(
        protected: &[u8],
        entropy: &[u8],
    ) -> Result<DeviceRootSeed, DpapiError> {
        let plain = Self::unprotect_bytes(protected, entropy)?;
        if plain.len() != 32 {
            return Err(DpapiError::InvalidSeedLength(plain.len()));
        }
        let mut raw = Zeroizing::new([0u8; 32]);
        raw.copy_from_slice(&plain);
        Ok(DeviceRootSeed::from_bytes(*raw))
    }

    /// Protects and atomically writes `seed` to `path` (only the DPAPI ciphertext hits disk).
    pub fn save_protected_seed(path: &Path, seed: &DeviceRootSeed) -> Result<(), DpapiError> {
        let protected = Self::protect_seed(seed)?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;

        let tmp = parent.join(format!(".seed-{}.dpapi.tmp", Uuid::new_v4()));
        let write_res = (|| -> Result<(), std::io::Error> {
            let mut file = File::create(&tmp)?;
            file.write_all(&protected)?;
            file.flush()?;
            file.sync_all()?;
            Ok(())
        })();

        match write_res {
            Ok(()) => {
                if let Err(err) = fs::rename(&tmp, path) {
                    let _ = fs::remove_file(&tmp);
                    return Err(DpapiError::Io(err));
                }
                Ok(())
            }
            Err(err) => {
                let _ = fs::remove_file(&tmp);
                Err(DpapiError::Io(err))
            }
        }
    }

    /// Reads and unprotects a DPAPI-protected `DeviceRootSeed` from `path`.
    pub fn load_protected_seed(path: &Path) -> Result<DeviceRootSeed, DpapiError> {
        let protected = fs::read(path)?;
        Self::unprotect_seed(&protected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_roundtrip_and_differs_from_plaintext() -> Result<(), Box<dyn std::error::Error>> {
        let seed = DeviceRootSeed::from_bytes([0x5Au8; 32]);
        let protected = DpapiKeystore::protect_seed(&seed)?;

        assert!(!protected.is_empty());
        assert_ne!(protected.as_slice(), seed.as_bytes());
        assert!(
            !protected
                .windows(seed.as_bytes().len())
                .any(|w| w == seed.as_bytes()),
            "plaintext seed must not appear inside DPAPI blob"
        );

        let recovered = DpapiKeystore::unprotect_seed(&protected)?;
        assert_eq!(recovered.as_bytes(), seed.as_bytes());
        Ok(())
    }

    #[test]
    fn dpapi_rejects_wrong_entropy_and_corrupted_data() -> Result<(), Box<dyn std::error::Error>> {
        let seed = DeviceRootSeed::from_bytes([0xA5u8; 32]);
        let protected = DpapiKeystore::protect_seed_with_entropy(&seed, b"entropy-a")?;

        assert!(DpapiKeystore::unprotect_seed_with_entropy(&protected, b"entropy-b").is_err());

        let mut corrupted = protected.clone();
        if let Some(last) = corrupted.last_mut() {
            *last ^= 0xFF;
        }
        assert!(DpapiKeystore::unprotect_seed_with_entropy(&corrupted, b"entropy-a").is_err());
        assert!(DpapiKeystore::unprotect_seed(&[]).is_err());
        Ok(())
    }

    #[test]
    fn dpapi_save_and_load_file_roundtrip() -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("p2pvault_dpapi_test_{}", Uuid::new_v4()));
        let path = dir.join("seed.dpapi");
        let seed = DeviceRootSeed::generate();

        DpapiKeystore::save_protected_seed(&path, &seed)?;
        let raw_on_disk = fs::read(&path)?;
        assert_ne!(raw_on_disk.as_slice(), seed.as_bytes());

        let loaded = DpapiKeystore::load_protected_seed(&path)?;
        assert_eq!(loaded.as_bytes(), seed.as_bytes());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
