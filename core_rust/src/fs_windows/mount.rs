//! Windows read-only WinFsp adapter and automatic ACL-protected temporary fallback.
//!
//! Security invariants:
//! - WinFsp mounts are strictly read-only and serve authenticated plaintext bytes directly from
//!   `VaultBlobReader::read_at(offset, len)` without writing plaintext to disk.
//! - When WinFsp is not installed, [`AclTempFallback`] creates a unique session directory under
//!   `%TEMP%`, applies a protected DACL granting access exclusively to the current user SID via
//!   Win32 `SetNamedSecurityInfoW` (no external process spawning), requires explicit
//!   `user_ack_temp_fallback == true`, and securely wipes + deletes files on `cleanup()` / `Drop`.
//! - All file identifiers are validated with [`validate_opaque_hex_id`] to prevent path traversal.

use std::collections::HashMap;
use std::ffi::c_void;
use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::{Arc, Mutex};

use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::VaultError;
use crate::vault::{validate_opaque_hex_id, VaultBlobReader, CHUNK_SIZE};

const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_USER_CLASS: u32 = 1;
const SE_FILE_OBJECT: u32 = 1;
const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
const FILE_ALL_ACCESS: u32 = 0x001F_01FF;
const SET_ACCESS: i32 = 2;
const NO_INHERITANCE: u32 = 0x0;
const SUB_CONTAINERS_AND_OBJECTS_INHERIT: u32 = 0x3;
const TRUSTEE_IS_SID: i32 = 0;
const TRUSTEE_IS_USER: i32 = 1;
const NO_MULTIPLE_TRUSTEE: i32 = 0;

const KEY_READ: u32 = 0x20019;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const HKEY_LOCAL_MACHINE: isize = 0x8000_0002_u32 as isize;
const LOAD_LIBRARY_SEARCH_DEFAULT_DIRS: u32 = 0x0000_1000;

#[repr(C)]
struct SidAndAttributes {
    sid: *mut c_void,
    attributes: u32,
}

#[repr(C)]
struct TokenUser {
    user: SidAndAttributes,
}

#[repr(C)]
struct TrusteeW {
    p_multiple_trustee: *mut TrusteeW,
    multiple_trustee_operation: i32,
    trustee_form: i32,
    trustee_type: i32,
    ptstr_name: *mut u16,
}

#[repr(C)]
struct ExplicitAccessW {
    grf_access_permissions: u32,
    grf_access_mode: i32,
    grf_inheritance: u32,
    trustee: TrusteeW,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> isize;
    fn CloseHandle(h_object: isize) -> i32;
    fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    fn GetLastError() -> u32;
    fn LoadLibraryExW(
        lp_lib_file_name: *const u16,
        h_file: *mut c_void,
        dw_flags: u32,
    ) -> *mut c_void;
    fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
}

#[link(name = "advapi32")]
extern "system" {
    fn OpenProcessToken(
        process_handle: isize,
        desired_access: u32,
        token_handle: *mut isize,
    ) -> i32;

    fn GetTokenInformation(
        token_handle: isize,
        token_information_class: u32,
        token_information: *mut c_void,
        token_information_length: u32,
        return_length: *mut u32,
    ) -> i32;

    fn SetEntriesInAclW(
        c_count_of_explicit_entries: u32,
        p_list_of_explicit_entries: *const ExplicitAccessW,
        old_acl: *mut c_void,
        new_acl: *mut *mut c_void,
    ) -> u32;

    fn SetNamedSecurityInfoW(
        p_object_name: *mut u16,
        object_type: u32,
        security_info: u32,
        psid_owner: *mut c_void,
        psid_group: *mut c_void,
        p_dacl: *mut c_void,
        p_sacl: *mut c_void,
    ) -> u32;

    fn RegOpenKeyExW(
        h_key: isize,
        lp_sub_key: *const u16,
        ul_options: u32,
        sam_desired: u32,
        phk_result: *mut isize,
    ) -> i32;

    fn RegQueryValueExW(
        h_key: isize,
        lp_value_name: *const u16,
        lp_reserved: *mut u32,
        lp_type: *mut u32,
        lp_data: *mut u8,
        lpcb_data: *mut u32,
    ) -> i32;

    fn RegCloseKey(h_key: isize) -> i32;
}

struct HandleGuard(isize);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if self.0 != 0 && self.0 != -1 {
            // Safety: handle owned exclusively by this guard.
            unsafe {
                CloseHandle(self.0);
            }
            self.0 = 0;
        }
    }
}

struct RegKeyGuard(isize);

impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            // Safety: registry handle owned exclusively by this guard.
            unsafe {
                RegCloseKey(self.0);
            }
            self.0 = 0;
        }
    }
}

struct LocalPtrGuard(*mut c_void);

impl Drop for LocalPtrGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // Safety: pointer allocated via LocalAlloc / SetEntriesInAclW.
            unsafe {
                LocalFree(self.0);
            }
            self.0 = ptr::null_mut();
        }
    }
}

/// Typed errors returned by the Windows mount and fallback subsystem.
#[derive(Debug, Error)]
pub enum MountError {
    #[error("operation rejected: virtual vault mount is strictly read-only")]
    ReadOnly,

    #[error("invalid opaque file identifier")]
    InvalidFileId,

    #[error("file not registered in virtual mount provider")]
    NotFound,

    #[error("temporary ACL fallback requires explicit user acknowledgment")]
    FallbackNotAcknowledged,

    #[error("failed to apply user-only Windows ACL (error {0})")]
    AclFailed(u32),

    #[error("internal mount state lock poisoned")]
    LockPoisoned,

    #[error("vault read error: {0}")]
    Vault(#[from] VaultError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Describes which backend handled opening a vault file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountMode {
    WinFspReadOnly,
    AclTempFallback,
}

/// Entry exposed by [`WinFspReadOnlyProvider`].
#[derive(Debug, Clone)]
pub struct WinFspEntry {
    pub file_id_hex: String,
    pub virtual_name: String,
    pub size: u64,
    pub read_only: bool,
}

/// Result returned when opening a vault file via [`VaultMountManager`].
#[derive(Debug, Clone)]
pub struct MountedFileHandle {
    pub file_id_hex: String,
    pub virtual_name: String,
    pub mode: MountMode,
    pub used_fallback: bool,
    pub fallback_path: Option<PathBuf>,
}

/// Guard representing a temporary plaintext file created inside an ACL-restricted session dir.
pub struct TempFileGuard {
    path: PathBuf,
    cleaned: bool,
}

impl TempFileGuard {
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Securely zeroes and removes the temporary file from disk.
    pub fn cleanup(&mut self) -> Result<(), MountError> {
        if self.cleaned {
            return Ok(());
        }
        secure_wipe_and_remove(&self.path)?;
        self.cleaned = true;
        Ok(())
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if !self.cleaned {
            let _ = secure_wipe_and_remove(&self.path);
            self.cleaned = true;
        }
    }
}

/// Checks whether the WinFsp driver runtime DLL is installed on this Windows host.
///
/// Does not require the WinFsp SDK at compile time and never panics.
pub fn is_winfsp_installed() -> bool {
    let dll_name = if cfg!(target_pointer_width = "64") {
        "winfsp-x64.dll"
    } else {
        "winfsp-x86.dll"
    };

    // 1. Standard installation directories.
    let candidate_paths = [
        format!(r"C:\Program Files (x86)\WinFsp\bin\{dll_name}"),
        format!(r"C:\Program Files\WinFsp\bin\{dll_name}"),
    ];
    for candidate in &candidate_paths {
        if Path::new(candidate).is_file() {
            return true;
        }
    }

    // 2. Standard registry keys written by the WinFsp installer.
    let reg_keys = [
        r"SOFTWARE\WOW6432Node\WinFsp",
        r"SOFTWARE\WinFsp",
    ];
    for subkey in &reg_keys {
        if let Some(install_dir) = read_hklm_string(subkey, "InstallDir") {
            let dll_path = Path::new(install_dir.trim_end_matches(['\\', '/']))
                .join("bin")
                .join(dll_name);
            if dll_path.is_file() {
                return true;
            }
        }
    }

    // 3. Safe system search path probe via LoadLibraryExW (avoids CWD hijacking).
    probe_winfsp_dll(dll_name)
}

fn probe_winfsp_dll(dll_name: &str) -> bool {
    let wide = to_wide_nul(dll_name);
    // Safety: `wide` is NUL-terminated and valid for the duration of the call.
    let module = unsafe { LoadLibraryExW(wide.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_DEFAULT_DIRS) };
    if module.is_null() {
        false
    } else {
        unsafe {
            FreeLibrary(module);
        }
        true
    }
}

fn read_hklm_string(subkey: &str, value_name: &str) -> Option<String> {
    let wide_subkey = to_wide_nul(subkey);
    let wide_value = to_wide_nul(value_name);
    let mut hkey: isize = 0;

    // Safety: NUL-terminated strings; handle wrapped in RegKeyGuard.
    let open_status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            wide_subkey.as_ptr(),
            0,
            KEY_READ,
            &mut hkey,
        )
    };
    if open_status != 0 || hkey == 0 {
        return None;
    }
    let _guard = RegKeyGuard(hkey);

    let mut value_type: u32 = 0;
    let mut byte_len: u32 = 0;
    let query_size = unsafe {
        RegQueryValueExW(
            hkey,
            wide_value.as_ptr(),
            ptr::null_mut(),
            &mut value_type,
            ptr::null_mut(),
            &mut byte_len,
        )
    };
    if query_size != 0 || (value_type != REG_SZ && value_type != REG_EXPAND_SZ) || byte_len < 2 {
        return None;
    }

    let mut buf = vec![0u8; byte_len as usize];
    let query_data = unsafe {
        RegQueryValueExW(
            hkey,
            wide_value.as_ptr(),
            ptr::null_mut(),
            &mut value_type,
            buf.as_mut_ptr(),
            &mut byte_len,
        )
    };
    if query_data != 0 {
        return None;
    }

    let u16_len = (byte_len as usize) / 2;
    let mut wide_chars = Vec::with_capacity(u16_len);
    for chunk in buf[..u16_len * 2].as_chunks::<2>().0 {
        let code = u16::from_le_bytes(*chunk);
        if code == 0 {
            break;
        }
        wide_chars.push(code);
    }
    Some(String::from_utf16_lossy(&wide_chars))
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Sanitizes only the file extension for viewer association without exposing the plaintext name.
pub(crate) fn sanitize_extension(display_name: &str) -> Option<String> {
    let ext = Path::new(display_name)
        .extension()
        .and_then(|e| e.to_str())?;
    let trimmed = ext.trim();
    if trimmed.is_empty() || trimmed.len() > 10 {
        return None;
    }
    if !trimmed.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

fn opaque_virtual_name(file_id_hex: &str, display_name: &str) -> String {
    let lower_id = file_id_hex.to_ascii_lowercase();
    match sanitize_extension(display_name) {
        Some(ext) => format!("{lower_id}.{ext}"),
        None => lower_id,
    }
}

/// Applies a protected DACL granting full access solely to the current process user SID.
///
/// Uses Win32 `SetNamedSecurityInfoW` with `PROTECTED_DACL_SECURITY_INFORMATION` (disabling
/// inheritance from parent folders) without spawning external processes like `icacls.exe`.
pub fn apply_current_user_only_acl(path: &Path, is_directory: bool) -> Result<(), MountError> {
    let mut token_raw: isize = 0;
    // Safety: current process pseudo-handle does not need closing; token is owned by `HandleGuard`.
    let token_ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token_raw) };
    if token_ok == 0 {
        let err = unsafe { GetLastError() };
        return Err(MountError::AclFailed(err));
    }
    let _token_guard = HandleGuard(token_raw);

    let mut needed: u32 = 0;
    unsafe {
        GetTokenInformation(
            token_raw,
            TOKEN_USER_CLASS,
            ptr::null_mut(),
            0,
            &mut needed,
        );
    }
    if needed == 0 {
        let err = unsafe { GetLastError() };
        return Err(MountError::AclFailed(err));
    }

    let mut token_buf = vec![0u8; needed as usize];
    let info_ok = unsafe {
        GetTokenInformation(
            token_raw,
            TOKEN_USER_CLASS,
            token_buf.as_mut_ptr().cast::<c_void>(),
            needed,
            &mut needed,
        )
    };
    if info_ok == 0 {
        let err = unsafe { GetLastError() };
        return Err(MountError::AclFailed(err));
    }

    // Safety: `token_buf` contains a valid `TOKEN_USER` structure populated by `GetTokenInformation`.
    let token_user = unsafe { &*(token_buf.as_ptr().cast::<TokenUser>()) };
    let user_sid = token_user.user.sid;
    if user_sid.is_null() {
        return Err(MountError::AclFailed(0));
    }

    let ea = ExplicitAccessW {
        grf_access_permissions: FILE_ALL_ACCESS,
        grf_access_mode: SET_ACCESS,
        grf_inheritance: if is_directory {
            SUB_CONTAINERS_AND_OBJECTS_INHERIT
        } else {
            NO_INHERITANCE
        },
        trustee: TrusteeW {
            p_multiple_trustee: ptr::null_mut(),
            multiple_trustee_operation: NO_MULTIPLE_TRUSTEE,
            trustee_form: TRUSTEE_IS_SID,
            trustee_type: TRUSTEE_IS_USER,
            ptstr_name: user_sid.cast::<u16>(),
        },
    };

    let mut new_dacl: *mut c_void = ptr::null_mut();
    let acl_status = unsafe { SetEntriesInAclW(1, &ea, ptr::null_mut(), &mut new_dacl) };
    if acl_status != 0 || new_dacl.is_null() {
        return Err(MountError::AclFailed(acl_status));
    }
    let _dacl_guard = LocalPtrGuard(new_dacl);

    let mut wide_path: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let sec_status = unsafe {
        SetNamedSecurityInfoW(
            wide_path.as_mut_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            new_dacl,
            ptr::null_mut(),
        )
    };
    if sec_status != 0 {
        return Err(MountError::AclFailed(sec_status));
    }

    Ok(())
}

/// Overwrites a temporary file with zeros (in 64 KiB chunks) and deletes it from disk.
pub fn secure_wipe_and_remove(path: &Path) -> Result<(), MountError> {
    if path.exists() {
        if let Ok(meta) = fs::metadata(path) {
            if meta.is_file() {
                let file_len = meta.len();
                if file_len > 0 {
                    if let Ok(mut file) = OpenOptions::new().write(true).open(path) {
                        let zeros = vec![0u8; CHUNK_SIZE];
                        let mut remaining = file_len;
                        let _ = file.seek(SeekFrom::Start(0));
                        while remaining > 0 {
                            let to_write = remaining.min(zeros.len() as u64) as usize;
                            if file.write_all(&zeros[..to_write]).is_err() {
                                break;
                            }
                            remaining -= to_write as u64;
                        }
                        let _ = file.flush();
                        let _ = file.sync_all();
                    }
                }
            }
        }
        let _ = fs::remove_file(path);
    }
    Ok(())
}

struct RegisteredFile {
    file_id_hex: String,
    virtual_name: String,
    size: u64,
    reader: Arc<VaultBlobReader>,
}

/// Read-only WinFsp virtual filesystem provider backed directly by `VaultBlobReader::read_at`.
///
/// Serves authenticated plaintext slices on demand in O(1) seek time without writing plaintext
/// to disk, and strictly rejects every mutating operation with [`MountError::ReadOnly`].
#[derive(Default)]
pub struct WinFspReadOnlyProvider {
    files: Mutex<HashMap<[u8; 16], RegisteredFile>>,
}

impl WinFspReadOnlyProvider {
    pub fn new() -> Self {
        Self::default()
    }

    /// Probes whether the WinFsp runtime DLL can be loaded dynamically on this system.
    pub fn is_runtime_available(&self) -> bool {
        is_winfsp_installed()
    }

    /// Registers a vault blob reader under an opaque virtual filename.
    pub fn register_file(
        &self,
        file_id_hex: &str,
        display_name: &str,
        reader: Arc<VaultBlobReader>,
    ) -> Result<WinFspEntry, MountError> {
        let file_id = validate_opaque_hex_id(file_id_hex).map_err(|_| MountError::InvalidFileId)?;
        let normalized_hex = hex::encode(file_id);
        let virtual_name = opaque_virtual_name(&normalized_hex, display_name);
        let size = reader.plaintext_size();

        let entry = WinFspEntry {
            file_id_hex: normalized_hex.clone(),
            virtual_name: virtual_name.clone(),
            size,
            read_only: true,
        };

        let mut guard = self.files.lock().map_err(|_| MountError::LockPoisoned)?;
        guard.insert(
            file_id,
            RegisteredFile {
                file_id_hex: normalized_hex,
                virtual_name,
                size,
                reader,
            },
        );
        Ok(entry)
    }

    /// Removes a registered file from the virtual provider.
    pub fn unregister_file(&self, file_id_hex: &str) -> Result<(), MountError> {
        let file_id = validate_opaque_hex_id(file_id_hex).map_err(|_| MountError::InvalidFileId)?;
        let mut guard = self.files.lock().map_err(|_| MountError::LockPoisoned)?;
        guard.remove(&file_id);
        Ok(())
    }

    /// Lists all files currently exposed in the read-only virtual view.
    pub fn list_files(&self) -> Result<Vec<WinFspEntry>, MountError> {
        let guard = self.files.lock().map_err(|_| MountError::LockPoisoned)?;
        Ok(guard
            .values()
            .map(|item| WinFspEntry {
                file_id_hex: item.file_id_hex.clone(),
                virtual_name: item.virtual_name.clone(),
                size: item.size,
                read_only: true,
            })
            .collect())
    }

    /// Returns read-only metadata for `file_id_hex` (validated anti path-traversal).
    pub fn stat(&self, file_id_hex: &str) -> Result<WinFspEntry, MountError> {
        let file_id = validate_opaque_hex_id(file_id_hex).map_err(|_| MountError::InvalidFileId)?;
        let guard = self.files.lock().map_err(|_| MountError::LockPoisoned)?;
        let item = guard.get(&file_id).ok_or(MountError::NotFound)?;
        Ok(WinFspEntry {
            file_id_hex: item.file_id_hex.clone(),
            virtual_name: item.virtual_name.clone(),
            size: item.size,
            read_only: true,
        })
    }

    /// Reads and authenticates up to `len` plaintext bytes from `file_id_hex` at `offset`.
    pub fn read_at(
        &self,
        file_id_hex: &str,
        offset: u64,
        len: usize,
    ) -> Result<Zeroizing<Vec<u8>>, MountError> {
        let file_id = validate_opaque_hex_id(file_id_hex).map_err(|_| MountError::InvalidFileId)?;
        let reader = {
            let guard = self.files.lock().map_err(|_| MountError::LockPoisoned)?;
            let item = guard.get(&file_id).ok_or(MountError::NotFound)?;
            Arc::clone(&item.reader)
        };
        let bytes = reader.read_at(offset, len)?;
        Ok(Zeroizing::new(bytes))
    }

    /// Strictly rejected: WinFsp vault mounts are read-only.
    pub fn write_at(
        &self,
        _file_id_hex: &str,
        _offset: u64,
        _data: &[u8],
    ) -> Result<usize, MountError> {
        Err(MountError::ReadOnly)
    }

    /// Strictly rejected: WinFsp vault mounts are read-only.
    pub fn create(&self, _name: &str) -> Result<(), MountError> {
        Err(MountError::ReadOnly)
    }

    /// Strictly rejected: WinFsp vault mounts are read-only.
    pub fn rename(&self, _from: &str, _to: &str) -> Result<(), MountError> {
        Err(MountError::ReadOnly)
    }

    /// Strictly rejected: WinFsp vault mounts are read-only.
    pub fn delete(&self, _file_id_hex: &str) -> Result<(), MountError> {
        Err(MountError::ReadOnly)
    }
}

/// Controlled fallback when WinFsp is absent: writes requested files into a unique `%TEMP%`
/// session directory locked down with a protected DACL granting access only to the current user.
///
/// Requires explicit user acknowledgment (`user_ack_temp_fallback == true`) before writing any
/// plaintext byte, and wipes/deletes every tracked file plus the directory on `cleanup()` / `Drop`.
pub struct AclTempFallback {
    session_dir: PathBuf,
    tracked_files: Vec<PathBuf>,
    cleaned: bool,
}

impl AclTempFallback {
    /// Creates a unique session directory under `%TEMP%\p2pvault_view_<uuid>` and restricts its
    /// Windows DACL exclusively to the current user SID.
    pub fn create_session_dir() -> Result<Self, MountError> {
        let dir = std::env::temp_dir().join(format!("p2pvault_view_{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&dir)?;
        if let Err(err) = apply_current_user_only_acl(&dir, true) {
            let _ = fs::remove_dir_all(&dir);
            return Err(err);
        }
        Ok(Self {
            session_dir: dir,
            tracked_files: Vec::new(),
            cleaned: false,
        })
    }

    /// Returns the path of the ACL-protected session directory.
    pub fn session_dir(&self) -> &Path {
        &self.session_dir
    }

    /// Streams plaintext from a [`VaultBlobReader`] into an ACL-protected temporary file.
    ///
    /// Fails with [`MountError::FallbackNotAcknowledged`] unless `user_ack_temp_fallback == true`.
    pub fn write_from_reader(
        &mut self,
        file_id_hex: &str,
        display_name: &str,
        reader: &VaultBlobReader,
        user_ack_temp_fallback: bool,
    ) -> Result<PathBuf, MountError> {
        let total_size = reader.plaintext_size();
        self.write_from_chunk_fn(
            file_id_hex,
            display_name,
            total_size,
            user_ack_temp_fallback,
            |offset, len| reader.read_at(offset, len).map_err(MountError::Vault),
        )
    }

    /// Streams plaintext from a chunk callback into an ACL-protected temporary file.
    ///
    /// Fails with [`MountError::FallbackNotAcknowledged`] unless `user_ack_temp_fallback == true`.
    pub fn write_from_chunk_fn(
        &mut self,
        file_id_hex: &str,
        display_name: &str,
        total_size: u64,
        user_ack_temp_fallback: bool,
        mut read_chunk: impl FnMut(u64, usize) -> Result<Vec<u8>, MountError>,
    ) -> Result<PathBuf, MountError> {
        if !user_ack_temp_fallback {
            return Err(MountError::FallbackNotAcknowledged);
        }
        let file_id = validate_opaque_hex_id(file_id_hex).map_err(|_| MountError::InvalidFileId)?;
        let normalized_hex = hex::encode(file_id);
        let virtual_name = opaque_virtual_name(&normalized_hex, display_name);
        let dest = self.session_dir.join(&virtual_name);

        if !self.session_dir.exists() {
            fs::create_dir_all(&self.session_dir)?;
            apply_current_user_only_acl(&self.session_dir, true)?;
            self.cleaned = false;
        }

        let write_result = (|| -> Result<(), MountError> {
            let mut file = File::create(&dest)?;
            apply_current_user_only_acl(&dest, false)?;

            let mut offset: u64 = 0;
            while offset < total_size {
                let want = (total_size - offset).min(CHUNK_SIZE as u64) as usize;
                let chunk = Zeroizing::new(read_chunk(offset, want)?);
                if chunk.is_empty() {
                    break;
                }
                file.write_all(&chunk)?;
                offset = offset.saturating_add(chunk.len() as u64);
            }
            file.flush()?;
            file.sync_all()?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = secure_wipe_and_remove(&dest);
            return Err(err);
        }

        if !self.tracked_files.contains(&dest) {
            self.tracked_files.push(dest.clone());
        }
        Ok(dest)
    }

    /// Securely wipes and removes all tracked temporary files and the session directory.
    pub fn cleanup(&mut self) -> Result<(), MountError> {
        let files = std::mem::take(&mut self.tracked_files);
        for file in files {
            let _ = secure_wipe_and_remove(&file);
        }

        if self.session_dir.exists() {
            if let Ok(entries) = fs::read_dir(&self.session_dir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_file() {
                        let _ = secure_wipe_and_remove(&p);
                    }
                }
            }
            let _ = fs::remove_dir_all(&self.session_dir);
        }
        self.cleaned = true;
        Ok(())
    }
}

impl Drop for AclTempFallback {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}

/// Coordinates opening vault files using WinFsp read-only when available, or falling back
/// cleanly to [`AclTempFallback`] when WinFsp is absent.
#[derive(Default)]
pub struct VaultMountManager {
    winfsp: WinFspReadOnlyProvider,
    fallback: Mutex<Option<AclTempFallback>>,
}

impl VaultMountManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a reference to the read-only WinFsp provider adapter.
    pub fn winfsp(&self) -> &WinFspReadOnlyProvider {
        &self.winfsp
    }

    /// Opens a vault file using WinFsp read-only when installed, or ACL temp fallback otherwise.
    pub fn open_file(
        &self,
        file_id_hex: &str,
        display_name: &str,
        reader: Arc<VaultBlobReader>,
        user_ack_temp_fallback: bool,
    ) -> Result<MountedFileHandle, MountError> {
        let file_id = validate_opaque_hex_id(file_id_hex).map_err(|_| MountError::InvalidFileId)?;
        let normalized_hex = hex::encode(file_id);

        if is_winfsp_installed() {
            let entry = self
                .winfsp
                .register_file(&normalized_hex, display_name, reader)?;
            return Ok(MountedFileHandle {
                file_id_hex: entry.file_id_hex,
                virtual_name: entry.virtual_name,
                mode: MountMode::WinFspReadOnly,
                used_fallback: false,
                fallback_path: None,
            });
        }

        if !user_ack_temp_fallback {
            return Err(MountError::FallbackNotAcknowledged);
        }

        let mut guard = self.fallback.lock().map_err(|_| MountError::LockPoisoned)?;
        if guard.is_none() {
            *guard = Some(AclTempFallback::create_session_dir()?);
        }
        let path = match guard.as_mut() {
            Some(fb) => fb.write_from_reader(
                &normalized_hex,
                display_name,
                reader.as_ref(),
                user_ack_temp_fallback,
            )?,
            None => return Err(MountError::LockPoisoned),
        };
        let virtual_name = opaque_virtual_name(&normalized_hex, display_name);
        Ok(MountedFileHandle {
            file_id_hex: normalized_hex,
            virtual_name,
            mode: MountMode::AclTempFallback,
            used_fallback: true,
            fallback_path: Some(path),
        })
    }

    /// Unregisters all virtual entries and securely removes every fallback file and directory.
    pub fn cleanup_all(&self) {
        if let Ok(mut guard) = self.fallback.lock() {
            if let Some(mut fb) = guard.take() {
                let _ = fb.cleanup();
            }
        }
        if let Ok(mut files) = self.winfsp.files.lock() {
            files.clear();
        }
    }
}

impl Drop for VaultMountManager {
    fn drop(&mut self) {
        self.cleanup_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::FileRootKey;
    use crate::vault::encrypt_file;

    fn make_sample_blob(
        dir: &Path,
        payload: &[u8],
    ) -> Result<(String, Arc<VaultBlobReader>), Box<dyn std::error::Error>> {
        fs::create_dir_all(dir)?;
        let src = dir.join("input.bin");
        let blob = dir.join("sample.vaultblob");
        fs::write(&src, payload)?;

        let file_id = [0x11u8; 16];
        let file_key = FileRootKey::from_bytes([0x42u8; 32]);
        encrypt_file(&src, &blob, &file_key, file_id)?;

        let reader = Arc::new(VaultBlobReader::open(&blob, file_key)?);
        Ok((hex::encode(file_id), reader))
    }

    #[test]
    fn winfsp_probe_does_not_panic() {
        let _installed = is_winfsp_installed();
    }

    #[test]
    fn winfsp_provider_serves_read_at_and_rejects_writes() -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("p2pvault_winfsp_test_{}", Uuid::new_v4()));
        let payload = b"P2PVault read-only virtual stream test payload!".repeat(2000);
        let (file_id_hex, reader) = make_sample_blob(&dir, &payload)?;

        let provider = WinFspReadOnlyProvider::new();
        let entry = provider.register_file(&file_id_hex, "secret_report.pdf", reader)?;
        assert!(entry.read_only);
        assert!(entry.virtual_name.ends_with(".pdf"));
        assert!(!entry.virtual_name.contains("secret_report"));

        let listed = provider.list_files()?;
        assert_eq!(listed.len(), 1);

        let stat = provider.stat(&file_id_hex)?;
        assert_eq!(stat.size, payload.len() as u64);

        let slice = provider.read_at(&file_id_hex, 65_500, 128)?;
        assert_eq!(slice.as_slice(), &payload[65_500..65_628]);

        // Path traversal rejected.
        assert!(matches!(
            provider.stat("../etc/passwd"),
            Err(MountError::InvalidFileId)
        ));
        assert!(matches!(
            provider.read_at("..\\secret", 0, 16),
            Err(MountError::InvalidFileId)
        ));

        // All mutations rejected as ReadOnly.
        assert!(matches!(
            provider.write_at(&file_id_hex, 0, b"boom"),
            Err(MountError::ReadOnly)
        ));
        assert!(matches!(provider.create("evil.txt"), Err(MountError::ReadOnly)));
        assert!(matches!(
            provider.rename(&file_id_hex, "other"),
            Err(MountError::ReadOnly)
        ));
        assert!(matches!(
            provider.delete(&file_id_hex),
            Err(MountError::ReadOnly)
        ));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn acl_fallback_requires_ack_and_cleans_up_on_cleanup_and_drop(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("p2pvault_acl_test_{}", Uuid::new_v4()));
        let payload = b"Temporary ACL fallback verification data".repeat(50);
        let (file_id_hex, reader) = make_sample_blob(&dir, &payload)?;

        let mut fallback = AclTempFallback::create_session_dir()?;
        let session_dir = fallback.session_dir().to_path_buf();
        assert!(session_dir.is_dir());

        // Must refuse to write plaintext without explicit user acknowledgment.
        assert!(matches!(
            fallback.write_from_reader(&file_id_hex, "doc.txt", &reader, false),
            Err(MountError::FallbackNotAcknowledged)
        ));

        // Allowed after explicit acknowledgment.
        let temp_path = fallback.write_from_reader(&file_id_hex, "doc.txt", &reader, true)?;
        assert!(temp_path.is_file());
        assert_eq!(fs::read(&temp_path)?, payload);
        assert!(temp_path.extension().and_then(|e| e.to_str()) == Some("txt"));
        assert!(
            !temp_path
                .to_string_lossy()
                .contains("secret"),
            "fallback path must use opaque id"
        );

        // Explicit cleanup removes file and session directory.
        fallback.cleanup()?;
        assert!(!temp_path.exists());
        assert!(!session_dir.exists());

        // Verify Drop also removes files and directory automatically.
        let drop_session_dir: PathBuf;
        let drop_file_path: PathBuf;
        {
            let mut fb2 = AclTempFallback::create_session_dir()?;
            drop_session_dir = fb2.session_dir().to_path_buf();
            drop_file_path = fb2.write_from_reader(&file_id_hex, "photo.png", &reader, true)?;
            assert!(drop_file_path.is_file());
        }
        assert!(!drop_file_path.exists());
        assert!(!drop_session_dir.exists());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn sanitize_extension_blocks_traversal() {
        assert_eq!(sanitize_extension("report.PDF").as_deref(), Some("pdf"));
        assert_eq!(sanitize_extension("noext"), None);
        assert_eq!(sanitize_extension("evil.a/b"), None);
        assert_eq!(sanitize_extension("evil.a\\b"), None);
        assert_eq!(sanitize_extension("evil.waytoolongextension"), None);
    }
}
