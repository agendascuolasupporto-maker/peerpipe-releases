//! Windows-native integration module for P2PVault.
//!
//! Provides:
//! - [`dpapi`]: Windows DPAPI protection for `DeviceRootSeed` and secret material.
//! - [`mount`]: Read-only WinFsp virtual provider adapter + automatic ACL-protected
//!   temporary-directory fallback when WinFsp is not installed.
//! - [`ffi_win`]: C ABI entrypoints exported from `core_rust.dll` for the Windows runner.

pub mod dpapi;
pub mod ffi_win;
pub mod mount;

pub use dpapi::{DpapiError, DpapiKeystore, DPAPI_ENTROPY};
pub use mount::{
    is_winfsp_installed, AclTempFallback, MountError, MountMode, MountedFileHandle, TempFileGuard,
    VaultMountManager, WinFspEntry, WinFspReadOnlyProvider,
};
