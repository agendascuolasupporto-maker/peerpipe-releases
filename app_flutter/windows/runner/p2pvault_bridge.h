#ifndef RUNNER_P2PVAULT_BRIDGE_H_
#define RUNNER_P2PVAULT_BRIDGE_H_

#include <windows.h>

#include <flutter/binary_messenger.h>
#include <flutter/encodable_value.h>
#include <flutter/method_channel.h>

#include <atomic>
#include <memory>
#include <mutex>
#include <queue>
#include <string>
#include <vector>

class SystemTray;

// Registers and handles the `com.p2pvault/native` Flutter MethodChannel on Windows.
//
// Responsibilities:
// - WinFsp availability check and ACL-protected temporary file fallback with
//   guaranteed cleanup on window destruction.
// - Windows DPAPI seed protection persisted under %LOCALAPPDATA%\P2PVault\.
// - Privacy-first Windows Toast notifications with Accetta/Rifiuta buttons
//   (falling back cleanly to System Tray balloon + tray action menu).
// - System Tray status synchronization.
class P2pVaultBridge {
 public:
  static constexpr UINT kNativeActionMessage = WM_APP + 101;
  static constexpr wchar_t kAppUserModelId[] = L"com.p2pvault.app";

  P2pVaultBridge(HWND hwnd, flutter::BinaryMessenger* messenger,
                 SystemTray* system_tray);
  ~P2pVaultBridge();

  P2pVaultBridge(const P2pVaultBridge&) = delete;
  P2pVaultBridge& operator=(const P2pVaultBridge&) = delete;

  // Forwards a native action to Dart on the UI thread.
  void EmitNativeAction(const std::string& action,
                        const std::string& file_id_hex);

  // Thread-safe enqueue used by WinRT toast activation callbacks (MTA thread).
  void EnqueueNativeAction(const std::string& action,
                           const std::string& file_id_hex);

  // Drains queued native actions on the UI thread (called from kNativeActionMessage).
  void DrainPendingActions();

  // Securely wipes and deletes all fallback temporary files and session folders.
  void CleanupTempFiles();

  // Releases the MethodChannel handler before the Flutter engine shuts down.
  void Shutdown();

 private:
  struct PendingAction {
    std::string action;
    std::string file_id_hex;
  };

  // Shared across WinRT toast callbacks (MTA thread) and UI thread so no raw
  // `this` pointer ever escapes into asynchronous callbacks (prevents TOCTOU/UAF).
  struct ActionSink {
    std::mutex mutex;
    std::queue<PendingAction> queue;
    HWND hwnd = nullptr;
    bool alive = true;
  };

  struct CoreRustFunctions {
    using IsWinFspFn = int(__cdecl*)();
    using DpapiTransformFn = int(__cdecl*)(const unsigned char*, size_t,
                                           unsigned char*, size_t*);
    using OpenFallbackFn = int(__cdecl*)(const char*, const char*, int,
                                         unsigned char*, size_t*);
    using CleanupTempFn = int(__cdecl*)();
    using GetFileSizeFn = int(__cdecl*)(const char*, unsigned long long*);
    using ReadAtFn = int(__cdecl*)(const char*, unsigned long long,
                                   unsigned int, unsigned char*, size_t*);

    HMODULE module = nullptr;
    IsWinFspFn is_winfsp_installed = nullptr;
    DpapiTransformFn dpapi_protect = nullptr;
    DpapiTransformFn dpapi_unprotect = nullptr;
    OpenFallbackFn open_fallback = nullptr;
    CleanupTempFn cleanup_temp = nullptr;
    GetFileSizeFn get_file_size = nullptr;
    ReadAtFn read_at = nullptr;
  };

  void LoadCoreRustDll();
  void UnloadCoreRustDll();
  void EnsureAppUserModelIdRegistered();

  void HandleMethodCall(
      const flutter::MethodCall<flutter::EncodableValue>& call,
      std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result);

  void HandleCheckWinFsp(
      std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result);
  void HandleOpenVaultFile(
      const flutter::EncodableMap* args,
      std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result);
  void HandleSaveProtectedSeed(
      const flutter::EncodableMap* args,
      std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result);
  void HandleLoadProtectedSeed(
      std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result);
  void HandleShowNativeNotification(
      const flutter::EncodableMap* args,
      std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result);
  void HandleUpdateTrayStatus(
      const flutter::EncodableMap* args,
      std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result);

  bool IsWinFspAvailable() const;
  bool ProtectWithDpapi(const std::vector<uint8_t>& plaintext,
                        std::vector<uint8_t>& out_protected) const;
  bool UnprotectWithDpapi(const std::vector<uint8_t>& ciphertext,
                          std::vector<uint8_t>& out_plaintext) const;
  bool OpenFallbackViaCoreRustOrWin32(const std::string& file_id_hex,
                                      const std::string& display_name,
                                      std::wstring& out_path,
                                      std::string& out_error);
  bool ShowToastNotification(const std::wstring& title,
                             const std::wstring& body,
                             const std::string& file_id_hex,
                             bool show_transfer_actions);

  HWND hwnd_ = nullptr;
  SystemTray* system_tray_ = nullptr;
  std::unique_ptr<flutter::MethodChannel<flutter::EncodableValue>> channel_;
  CoreRustFunctions rust_;

  std::vector<std::wstring> tracked_temp_files_;
  std::vector<std::wstring> tracked_temp_dirs_;

  std::shared_ptr<ActionSink> action_sink_ = std::make_shared<ActionSink>();
  bool shutdown_ = false;
};

#endif  // RUNNER_P2PVAULT_BRIDGE_H_
