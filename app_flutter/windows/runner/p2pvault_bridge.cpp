#include "p2pvault_bridge.h"

#include <aclapi.h>
#include <roapi.h>
#include <shellapi.h>
#include <shlobj.h>
#include <wincrypt.h>
#include <windows.data.xml.dom.h>
#include <windows.ui.notifications.h>
#include <winstring.h>
#include <wrl/client.h>
#include <wrl/event.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwctype>

#include <flutter/standard_method_codec.h>

#include "system_tray.h"

namespace {

using Microsoft::WRL::Callback;
using Microsoft::WRL::ComPtr;

constexpr char kChannelName[] = "com.p2pvault/native";
constexpr unsigned char kDpapiEntropy[] = "p2pvault/dpapi/v1";
constexpr size_t kDpapiEntropyLen = sizeof(kDpapiEntropy) - 1;
constexpr size_t kMaxSeedBlobBytes = 4096;
constexpr size_t kFallbackChunkSize = 65536;

constexpr int kFfiOk = 0;
constexpr int kFfiErrBufferTooSmall = -3;

std::wstring Utf8ToWide(const std::string& utf8) {
  if (utf8.empty()) {
    return std::wstring();
  }
  const int needed = ::MultiByteToWideChar(
      CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
  if (needed <= 0) {
    return std::wstring();
  }
  std::wstring out(static_cast<size_t>(needed), L'\0');
  ::MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()),
                        out.data(), needed);
  return out;
}

std::string WideToUtf8(const std::wstring& wide) {
  if (wide.empty()) {
    return std::string();
  }
  const int needed = ::WideCharToMultiByte(
      CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), nullptr, 0,
      nullptr, nullptr);
  if (needed <= 0) {
    return std::string();
  }
  std::string out(static_cast<size_t>(needed), '\0');
  ::WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()),
                        out.data(), needed, nullptr, nullptr);
  return out;
}

std::wstring EscapeXml(const std::wstring& input) {
  std::wstring out;
  out.reserve(input.size() + 16);
  for (wchar_t ch : input) {
    switch (ch) {
      case L'&':
        out += L"&amp;";
        break;
      case L'<':
        out += L"&lt;";
        break;
      case L'>':
        out += L"&gt;";
        break;
      case L'"':
        out += L"&quot;";
        break;
      case L'\'':
        out += L"&apos;";
        break;
      default:
        out.push_back(ch);
        break;
    }
  }
  return out;
}

// Strict opaque 16-byte hex ID validator (anti path-traversal & XML injection).
bool IsValidOpaqueHexId(const std::string& id) {
  if (id.size() != 32) {
    return false;
  }
  for (unsigned char c : id) {
    const bool is_hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                        (c >= 'A' && c <= 'F');
    if (!is_hex) {
      return false;
    }
  }
  return true;
}

std::string ToLowerAscii(const std::string& input) {
  std::string out = input;
  for (char& c : out) {
    if (c >= 'A' && c <= 'Z') {
      c = static_cast<char>(c - 'A' + 'a');
    }
  }
  return out;
}

std::wstring SanitizeExtension(const std::string& display_name) {
  const size_t dot = display_name.find_last_of('.');
  if (dot == std::string::npos || dot + 1 >= display_name.size()) {
    return std::wstring();
  }
  const std::string ext = display_name.substr(dot + 1);
  if (ext.empty() || ext.size() > 10) {
    return std::wstring();
  }
  std::wstring out;
  out.reserve(ext.size());
  for (unsigned char c : ext) {
    const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
                    (c >= 'A' && c <= 'Z');
    if (!ok) {
      return std::wstring();
    }
    const char lower =
        (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : static_cast<char>(c);
    out.push_back(static_cast<wchar_t>(lower));
  }
  return out;
}

std::wstring GetExecutableDirectory() {
  std::wstring buf(MAX_PATH, L'\0');
  for (;;) {
    const DWORD written = ::GetModuleFileNameW(
        nullptr, buf.data(), static_cast<DWORD>(buf.size()));
    if (written == 0) {
      return std::wstring();
    }
    if (written < buf.size() - 1) {
      buf.resize(written);
      break;
    }
    buf.resize(buf.size() * 2);
  }
  const size_t slash = buf.find_last_of(L"\\/");
  if (slash == std::wstring::npos) {
    return std::wstring();
  }
  return buf.substr(0, slash);
}

bool FileExists(const std::wstring& path) {
  const DWORD attrs = ::GetFileAttributesW(path.c_str());
  return attrs != INVALID_FILE_ATTRIBUTES &&
         (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

bool CheckWinFspRegistryAndPaths() {
  const wchar_t* dll_name =
#ifdef _WIN64
      L"winfsp-x64.dll";
#else
      L"winfsp-x86.dll";
#endif

  const std::wstring candidates[] = {
      std::wstring(L"C:\\Program Files (x86)\\WinFsp\\bin\\") + dll_name,
      std::wstring(L"C:\\Program Files\\WinFsp\\bin\\") + dll_name,
  };
  for (const auto& p : candidates) {
    if (FileExists(p)) {
      return true;
    }
  }

  const wchar_t* reg_keys[] = {
      L"SOFTWARE\\WOW6432Node\\WinFsp",
      L"SOFTWARE\\WinFsp",
  };
  for (const wchar_t* subkey : reg_keys) {
    HKEY key = nullptr;
    if (::RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey, 0, KEY_READ, &key) ==
        ERROR_SUCCESS) {
      wchar_t install_dir[MAX_PATH]{};
      DWORD size = static_cast<DWORD>(sizeof(install_dir) - sizeof(wchar_t));
      DWORD type = 0;
      const LONG res = ::RegQueryValueExW(key, L"InstallDir", nullptr, &type,
                                          reinterpret_cast<LPBYTE>(install_dir),
                                          &size);
      ::RegCloseKey(key);
      install_dir[MAX_PATH - 1] = L'\0';
      if (res == ERROR_SUCCESS && (type == REG_SZ || type == REG_EXPAND_SZ)) {
        std::wstring path(install_dir);
        while (!path.empty() && (path.back() == L'\\' || path.back() == L'/')) {
          path.pop_back();
        }
        path += L"\\bin\\";
        path += dll_name;
        if (FileExists(path)) {
          return true;
        }
      }
    }
  }

  HMODULE mod = ::LoadLibraryExW(dll_name, nullptr,
                                 LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
  if (mod != nullptr) {
    ::FreeLibrary(mod);
    return true;
  }
  return false;
}

bool ApplyCurrentUserOnlyAcl(const std::wstring& path, bool is_directory) {
  HANDLE token = nullptr;
  if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &token)) {
    return false;
  }

  DWORD needed = 0;
  ::GetTokenInformation(token, TokenUser, nullptr, 0, &needed);
  if (needed == 0) {
    ::CloseHandle(token);
    return false;
  }

  std::vector<uint8_t> token_buf(needed);
  if (!::GetTokenInformation(token, TokenUser, token_buf.data(), needed,
                             &needed)) {
    ::CloseHandle(token);
    return false;
  }
  ::CloseHandle(token);

  auto* token_user = reinterpret_cast<TOKEN_USER*>(token_buf.data());
  if (token_user->User.Sid == nullptr) {
    return false;
  }

  EXPLICIT_ACCESSW ea{};
  ea.grfAccessPermissions = FILE_ALL_ACCESS;
  ea.grfAccessMode = SET_ACCESS;
  ea.grfInheritance =
      is_directory ? SUB_CONTAINERS_AND_OBJECTS_INHERIT : NO_INHERITANCE;
  ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
  ea.Trustee.TrusteeType = TRUSTEE_IS_USER;
  ea.Trustee.ptstrName = static_cast<LPWSTR>(token_user->User.Sid);

  PACL new_dacl = nullptr;
  if (::SetEntriesInAclW(1, &ea, nullptr, &new_dacl) != ERROR_SUCCESS ||
      new_dacl == nullptr) {
    return false;
  }

  std::wstring mutable_path = path;
  const DWORD sec_res = ::SetNamedSecurityInfoW(
      mutable_path.data(), SE_FILE_OBJECT,
      DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr,
      nullptr, new_dacl, nullptr);
  ::LocalFree(new_dacl);
  return sec_res == ERROR_SUCCESS;
}

void SecureWipeAndDeleteFile(const std::wstring& path) {
  HANDLE file = ::CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (file != INVALID_HANDLE_VALUE) {
    LARGE_INTEGER file_size{};
    if (::GetFileSizeEx(file, &file_size) && file_size.QuadPart > 0) {
      std::vector<uint8_t> zeros(kFallbackChunkSize, 0);
      LONGLONG remaining = file_size.QuadPart;
      while (remaining > 0) {
        const DWORD chunk = static_cast<DWORD>(
            std::min<LONGLONG>(remaining, static_cast<LONGLONG>(zeros.size())));
        DWORD written = 0;
        if (!::WriteFile(file, zeros.data(), chunk, &written, nullptr) ||
            written == 0) {
          break;
        }
        remaining -= written;
      }
      ::FlushFileBuffers(file);
    }
    ::CloseHandle(file);
  }
  ::DeleteFileW(path.c_str());
}

std::wstring GetSeedStoragePath(std::wstring& out_dir) {
  PWSTR local_app_data = nullptr;
  if (SUCCEEDED(::SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr,
                                       &local_app_data)) &&
      local_app_data != nullptr) {
    out_dir = std::wstring(local_app_data) + L"\\P2PVault";
    ::CoTaskMemFree(local_app_data);
  } else {
    wchar_t env_buf[MAX_PATH]{};
    const DWORD len = ::GetEnvironmentVariableW(L"LOCALAPPDATA", env_buf,
                                                ARRAYSIZE(env_buf));
    if (len == 0 || len >= ARRAYSIZE(env_buf)) {
      out_dir.clear();
      return std::wstring();
    }
    out_dir = std::wstring(env_buf) + L"\\P2PVault";
  }
  return out_dir + L"\\seed.dpapi";
}

const flutter::EncodableValue* MapGet(const flutter::EncodableMap* map,
                                      const char* key) {
  if (map == nullptr) {
    return nullptr;
  }
  auto it = map->find(flutter::EncodableValue(key));
  if (it == map->end()) {
    return nullptr;
  }
  return &it->second;
}

std::string MapGetString(const flutter::EncodableMap* map, const char* key) {
  const auto* val = MapGet(map, key);
  if (val == nullptr) {
    return std::string();
  }
  if (const auto* s = std::get_if<std::string>(val)) {
    return *s;
  }
  return std::string();
}

bool MapGetBool(const flutter::EncodableMap* map, const char* key,
                bool default_val = false) {
  const auto* val = MapGet(map, key);
  if (val == nullptr) {
    return default_val;
  }
  if (const auto* b = std::get_if<bool>(val)) {
    return *b;
  }
  return default_val;
}

int MapGetInt(const flutter::EncodableMap* map, const char* key,
              int default_val = 0) {
  const auto* val = MapGet(map, key);
  if (val == nullptr) {
    return default_val;
  }
  if (const auto* i32 = std::get_if<int32_t>(val)) {
    return *i32;
  }
  if (const auto* i64 = std::get_if<int64_t>(val)) {
    return static_cast<int>(*i64);
  }
  return default_val;
}

std::string ExtractQueryParam(const std::wstring& args,
                              const std::wstring& key) {
  const std::wstring prefix = key + L"=";
  size_t pos = 0;
  while (pos < args.size()) {
    size_t amp = args.find(L'&', pos);
    if (amp == std::wstring::npos) {
      amp = args.size();
    }
    const std::wstring pair = args.substr(pos, amp - pos);
    if (pair.rfind(prefix, 0) == 0) {
      return WideToUtf8(pair.substr(prefix.size()));
    }
    pos = amp + 1;
  }
  return std::string();
}

class HStringRef {
 public:
  explicit HStringRef(const wchar_t* str) {
    const UINT32 len = static_cast<UINT32>(wcslen(str));
    hr_ = ::WindowsCreateStringReference(str, len, &header_, &hstring_);
  }

  HSTRING get() const { return hstring_; }
  HRESULT status() const { return hr_; }

 private:
  HSTRING_HEADER header_{};
  HSTRING hstring_ = nullptr;
  HRESULT hr_ = E_FAIL;
};

}  // namespace

P2pVaultBridge::P2pVaultBridge(HWND hwnd, flutter::BinaryMessenger* messenger,
                               SystemTray* system_tray)
    : hwnd_(hwnd), system_tray_(system_tray) {
  action_sink_->hwnd = hwnd;
  EnsureAppUserModelIdRegistered();
  LoadCoreRustDll();

  channel_ = std::make_unique<flutter::MethodChannel<flutter::EncodableValue>>(
      messenger, kChannelName, &flutter::StandardMethodCodec::GetInstance());
  channel_->SetMethodCallHandler(
      [this](const auto& call, auto result) {
        HandleMethodCall(call, std::move(result));
      });
}

P2pVaultBridge::~P2pVaultBridge() {
  Shutdown();
  CleanupTempFiles();
  UnloadCoreRustDll();
}

void P2pVaultBridge::Shutdown() {
  if (shutdown_) {
    return;
  }
  shutdown_ = true;
  if (action_sink_) {
    std::lock_guard<std::mutex> lock(action_sink_->mutex);
    action_sink_->alive = false;
    action_sink_->hwnd = nullptr;
  }
  if (channel_) {
    channel_->SetMethodCallHandler(nullptr);
    channel_.reset();
  }
}

void P2pVaultBridge::LoadCoreRustDll() {
  const std::wstring exe_dir = GetExecutableDirectory();
  if (exe_dir.empty()) {
    return;
  }
  const std::wstring dll_path = exe_dir + L"\\core_rust.dll";
  rust_.module =
      ::LoadLibraryExW(dll_path.c_str(), nullptr,
                       LOAD_WITH_ALTERED_SEARCH_PATH);
  if (rust_.module == nullptr) {
    return;
  }

  rust_.is_winfsp_installed =
      reinterpret_cast<CoreRustFunctions::IsWinFspFn>(
          ::GetProcAddress(rust_.module, "p2pvault_win_is_winfsp_installed"));
  rust_.dpapi_protect =
      reinterpret_cast<CoreRustFunctions::DpapiTransformFn>(
          ::GetProcAddress(rust_.module, "p2pvault_win_dpapi_protect"));
  rust_.dpapi_unprotect =
      reinterpret_cast<CoreRustFunctions::DpapiTransformFn>(
          ::GetProcAddress(rust_.module, "p2pvault_win_dpapi_unprotect"));
  rust_.open_fallback =
      reinterpret_cast<CoreRustFunctions::OpenFallbackFn>(
          ::GetProcAddress(rust_.module, "p2pvault_win_open_fallback"));
  rust_.cleanup_temp =
      reinterpret_cast<CoreRustFunctions::CleanupTempFn>(
          ::GetProcAddress(rust_.module, "p2pvault_win_cleanup_temp"));
  rust_.get_file_size =
      reinterpret_cast<CoreRustFunctions::GetFileSizeFn>(
          ::GetProcAddress(rust_.module, "p2pvault_get_file_size"));
  rust_.read_at = reinterpret_cast<CoreRustFunctions::ReadAtFn>(
      ::GetProcAddress(rust_.module, "p2pvault_read_at"));
}

void P2pVaultBridge::UnloadCoreRustDll() {
  if (rust_.module != nullptr) {
    ::FreeLibrary(rust_.module);
  }
  rust_ = CoreRustFunctions{};
}

void P2pVaultBridge::EnsureAppUserModelIdRegistered() {
  const std::wstring key_path =
      std::wstring(L"Software\\Classes\\AppUserModelId\\") + kAppUserModelId;
  HKEY key = nullptr;
  DWORD disp = 0;
  if (::RegCreateKeyExW(HKEY_CURRENT_USER, key_path.c_str(), 0, nullptr,
                        REG_OPTION_NON_VOLATILE, KEY_WRITE, nullptr, &key,
                        &disp) == ERROR_SUCCESS) {
    constexpr wchar_t kDisplayName[] = L"P2PVault";
    ::RegSetValueExW(
        key, L"DisplayName", 0, REG_SZ,
        reinterpret_cast<const BYTE*>(kDisplayName),
        static_cast<DWORD>(sizeof(kDisplayName)));
    ::RegCloseKey(key);
  }
}

void P2pVaultBridge::EmitNativeAction(const std::string& action,
                                      const std::string& file_id_hex) {
  if (shutdown_ || !channel_) {
    return;
  }
  flutter::EncodableMap args;
  args[flutter::EncodableValue("action")] = flutter::EncodableValue(action);
  if (!file_id_hex.empty()) {
    args[flutter::EncodableValue("fileIdHex")] =
        flutter::EncodableValue(file_id_hex);
  }
  channel_->InvokeMethod("onNativeAction",
                         std::make_unique<flutter::EncodableValue>(args));
}

void P2pVaultBridge::EnqueueNativeAction(const std::string& action,
                                         const std::string& file_id_hex) {
  HWND target_hwnd = nullptr;
  if (action_sink_) {
    std::lock_guard<std::mutex> lock(action_sink_->mutex);
    if (!action_sink_->alive) {
      return;
    }
    action_sink_->queue.push(PendingAction{action, file_id_hex});
    target_hwnd = action_sink_->hwnd;
  }
  if (target_hwnd != nullptr) {
    ::PostMessageW(target_hwnd, kNativeActionMessage, 0, 0);
  }
}

void P2pVaultBridge::DrainPendingActions() {
  std::queue<PendingAction> local;
  if (action_sink_) {
    std::lock_guard<std::mutex> lock(action_sink_->mutex);
    std::swap(local, action_sink_->queue);
  }
  while (!local.empty()) {
    PendingAction item = std::move(local.front());
    local.pop();
    if (system_tray_ != nullptr && !item.file_id_hex.empty()) {
      system_tray_->ClearPendingTransfer(item.file_id_hex);
    }
    EmitNativeAction(item.action, item.file_id_hex);
  }
}

void P2pVaultBridge::CleanupTempFiles() {
  if (rust_.cleanup_temp != nullptr) {
    rust_.cleanup_temp();
  }
  for (const auto& file : tracked_temp_files_) {
    SecureWipeAndDeleteFile(file);
  }
  tracked_temp_files_.clear();
  for (const auto& dir : tracked_temp_dirs_) {
    ::RemoveDirectoryW(dir.c_str());
  }
  tracked_temp_dirs_.clear();
}

void P2pVaultBridge::HandleMethodCall(
    const flutter::MethodCall<flutter::EncodableValue>& call,
    std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result) {
  const std::string& method = call.method_name();
  const auto* args =
      std::get_if<flutter::EncodableMap>(call.arguments());

  if (method == "checkWinFspAvailable") {
    HandleCheckWinFsp(std::move(result));
  } else if (method == "openVaultFileWithSystemApp") {
    HandleOpenVaultFile(args, std::move(result));
  } else if (method == "saveProtectedSeed") {
    HandleSaveProtectedSeed(args, std::move(result));
  } else if (method == "loadProtectedSeed") {
    HandleLoadProtectedSeed(std::move(result));
  } else if (method == "showNativeNotification") {
    HandleShowNativeNotification(args, std::move(result));
  } else if (method == "updateTrayStatus") {
    HandleUpdateTrayStatus(args, std::move(result));
  } else if (method == "scanQrCode" || method == "scanQrCodeNative") {
    result->Success(flutter::EncodableValue());
  } else if (method == "getAppDataDir") {
    std::wstring base_dir;
    GetSeedStoragePath(base_dir);
    if (base_dir.empty()) {
      result->Error("IO_ERROR", "Impossibile determinare LOCALAPPDATA.");
      return;
    }
    const std::wstring vault_dir = base_dir + L"\\vault";
    ::CreateDirectoryW(base_dir.c_str(), nullptr);
    ::CreateDirectoryW(vault_dir.c_str(), nullptr);
    result->Success(flutter::EncodableValue(WideToUtf8(vault_dir)));
  } else {
    result->NotImplemented();
  }
}

bool P2pVaultBridge::IsWinFspAvailable() const {
  if (rust_.is_winfsp_installed != nullptr) {
    return rust_.is_winfsp_installed() != 0;
  }
  return CheckWinFspRegistryAndPaths();
}

void P2pVaultBridge::HandleCheckWinFsp(
    std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result) {
  result->Success(flutter::EncodableValue(IsWinFspAvailable()));
}

void P2pVaultBridge::HandleOpenVaultFile(
    const flutter::EncodableMap* args,
    std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result) {
  const std::string file_id_hex = MapGetString(args, "fileIdHex");
  const std::string display_name = MapGetString(args, "displayName");
  const bool allow_fallback = MapGetBool(args, "allowWinFspFallback", false);

  auto reply = [&result](bool opened, bool used_fallback,
                         const std::string& error_message) {
    flutter::EncodableMap map;
    map[flutter::EncodableValue("opened")] = flutter::EncodableValue(opened);
    map[flutter::EncodableValue("usedWinFspFallback")] =
        flutter::EncodableValue(used_fallback);
    if (!error_message.empty()) {
      map[flutter::EncodableValue("errorMessage")] =
          flutter::EncodableValue(error_message);
    }
    result->Success(flutter::EncodableValue(map));
  };

  if (!IsValidOpaqueHexId(file_id_hex)) {
    reply(false, false, "Identificativo file non valido.");
    return;
  }

  const bool winfsp_available = IsWinFspAvailable();
  if (winfsp_available) {
    // WinFsp driver detected; until live kernel drive-letter mounting is wired
    // to a running user session, keep plaintext off disk and notify cleanly.
    reply(false, false,
          "Driver WinFsp rilevato (modalita sola lettura). Montaggio diretto "
          "del volume virtuale non ancora attivo in questa sessione.");
    return;
  }

  if (!allow_fallback) {
    reply(false, true,
          "WinFsp non installato: conferma esplicita richiesta per aprire il "
          "file tramite directory temporanea protetta da ACL.");
    return;
  }

  std::wstring temp_path;
  std::string err;
  if (!OpenFallbackViaCoreRustOrWin32(file_id_hex, display_name, temp_path,
                                      err)) {
    reply(false, true,
          err.empty() ? "Impossibile preparare il file protetto da ACL." : err);
    return;
  }

  const HINSTANCE exec_res = ::ShellExecuteW(
      hwnd_, L"open", temp_path.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
  if (reinterpret_cast<INT_PTR>(exec_res) <= 32) {
    SecureWipeAndDeleteFile(temp_path);
    reply(false, true,
          "Nessuna applicazione di sistema associata o apertura rifiutata.");
    return;
  }

  tracked_temp_files_.push_back(temp_path);
  reply(true, true, "");
}

bool P2pVaultBridge::OpenFallbackViaCoreRustOrWin32(
    const std::string& file_id_hex, const std::string& display_name,
    std::wstring& out_path, std::string& out_error) {
  // Primary path: Rust AclTempFallback with protected user-only DACL.
  if (rust_.open_fallback != nullptr) {
    size_t cap = 1024;
    std::vector<unsigned char> buf(cap, 0);
    int rc = rust_.open_fallback(file_id_hex.c_str(), display_name.c_str(), 1,
                                 buf.data(), &cap);
    if (rc == kFfiErrBufferTooSmall && cap > 0 && cap < 32768) {
      buf.assign(cap, 0);
      rc = rust_.open_fallback(file_id_hex.c_str(), display_name.c_str(), 1,
                               buf.data(), &cap);
    }
    if (rc == kFfiOk && cap > 0) {
      const std::string path_utf8(reinterpret_cast<const char*>(buf.data()), cap);
      out_path = Utf8ToWide(path_utf8);
      return !out_path.empty();
    }
    out_error = "Vault bloccato o errore nella lettura autenticata del file.";
    return false;
  }

  // Secondary path: read authenticated chunks via core_rust FFI and protect
  // %TEMP%\p2pvault_view_<uuid>\ with a Win32 user-only protected DACL.
  if (rust_.get_file_size == nullptr || rust_.read_at == nullptr) {
    out_error = "core_rust.dll non disponibile per decifrare il file.";
    return false;
  }

  unsigned long long total_size = 0;
  if (rust_.get_file_size(file_id_hex.c_str(), &total_size) != kFfiOk) {
    out_error = "File non disponibile o vault bloccato.";
    return false;
  }

  wchar_t temp_root[MAX_PATH]{};
  const DWORD root_len = ::GetTempPathW(ARRAYSIZE(temp_root), temp_root);
  if (root_len == 0 || root_len >= ARRAYSIZE(temp_root)) {
    out_error = "Directory temporanea di sistema non disponibile.";
    return false;
  }

  GUID guid{};
  if (FAILED(::CoCreateGuid(&guid))) {
    out_error = "Impossibile creare un identificativo sessione univoco.";
    return false;
  }
  wchar_t guid_buf[64]{};
  swprintf_s(guid_buf,
             L"%08x%04x%04x%02x%02x%02x%02x%02x%02x%02x%02x",
             guid.Data1, guid.Data2, guid.Data3, guid.Data4[0], guid.Data4[1],
             guid.Data4[2], guid.Data4[3], guid.Data4[4], guid.Data4[5],
             guid.Data4[6], guid.Data4[7]);

  const std::wstring session_dir =
      std::wstring(temp_root) + L"p2pvault_view_" + guid_buf;
  if (!::CreateDirectoryW(session_dir.c_str(), nullptr) ||
      !ApplyCurrentUserOnlyAcl(session_dir, true)) {
    ::RemoveDirectoryW(session_dir.c_str());
    out_error = "Impossibile applicare ACL restrittive alla cartella temporanea.";
    return false;
  }

  const std::wstring ext = SanitizeExtension(display_name);
  std::wstring filename = Utf8ToWide(ToLowerAscii(file_id_hex));
  if (!ext.empty()) {
    filename += L".";
    filename += ext;
  }
  const std::wstring dest_path = session_dir + L"\\" + filename;

  HANDLE file = ::CreateFileW(dest_path.c_str(), GENERIC_WRITE, 0, nullptr,
                              CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (file == INVALID_HANDLE_VALUE || !ApplyCurrentUserOnlyAcl(dest_path, false)) {
    if (file != INVALID_HANDLE_VALUE) {
      ::CloseHandle(file);
    }
    SecureWipeAndDeleteFile(dest_path);
    ::RemoveDirectoryW(session_dir.c_str());
    out_error = "Impossibile creare il file temporaneo protetto da ACL.";
    return false;
  }

  std::vector<unsigned char> chunk(kFallbackChunkSize, 0);
  unsigned long long offset = 0;
  bool ok = true;
  while (offset < total_size) {
    const unsigned int want = static_cast<unsigned int>(
        std::min<unsigned long long>(total_size - offset, kFallbackChunkSize));
    size_t got = chunk.size();
    const int rc = rust_.read_at(file_id_hex.c_str(), offset, want,
                                 chunk.data(), &got);
    if (rc != kFfiOk) {
      ok = false;
      break;
    }
    if (got == 0) {
      break;
    }
    DWORD written = 0;
    if (!::WriteFile(file, chunk.data(), static_cast<DWORD>(got), &written,
                     nullptr) ||
        written != got) {
      ok = false;
      break;
    }
    offset += got;
  }
  ::SecureZeroMemory(chunk.data(), chunk.size());
  ::FlushFileBuffers(file);
  ::CloseHandle(file);

  if (!ok) {
    SecureWipeAndDeleteFile(dest_path);
    ::RemoveDirectoryW(session_dir.c_str());
    out_error = "Autenticazione Poly1305 o scrittura temporanea fallita.";
    return false;
  }

  tracked_temp_dirs_.push_back(session_dir);
  out_path = dest_path;
  return true;
}

bool P2pVaultBridge::ProtectWithDpapi(
    const std::vector<uint8_t>& plaintext,
    std::vector<uint8_t>& out_protected) const {
  if (rust_.dpapi_protect != nullptr) {
    size_t cap = plaintext.size() + 512;
    out_protected.assign(cap, 0);
    int rc = rust_.dpapi_protect(plaintext.data(), plaintext.size(),
                                 out_protected.data(), &cap);
    if (rc == kFfiErrBufferTooSmall && cap > 0 && cap < 65536) {
      out_protected.assign(cap, 0);
      rc = rust_.dpapi_protect(plaintext.data(), plaintext.size(),
                               out_protected.data(), &cap);
    }
    if (rc == kFfiOk) {
      out_protected.resize(cap);
      return true;
    }
    out_protected.clear();
    return false;
  }

  DATA_BLOB data_in{};
  data_in.cbData = static_cast<DWORD>(plaintext.size());
  data_in.pbData = const_cast<BYTE*>(plaintext.data());

  DATA_BLOB entropy{};
  entropy.cbData = static_cast<DWORD>(kDpapiEntropyLen);
  entropy.pbData = const_cast<BYTE*>(kDpapiEntropy);

  DATA_BLOB data_out{};
  if (!::CryptProtectData(&data_in, nullptr, &entropy, nullptr, nullptr,
                          CRYPTPROTECT_UI_FORBIDDEN, &data_out)) {
    return false;
  }
  out_protected.assign(data_out.pbData, data_out.pbData + data_out.cbData);
  ::LocalFree(data_out.pbData);
  return true;
}

bool P2pVaultBridge::UnprotectWithDpapi(
    const std::vector<uint8_t>& ciphertext,
    std::vector<uint8_t>& out_plaintext) const {
  if (ciphertext.empty()) {
    return false;
  }
  if (rust_.dpapi_unprotect != nullptr) {
    size_t cap = ciphertext.size();
    out_plaintext.assign(cap, 0);
    int rc = rust_.dpapi_unprotect(ciphertext.data(), ciphertext.size(),
                                   out_plaintext.data(), &cap);
    if (rc == kFfiErrBufferTooSmall && cap > 0 && cap < 65536) {
      out_plaintext.assign(cap, 0);
      rc = rust_.dpapi_unprotect(ciphertext.data(), ciphertext.size(),
                                 out_plaintext.data(), &cap);
    }
    if (rc == kFfiOk) {
      out_plaintext.resize(cap);
      return true;
    }
    if (!out_plaintext.empty()) {
      ::SecureZeroMemory(out_plaintext.data(), out_plaintext.size());
    }
    out_plaintext.clear();
    return false;
  }

  DATA_BLOB data_in{};
  data_in.cbData = static_cast<DWORD>(ciphertext.size());
  data_in.pbData = const_cast<BYTE*>(ciphertext.data());

  DATA_BLOB entropy{};
  entropy.cbData = static_cast<DWORD>(kDpapiEntropyLen);
  entropy.pbData = const_cast<BYTE*>(kDpapiEntropy);

  DATA_BLOB data_out{};
  if (!::CryptUnprotectData(&data_in, nullptr, &entropy, nullptr, nullptr,
                            CRYPTPROTECT_UI_FORBIDDEN, &data_out)) {
    return false;
  }
  out_plaintext.assign(data_out.pbData, data_out.pbData + data_out.cbData);
  ::SecureZeroMemory(data_out.pbData, data_out.cbData);
  ::LocalFree(data_out.pbData);
  return true;
}

void P2pVaultBridge::HandleSaveProtectedSeed(
    const flutter::EncodableMap* args,
    std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result) {
  const auto* bytes_val = MapGet(args, "bytes");
  const auto* raw_bytes =
      bytes_val != nullptr ? std::get_if<std::vector<uint8_t>>(bytes_val)
                           : nullptr;
  if (raw_bytes == nullptr || raw_bytes->empty() ||
      raw_bytes->size() > kMaxSeedBlobBytes) {
    result->Success(flutter::EncodableValue(false));
    return;
  }

  std::vector<uint8_t> plain = *raw_bytes;
  std::vector<uint8_t> protected_blob;
  const bool ok_protect = ProtectWithDpapi(plain, protected_blob);
  ::SecureZeroMemory(plain.data(), plain.size());
  if (!ok_protect || protected_blob.empty()) {
    result->Success(flutter::EncodableValue(false));
    return;
  }

  std::wstring dir;
  const std::wstring dest = GetSeedStoragePath(dir);
  if (dest.empty()) {
    result->Success(flutter::EncodableValue(false));
    return;
  }
  ::CreateDirectoryW(dir.c_str(), nullptr);
  const std::wstring tmp = dest + L".tmp";

  HANDLE file = ::CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr,
                              CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (file == INVALID_HANDLE_VALUE) {
    result->Success(flutter::EncodableValue(false));
    return;
  }

  DWORD written = 0;
  const bool ok_write =
      ::WriteFile(file, protected_blob.data(),
                  static_cast<DWORD>(protected_blob.size()), &written,
                  nullptr) &&
      written == protected_blob.size() && ::FlushFileBuffers(file);
  ::CloseHandle(file);

  if (!ok_write ||
      !::MoveFileExW(tmp.c_str(), dest.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
    ::DeleteFileW(tmp.c_str());
    result->Success(flutter::EncodableValue(false));
    return;
  }

  result->Success(flutter::EncodableValue(true));
}

void P2pVaultBridge::HandleLoadProtectedSeed(
    std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result) {
  std::wstring dir;
  const std::wstring path = GetSeedStoragePath(dir);
  if (path.empty() || !FileExists(path)) {
    result->Success(flutter::EncodableValue());
    return;
  }

  HANDLE file = ::CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,
                              nullptr);
  if (file == INVALID_HANDLE_VALUE) {
    result->Success(flutter::EncodableValue());
    return;
  }

  LARGE_INTEGER file_size{};
  if (!::GetFileSizeEx(file, &file_size) || file_size.QuadPart <= 0 ||
      file_size.QuadPart > 65536) {
    ::CloseHandle(file);
    result->Success(flutter::EncodableValue());
    return;
  }

  std::vector<uint8_t> ciphertext(static_cast<size_t>(file_size.QuadPart), 0);
  DWORD read_bytes = 0;
  const bool ok_read =
      ::ReadFile(file, ciphertext.data(),
                 static_cast<DWORD>(ciphertext.size()), &read_bytes, nullptr) &&
      read_bytes == ciphertext.size();
  ::CloseHandle(file);

  if (!ok_read) {
    result->Success(flutter::EncodableValue());
    return;
  }

  std::vector<uint8_t> plain;
  if (!UnprotectWithDpapi(ciphertext, plain)) {
    result->Success(flutter::EncodableValue());
    return;
  }

  flutter::EncodableValue encoded(plain);
  if (!plain.empty()) {
    ::SecureZeroMemory(plain.data(), plain.size());
  }
  result->Success(encoded);
}

void P2pVaultBridge::HandleShowNativeNotification(
    const flutter::EncodableMap* args,
    std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result) {
  const std::wstring title = Utf8ToWide(MapGetString(args, "title"));
  const std::wstring body = Utf8ToWide(MapGetString(args, "body"));
  const std::string raw_file_id = MapGetString(args, "fileIdHex");
  const bool show_actions = MapGetBool(args, "showTransferActions", false);

  const std::string safe_file_id =
      IsValidOpaqueHexId(raw_file_id) ? ToLowerAscii(raw_file_id) : std::string();

  if (show_actions && !safe_file_id.empty() && system_tray_ != nullptr) {
    system_tray_->SetPendingTransfer(safe_file_id);
  }

  const bool toast_ok =
      ShowToastNotification(title, body, safe_file_id, show_actions);
  if (!toast_ok && system_tray_ != nullptr) {
    system_tray_->ShowBalloon(title.empty() ? L"P2PVault" : title, body);
  }

  result->Success(flutter::EncodableValue());
}

bool P2pVaultBridge::ShowToastNotification(const std::wstring& title,
                                           const std::wstring& body,
                                           const std::string& file_id_hex,
                                           bool show_transfer_actions) {
  using ABI::Windows::Data::Xml::Dom::IXmlDocument;
  using ABI::Windows::Data::Xml::Dom::IXmlDocumentIO;
  using ABI::Windows::UI::Notifications::IToastActivatedEventArgs;
  using ABI::Windows::UI::Notifications::IToastNotification;
  using ABI::Windows::UI::Notifications::IToastNotificationFactory;
  using ABI::Windows::UI::Notifications::IToastNotificationManagerStatics;
  using ABI::Windows::UI::Notifications::IToastNotifier;
  using ToastActivatedHandler =
      ABI::Windows::Foundation::ITypedEventHandler<
          ABI::Windows::UI::Notifications::ToastNotification*, IInspectable*>;

  const std::wstring safe_title =
      EscapeXml(title.empty() ? L"P2PVault" : title);
  const std::wstring safe_body = EscapeXml(body);

  std::wstring xml =
      L"<toast><visual><binding template=\"ToastGeneric\"><text>" +
      safe_title + L"</text><text>" + safe_body + L"</text></binding></visual>";

  if (show_transfer_actions && !file_id_hex.empty()) {
    const std::wstring safe_id = Utf8ToWide(file_id_hex);
    xml += L"<actions>";
    xml += L"<action content=\"Accetta\" activationType=\"foreground\" "
           L"arguments=\"action=accept_transfer&amp;fileId=" +
           safe_id + L"\"/>";
    xml += L"<action content=\"Rifiuta\" activationType=\"foreground\" "
           L"arguments=\"action=reject_transfer&amp;fileId=" +
           safe_id + L"\"/>";
    xml += L"</actions>";
  }
  xml += L"</toast>";

  HStringRef xml_class(RuntimeClass_Windows_Data_Xml_Dom_XmlDocument);
  if (FAILED(xml_class.status())) {
    return false;
  }
  ComPtr<IInspectable> doc_inspectable;
  if (FAILED(::RoActivateInstance(xml_class.get(), &doc_inspectable))) {
    return false;
  }
  ComPtr<IXmlDocument> xml_doc;
  ComPtr<IXmlDocumentIO> xml_doc_io;
  if (FAILED(doc_inspectable.As(&xml_doc)) ||
      FAILED(doc_inspectable.As(&xml_doc_io))) {
    return false;
  }

  HStringRef xml_payload(xml.c_str());
  if (FAILED(xml_payload.status()) ||
      FAILED(xml_doc_io->LoadXml(xml_payload.get()))) {
    return false;
  }

  HStringRef toast_class(
      RuntimeClass_Windows_UI_Notifications_ToastNotification);
  ComPtr<IToastNotificationFactory> toast_factory;
  if (FAILED(toast_class.status()) ||
      FAILED(::RoGetActivationFactory(toast_class.get(),
                                      IID_PPV_ARGS(&toast_factory)))) {
    return false;
  }

  ComPtr<IToastNotification> toast;
  if (FAILED(toast_factory->CreateToastNotification(xml_doc.Get(), &toast))) {
    return false;
  }

  if (show_transfer_actions && !file_id_hex.empty()) {
    std::shared_ptr<ActionSink> sink = action_sink_;
    auto handler = Callback<ToastActivatedHandler>(
        [sink](IToastNotification* /*sender*/,
               IInspectable* args) -> HRESULT {
          if (!sink || args == nullptr) {
            return S_OK;
          }
          {
            std::lock_guard<std::mutex> lock(sink->mutex);
            if (!sink->alive) {
              return S_OK;
            }
          }
          ComPtr<IToastActivatedEventArgs> activated_args;
          if (FAILED(args->QueryInterface(IID_PPV_ARGS(&activated_args)))) {
            return S_OK;
          }
          HSTRING raw_arguments = nullptr;
          if (FAILED(activated_args->get_Arguments(&raw_arguments)) ||
              raw_arguments == nullptr) {
            return S_OK;
          }
          UINT32 len = 0;
          const wchar_t* buf = ::WindowsGetStringRawBuffer(raw_arguments, &len);
          std::wstring arg_str(buf != nullptr ? buf : L"", len);
          ::WindowsDeleteString(raw_arguments);

          const std::string action = ExtractQueryParam(arg_str, L"action");
          const std::string id = ExtractQueryParam(arg_str, L"fileId");
          if ((action == "accept_transfer" || action == "reject_transfer") &&
              IsValidOpaqueHexId(id)) {
            HWND target_hwnd = nullptr;
            {
              std::lock_guard<std::mutex> lock(sink->mutex);
              if (!sink->alive) {
                return S_OK;
              }
              sink->queue.push(PendingAction{action, id});
              target_hwnd = sink->hwnd;
            }
            if (target_hwnd != nullptr) {
              ::PostMessageW(target_hwnd, kNativeActionMessage, 0, 0);
              ::ShowWindow(target_hwnd, SW_RESTORE);
              ::SetForegroundWindow(target_hwnd);
            }
          }
          return S_OK;
        });

    EventRegistrationToken token{};
    toast->add_Activated(handler.Get(), &token);
  }

  HStringRef mgr_class(
      RuntimeClass_Windows_UI_Notifications_ToastNotificationManager);
  ComPtr<IToastNotificationManagerStatics> mgr;
  if (FAILED(mgr_class.status()) ||
      FAILED(::RoGetActivationFactory(mgr_class.get(), IID_PPV_ARGS(&mgr)))) {
    return false;
  }

  HStringRef app_id(kAppUserModelId);
  ComPtr<IToastNotifier> notifier;
  if (FAILED(app_id.status()) ||
      FAILED(mgr->CreateToastNotifierWithId(app_id.get(), &notifier))) {
    return false;
  }

  return SUCCEEDED(notifier->Show(toast.Get()));
}

void P2pVaultBridge::HandleUpdateTrayStatus(
    const flutter::EncodableMap* args,
    std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result) {
  const bool online = MapGetBool(args, "online", false);
  const int standby_count = MapGetInt(args, "standbyCount", 0);
  const int active_seeders = MapGetInt(args, "activeSeeders", 0);

  if (system_tray_ != nullptr) {
    system_tray_->UpdateStatus(online, standby_count, active_seeders);
  }
  result->Success(flutter::EncodableValue());
}
