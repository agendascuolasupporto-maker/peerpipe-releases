#include "system_tray.h"

#include <cwchar>

#include "resource.h"

namespace {

void CopyTruncatedWide(wchar_t* dst, size_t dst_count, const std::wstring& src) {
  if (dst == nullptr || dst_count == 0) {
    return;
  }
  const size_t max_chars = dst_count - 1;
  const size_t to_copy = src.size() < max_chars ? src.size() : max_chars;
  if (to_copy > 0) {
    wmemcpy(dst, src.c_str(), to_copy);
  }
  dst[to_copy] = L'\0';
}

}  // namespace

SystemTray::SystemTray() = default;

SystemTray::~SystemTray() {
  Shutdown();
}

bool SystemTray::Initialize(HWND hwnd, Callbacks callbacks) {
  if (initialized_) {
    return true;
  }
  if (hwnd == nullptr) {
    return false;
  }

  hwnd_ = hwnd;
  callbacks_ = std::move(callbacks);
  taskbar_created_msg_ = ::RegisterWindowMessageW(L"TaskbarCreated");

  HINSTANCE instance = ::GetModuleHandleW(nullptr);
  icon_ = static_cast<HICON>(::LoadImageW(
      instance, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON,
      ::GetSystemMetrics(SM_CXSMICON), ::GetSystemMetrics(SM_CYSMICON),
      LR_DEFAULTCOLOR));
  if (icon_ != nullptr) {
    owns_icon_ = true;
  } else {
    icon_ = ::LoadIconW(nullptr, IDI_SHIELD);
    owns_icon_ = false;
  }

  if (!AddTrayIcon()) {
    if (owns_icon_ && icon_ != nullptr) {
      ::DestroyIcon(icon_);
    }
    icon_ = nullptr;
    owns_icon_ = false;
    hwnd_ = nullptr;
    return false;
  }

  initialized_ = true;
  return true;
}

void SystemTray::Shutdown() {
  if (initialized_ && hwnd_ != nullptr) {
    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof(nid);
    nid.hWnd = hwnd_;
    nid.uID = kTrayIconId;
    ::Shell_NotifyIconW(NIM_DELETE, &nid);
  }

  if (owns_icon_ && icon_ != nullptr) {
    ::DestroyIcon(icon_);
  }
  icon_ = nullptr;
  owns_icon_ = false;
  hwnd_ = nullptr;
  initialized_ = false;
}

bool SystemTray::AddTrayIcon() {
  if (hwnd_ == nullptr) {
    return false;
  }
  NOTIFYICONDATAW nid{};
  nid.cbSize = sizeof(nid);
  nid.hWnd = hwnd_;
  nid.uID = kTrayIconId;
  nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP;
  nid.uCallbackMessage = kTrayCallbackMessage;
  nid.hIcon = icon_;
  CopyTruncatedWide(nid.szTip, ARRAYSIZE(nid.szTip), BuildTooltipText());

  if (!::Shell_NotifyIconW(NIM_ADD, &nid)) {
    return false;
  }

  nid.uVersion = NOTIFYICON_VERSION;
  ::Shell_NotifyIconW(NIM_SETVERSION, &nid);
  return true;
}

bool SystemTray::HandleWindowMessage(HWND hwnd, UINT message, WPARAM wparam,
                                     LPARAM lparam) {
  if (!initialized_) {
    return false;
  }

  if (taskbar_created_msg_ != 0 && message == taskbar_created_msg_) {
    AddTrayIcon();
    return true;
  }

  if (message != kTrayCallbackMessage) {
    return false;
  }

  const UINT event = LOWORD(lparam);
  switch (event) {
    case WM_LBUTTONDBLCLK:
    case WM_LBUTTONUP:
    case NIN_SELECT:
    case NIN_KEYSELECT:
      if (callbacks_.on_show_window) {
        callbacks_.on_show_window();
      }
      return true;
    case WM_RBUTTONUP:
    case WM_CONTEXTMENU:
      ShowContextMenu(hwnd);
      return true;
    default:
      return false;
  }
}

void SystemTray::UpdateStatus(bool online, int standby_count,
                              int active_seeders) {
  online_ = online;
  standby_count_ = standby_count < 0 ? 0 : standby_count;
  active_seeders_ = active_seeders < 0 ? 0 : active_seeders;

  if (!initialized_ || hwnd_ == nullptr) {
    return;
  }

  NOTIFYICONDATAW nid{};
  nid.cbSize = sizeof(nid);
  nid.hWnd = hwnd_;
  nid.uID = kTrayIconId;
  nid.uFlags = NIF_TIP | NIF_SHOWTIP;
  CopyTruncatedWide(nid.szTip, ARRAYSIZE(nid.szTip), BuildTooltipText());
  ::Shell_NotifyIconW(NIM_MODIFY, &nid);
}

void SystemTray::SetPendingTransfer(const std::string& file_id_hex) {
  pending_file_id_hex_ = file_id_hex;
}

void SystemTray::ClearPendingTransfer(const std::string& file_id_hex) {
  if (pending_file_id_hex_ == file_id_hex) {
    pending_file_id_hex_.clear();
  }
}

bool SystemTray::ShowBalloon(const std::wstring& title,
                             const std::wstring& body) {
  if (!initialized_ || hwnd_ == nullptr) {
    return false;
  }

  NOTIFYICONDATAW nid{};
  nid.cbSize = sizeof(nid);
  nid.hWnd = hwnd_;
  nid.uID = kTrayIconId;
  nid.uFlags = NIF_INFO | NIF_SHOWTIP;
  nid.dwInfoFlags = NIIF_INFO | NIIF_NOSOUND;
  CopyTruncatedWide(nid.szInfoTitle, ARRAYSIZE(nid.szInfoTitle), title);
  CopyTruncatedWide(nid.szInfo, ARRAYSIZE(nid.szInfo), body);
  return ::Shell_NotifyIconW(NIM_MODIFY, &nid) != FALSE;
}

void SystemTray::ShowContextMenu(HWND hwnd) {
  HMENU menu = ::CreatePopupMenu();
  if (menu == nullptr) {
    return;
  }

  const std::wstring status_text = BuildStatusMenuText();
  ::AppendMenuW(menu, MF_STRING | MF_DISABLED | MF_GRAYED, kCmdStatus,
                status_text.c_str());
  ::AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);

  if (!pending_file_id_hex_.empty()) {
    ::AppendMenuW(menu, MF_STRING, kCmdAcceptPending,
                  L"Accetta trasferimento in attesa");
    ::AppendMenuW(menu, MF_STRING, kCmdRejectPending,
                  L"Rifiuta trasferimento in attesa");
    ::AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
  }

  ::AppendMenuW(menu, MF_STRING, kCmdOpenApp, L"Apri PeerPipe");
  ::AppendMenuW(menu, MF_STRING, kCmdQuit, L"Chiudi definitivamente");

  ::SetMenuDefaultItem(menu, kCmdOpenApp, FALSE);

  POINT cursor{};
  ::GetCursorPos(&cursor);
  ::SetForegroundWindow(hwnd);
  const UINT cmd = ::TrackPopupMenu(
      menu, TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON | TPM_BOTTOMALIGN,
      cursor.x, cursor.y, 0, hwnd, nullptr);
  ::PostMessageW(hwnd, WM_NULL, 0, 0);
  ::DestroyMenu(menu);

  switch (cmd) {
    case kCmdOpenApp:
      if (callbacks_.on_show_window) {
        callbacks_.on_show_window();
      }
      break;
    case kCmdAcceptPending:
      if (!pending_file_id_hex_.empty() && callbacks_.on_transfer_action) {
        const std::string id = pending_file_id_hex_;
        pending_file_id_hex_.clear();
        callbacks_.on_transfer_action("accept_transfer", id);
      }
      break;
    case kCmdRejectPending:
      if (!pending_file_id_hex_.empty() && callbacks_.on_transfer_action) {
        const std::string id = pending_file_id_hex_;
        pending_file_id_hex_.clear();
        callbacks_.on_transfer_action("reject_transfer", id);
      }
      break;
    case kCmdQuit:
      if (callbacks_.on_quit_app) {
        callbacks_.on_quit_app();
      }
      break;
    default:
      break;
  }
}

std::wstring SystemTray::BuildTooltipText() const {
  if (!online_) {
    return L"PeerPipe - Nodo offline / Vault bloccato";
  }
  return L"PeerPipe - Attivo (" + std::to_wstring(standby_count_) +
         L" in attesa, " + std::to_wstring(active_seeders_) + L" seeder)";
}

std::wstring SystemTray::BuildStatusMenuText() const {
  if (!online_) {
    return L"Nodo Iroh: Offline / Vault bloccato";
  }
  return L"Nodo Iroh: Attivo | " + std::to_wstring(standby_count_) +
         L" in attesa | " + std::to_wstring(active_seeders_) + L" seeder";
}
