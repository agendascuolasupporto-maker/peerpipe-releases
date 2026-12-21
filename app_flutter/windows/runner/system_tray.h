#ifndef RUNNER_SYSTEM_TRAY_H_
#define RUNNER_SYSTEM_TRAY_H_

#include <windows.h>
#include <shellapi.h>

#include <functional>
#include <string>

// Persistent Windows System Tray controller keeping the Iroh node alive when
// the main window is hidden via the close button (X).
class SystemTray {
 public:
  static constexpr UINT kTrayCallbackMessage = WM_APP + 100;

  struct Callbacks {
    std::function<void()> on_show_window;
    std::function<void()> on_quit_app;
    std::function<void(const std::string& action, const std::string& file_id_hex)>
        on_transfer_action;
  };

  SystemTray();
  ~SystemTray();

  SystemTray(const SystemTray&) = delete;
  SystemTray& operator=(const SystemTray&) = delete;

  // Creates and adds the tray icon for |hwnd|.
  bool Initialize(HWND hwnd, Callbacks callbacks);

  // Removes the tray icon and releases resources (idempotent).
  void Shutdown();

  // Handles tray callback and TaskbarCreated messages.
  // Returns true if |message| was handled.
  bool HandleWindowMessage(HWND hwnd, UINT message, WPARAM wparam, LPARAM lparam);

  // Updates tooltip and context-menu status summary.
  void UpdateStatus(bool online, int standby_count, int active_seeders);

  // Stores the latest pending transfer ID so users can accept/reject directly
  // from the tray menu if a toast notification was dismissed or unsupported.
  void SetPendingTransfer(const std::string& file_id_hex);

  // Clears the pending transfer menu entries once handled.
  void ClearPendingTransfer(const std::string& file_id_hex);

  // Shows a privacy-first balloon notification via Shell_NotifyIconW.
  bool ShowBalloon(const std::wstring& title, const std::wstring& body);

  bool is_active() const { return initialized_; }

 private:
  static constexpr UINT kTrayIconId = 1;
  static constexpr UINT kCmdOpenApp = 2001;
  static constexpr UINT kCmdStatus = 2002;
  static constexpr UINT kCmdAcceptPending = 2003;
  static constexpr UINT kCmdRejectPending = 2004;
  static constexpr UINT kCmdQuit = 2005;

  bool AddTrayIcon();
  void ShowContextMenu(HWND hwnd);
  std::wstring BuildTooltipText() const;
  std::wstring BuildStatusMenuText() const;

  HWND hwnd_ = nullptr;
  HICON icon_ = nullptr;
  UINT taskbar_created_msg_ = 0;
  bool initialized_ = false;
  bool owns_icon_ = false;

  bool online_ = false;
  int standby_count_ = 0;
  int active_seeders_ = 0;
  std::string pending_file_id_hex_;

  Callbacks callbacks_;
};

#endif  // RUNNER_SYSTEM_TRAY_H_
