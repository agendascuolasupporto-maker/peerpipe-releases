#include "flutter_window.h"

#include <optional>

#include "flutter/generated_plugin_registrant.h"

FlutterWindow::FlutterWindow(const flutter::DartProject& project)
    : project_(project) {}

FlutterWindow::~FlutterWindow() {}

bool FlutterWindow::OnCreate() {
  if (!Win32Window::OnCreate()) {
    return false;
  }

  RECT frame = GetClientArea();

  // The size here must match the window dimensions to avoid unnecessary surface
  // creation / destruction in the startup path.
  flutter_controller_ = std::make_unique<flutter::FlutterViewController>(
      frame.right - frame.left, frame.bottom - frame.top, project_);
  // Ensure that basic setup of the controller was successful.
  if (!flutter_controller_->engine() || !flutter_controller_->view()) {
    return false;
  }
  RegisterPlugins(flutter_controller_->engine());

  system_tray_ = std::make_unique<SystemTray>();
  SystemTray::Callbacks tray_callbacks;
  tray_callbacks.on_show_window = [this]() { ShowFromTray(); };
  tray_callbacks.on_quit_app = [this]() { RequestFinalQuit(); };
  tray_callbacks.on_transfer_action = [this](const std::string& action,
                                             const std::string& file_id_hex) {
    ShowFromTray();
    if (bridge_) {
      bridge_->EmitNativeAction(action, file_id_hex);
    }
  };
  if (!system_tray_->Initialize(GetHandle(), std::move(tray_callbacks))) {
    system_tray_.reset();
  }

  bridge_ = std::make_unique<P2pVaultBridge>(
      GetHandle(), flutter_controller_->engine()->messenger(),
      system_tray_.get());

  SetChildContent(flutter_controller_->view()->GetNativeWindow());

  flutter_controller_->engine()->SetNextFrameCallback([&]() {
    this->Show();
  });

  // Flutter can complete the first frame before the "show window" callback is
  // registered. The following call ensures a frame is pending to ensure the
  // window is shown. It is a no-op if the first frame hasn't completed yet.
  flutter_controller_->ForceRedraw();

  return true;
}

void FlutterWindow::ShowFromTray() {
  HWND hwnd = GetHandle();
  if (hwnd == nullptr) {
    return;
  }
  if (::IsIconic(hwnd)) {
    ::ShowWindow(hwnd, SW_RESTORE);
  } else {
    ::ShowWindow(hwnd, SW_SHOW);
  }
  ::SetForegroundWindow(hwnd);
}

void FlutterWindow::RequestFinalQuit() {
  force_quit_ = true;
  if (bridge_) {
    bridge_->CleanupTempFiles();
  }
  HWND hwnd = GetHandle();
  if (hwnd != nullptr) {
    ::DestroyWindow(hwnd);
  } else {
    ::PostQuitMessage(0);
  }
}

void FlutterWindow::OnDestroy() {
  if (bridge_) {
    bridge_->CleanupTempFiles();
    bridge_->Shutdown();
    bridge_.reset();
  }

  if (system_tray_) {
    system_tray_->Shutdown();
    system_tray_.reset();
  }

  if (flutter_controller_) {
    flutter_controller_ = nullptr;
  }

  Win32Window::OnDestroy();
}

LRESULT
FlutterWindow::MessageHandler(HWND hwnd, UINT const message,
                              WPARAM const wparam,
                              LPARAM const lparam) noexcept {
  // Intercept window close (X) to keep the Iroh node running in the tray.
  if (message == WM_CLOSE && !force_quit_ && system_tray_ &&
      system_tray_->is_active()) {
    ::ShowWindow(hwnd, SW_HIDE);
    return 0;
  }

  if (system_tray_ &&
      system_tray_->HandleWindowMessage(hwnd, message, wparam, lparam)) {
    return 0;
  }

  if (message == P2pVaultBridge::kNativeActionMessage && bridge_) {
    bridge_->DrainPendingActions();
    return 0;
  }

  // Give Flutter, including plugins, an opportunity to handle window messages.
  if (flutter_controller_) {
    std::optional<LRESULT> result =
        flutter_controller_->HandleTopLevelWindowProc(hwnd, message, wparam,
                                                      lparam);
    if (result) {
      return *result;
    }
  }

  switch (message) {
    case WM_FONTCHANGE:
      if (flutter_controller_ && flutter_controller_->engine()) {
        flutter_controller_->engine()->ReloadSystemFonts();
      }
      break;
  }

  return Win32Window::MessageHandler(hwnd, message, wparam, lparam);
}
