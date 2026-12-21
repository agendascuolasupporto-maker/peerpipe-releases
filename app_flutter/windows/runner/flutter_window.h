#ifndef RUNNER_FLUTTER_WINDOW_H_
#define RUNNER_FLUTTER_WINDOW_H_

#include <flutter/dart_project.h>
#include <flutter/flutter_view_controller.h>

#include <memory>

#include "p2pvault_bridge.h"
#include "system_tray.h"
#include "win32_window.h"

// A window hosting the Flutter view alongside P2PVault's Windows System Tray
// and native MethodChannel bridge (`com.p2pvault/native`).
class FlutterWindow : public Win32Window {
 public:
  // Creates a new FlutterWindow hosting a Flutter view running |project|.
  explicit FlutterWindow(const flutter::DartProject& project);
  virtual ~FlutterWindow();

 protected:
  // Win32Window:
  bool OnCreate() override;
  void OnDestroy() override;
  LRESULT MessageHandler(HWND window, UINT const message, WPARAM const wparam,
                         LPARAM const lparam) noexcept override;

 private:
  void ShowFromTray();
  void RequestFinalQuit();

  // The project to run.
  flutter::DartProject project_;

  // The Flutter instance hosted by this window.
  std::unique_ptr<flutter::FlutterViewController> flutter_controller_;

  // Persistent system tray keeping the Iroh node active when hidden.
  std::unique_ptr<SystemTray> system_tray_;

  // MethodChannel bridge (`com.p2pvault/native`).
  std::unique_ptr<P2pVaultBridge> bridge_;

  // False while window close (X) hides into the tray; true on tray Exit.
  bool force_quit_ = false;
};

#endif  // RUNNER_FLUTTER_WINDOW_H_
