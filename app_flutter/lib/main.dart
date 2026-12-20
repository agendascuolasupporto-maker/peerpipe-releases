import 'package:material_ui/material_ui.dart';

import 'core/app_theme.dart';
import 'core/native_channel.dart';
import 'core/vault_controller.dart';
import 'core/vault_service.dart';
import 'screens/home_shell.dart';
import 'screens/onboarding_screen.dart';
import 'src/rust/frb_generated.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  await RustLib.init();
  final bridge = FrbVaultBridgeService();
  final nativeChannel = NativeChannelService();
  final controller = VaultController(
    bridge: bridge,
    nativeChannel: nativeChannel,
  );
  await controller.bootstrap();
  runApp(P2PVaultApp(controller: controller));
}

/// Root widget for P2PVault supporting mobile (Android) and desktop (Windows).
///
/// Accepts an injected [VaultController] so widget tests can supply
/// [LocalStateVaultBridgeService] without loading the native Rust library.
class P2PVaultApp extends StatelessWidget {
  const P2PVaultApp({
    super.key,
    required this.controller,
  });

  final VaultController controller;

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'P2PVault',
      debugShowCheckedModeBanner: false,
      theme: P2PVaultTheme.light(),
      darkTheme: P2PVaultTheme.dark(),
      themeMode: ThemeMode.system,
      home: ListenableBuilder(
        listenable: controller,
        builder: (BuildContext context, _) {
          if (controller.initializing) {
            return const Scaffold(
              body: Center(child: CircularProgressIndicator()),
            );
          }
          if (!controller.isUnlocked) {
            return OnboardingScreen(controller: controller);
          }
          return HomeShell(controller: controller);
        },
      ),
    );
  }
}
