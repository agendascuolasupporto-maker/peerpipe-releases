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
  final controller = VaultController(bridge: bridge, nativeChannel: nativeChannel);
  await controller.bootstrap();
  runApp(P2PVaultApp(controller: controller));
}

class P2PVaultApp extends StatefulWidget {
  const P2PVaultApp({super.key, required this.controller});
  final VaultController controller;
  @override
  State<P2PVaultApp> createState() => _P2PVaultAppState();
}

class _P2PVaultAppState extends State<P2PVaultApp> {
  @override
  void initState() {
    super.initState();
    widget.controller.addListener(_onControllerChanged);
  }
  @override
  void didUpdateWidget(covariant P2PVaultApp oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.controller != widget.controller) {
      oldWidget.controller.removeListener(_onControllerChanged);
      widget.controller.addListener(_onControllerChanged);
    }
  }
  @override
  void dispose() {
    widget.controller.removeListener(_onControllerChanged);
    super.dispose();
  }
  void _onControllerChanged() {
    if (mounted) {
      setState(() {});
    }
  }
  @override
  Widget build(BuildContext context) {
    final Widget home;
    if (widget.controller.initializing) {
      home = const Scaffold(body: Center(child: CircularProgressIndicator()));
    } else if (!widget.controller.isUnlocked) {
      home = OnboardingScreen(controller: widget.controller);
    } else {
      home = HomeShell(controller: widget.controller);
    }
    return MaterialApp(title: 'PeerPipe', debugShowCheckedModeBanner: false, theme: P2PVaultTheme.light(), darkTheme: P2PVaultTheme.dark(), themeMode: ThemeMode.system, home: home);
  }
}
