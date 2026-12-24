import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:p2pvault_app/core/models.dart';
import 'package:p2pvault_app/core/native_channel.dart';
import 'package:p2pvault_app/core/vault_controller.dart';
import 'package:p2pvault_app/core/vault_service.dart';
import 'package:p2pvault_app/main.dart';

void main() {
  const nativeChannel = MethodChannel('com.p2pvault/native');

  setUp(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(nativeChannel, (MethodCall call) async {
      switch (call.method) {
        case 'checkWinFspAvailable':
          return true;
        default:
          return null;
      }
    });
  });

  tearDown(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(nativeChannel, null);
  });

  Future<VaultController> createTestController() async {
    final bridge = LocalStateVaultBridgeService(seedDemoData: true);
    final native = NativeChannelService();
    final controller = VaultController(bridge: bridge, nativeChannel: native);
    await controller.bootstrap();
    return controller;
  }

  testWidgets('Onboarding creates vault and opens mobile adaptive layout', (
    WidgetTester tester,
  ) async {
    tester.view.physicalSize = const Size(430, 932);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final controller = await createTestController();
    addTearDown(() {
      controller.dispose();
      controller.bridge.dispose();
      controller.nativeChannel.dispose();
    });

    await tester.pumpWidget(P2PVaultApp(controller: controller));
    await tester.pumpAndSettle();

    expect(find.text('Benvenuto in PeerPipe'), findsOneWidget);

    await tester.enterText(
      find.byKey(const Key('onboarding_nickname_field')),
      'Pixel Test',
    );
    await tester.tap(find.byKey(const Key('create_vault_button')));
    await tester.pumpAndSettle();

    expect(controller.isUnlocked, isTrue);
    expect(find.byKey(const Key('mobile_bottom_nav')), findsOneWidget);
    expect(find.byKey(const Key('desktop_sidebar')), findsNothing);
    expect(find.text('Esplora Vault'), findsOneWidget);
    expect(find.text('copertina_evento.png'), findsOneWidget);
  });

  testWidgets('Desktop layout shows sidebar, supports filters and Accept/Reject flow', (
    WidgetTester tester,
  ) async {
    tester.view.physicalSize = const Size(1280, 800);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final controller = await createTestController();
    addTearDown(() {
      controller.dispose();
      controller.bridge.dispose();
      controller.nativeChannel.dispose();
    });

    await controller.createVault(
      nickname: 'Workstation',
      offlineMode: true,
    );

    await tester.pumpWidget(P2PVaultApp(controller: controller));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('desktop_sidebar')), findsOneWidget);
    expect(find.byKey(const Key('mobile_bottom_nav')), findsNothing);

    // Filter Vault Explorer by Image category
    await tester.tap(find.byKey(const Key('category_chip_image')));
    await tester.pumpAndSettle();
    expect(find.text('copertina_evento.png'), findsOneWidget);
    expect(find.text('demo_prototipo.mp4'), findsNothing);

    // Reset filter and search
    await tester.tap(find.byKey(const Key('category_chip_all')));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const Key('vault_search_field')),
      'specifica',
    );
    await tester.pumpAndSettle();
    expect(find.text('specifica_architettura.pdf'), findsOneWidget);
    expect(find.text('copertina_evento.png'), findsNothing);

    // Navigate to Transfers and verify Standby Accept flow
    await tester.tap(find.text('Trasferimenti'));
    await tester.pumpAndSettle();
    if (find.text('Coda').evaluate().isNotEmpty) {
      await tester.tap(find.text('Coda'));
      await tester.pumpAndSettle();
    }

    final pending = controller.transfers
        .firstWhere((t) => t.status == TransferStatus.standby);
    expect(find.text(pending.displayName), findsOneWidget);

    await tester.tap(find.byKey(Key('accept_transfer_${pending.fileIdHex}')));
    await tester.pumpAndSettle();

    final updated = controller.transfers
        .firstWhere((t) => t.fileIdHex == pending.fileIdHex);
    expect(updated.status, TransferStatus.seeding);
  });

  testWidgets('Reject transfer marks offer rejected without adding to vault', (
    WidgetTester tester,
  ) async {
    tester.view.physicalSize = const Size(1280, 800);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final controller = await createTestController();
    addTearDown(() {
      controller.dispose();
      controller.bridge.dispose();
      controller.nativeChannel.dispose();
    });

    await controller.createVault(
      nickname: 'Desktop',
      offlineMode: true,
    );
    controller.setSelectedTab(1);

    await tester.pumpWidget(P2PVaultApp(controller: controller));
    await tester.pumpAndSettle();
    if (find.text('Coda').evaluate().isNotEmpty) {
      await tester.tap(find.text('Coda'));
      await tester.pumpAndSettle();
    }

    final pending = controller.transfers
        .firstWhere((t) => t.status == TransferStatus.standby);
    final vaultCountBefore = controller.vaultFiles.length;

    await tester.tap(find.byKey(Key('reject_transfer_${pending.fileIdHex}')));
    await tester.pumpAndSettle();

    final updated = controller.transfers
        .firstWhere((t) => t.fileIdHex == pending.fileIdHex);
    expect(updated.status, TransferStatus.rejected);
    expect(controller.vaultFiles.length, vaultCountBefore);
  });

  test('Android without PIN uses OS Keystore wrapKey for init and unlock', () async {
    Uint8List? storedKey;
    bool allowKeystoreSave = true;

    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(nativeChannel, (MethodCall call) async {
      switch (call.method) {
        case 'getAppDataDir':
          return '/data/user/0/com.p2pvault.p2pvault_app/files/p2pvault_data';
        case 'saveProtectedSeed':
          if (!allowKeystoreSave) return false;
          final args = call.arguments as Map<dynamic, dynamic>;
          final bytes = args['bytes'] as Uint8List;
          storedKey = Uint8List.fromList(bytes);
          return true;
        case 'loadProtectedSeed':
          return storedKey == null ? null : Uint8List.fromList(storedKey!);
        default:
          return null;
      }
    });

    final bridge = LocalStateVaultBridgeService(seedDemoData: false);
    final native = NativeChannelService(
      channel: nativeChannel,
      isWindowsOverride: false,
      isAndroidOverride: true,
    );
    final controller = VaultController(bridge: bridge, nativeChannel: native);
    addTearDown(() {
      controller.dispose();
      bridge.dispose();
      native.dispose();
    });
    await controller.bootstrap();
    expect(
      controller.stateDir,
      '/data/user/0/com.p2pvault.p2pvault_app/files/p2pvault_data',
    );

    // Fails explicitly if Keystore save fails (no plaintext seed fallback).
    allowKeystoreSave = false;
    final failed = await controller.createVault(
      nickname: 'AndroidFail',
      offlineMode: true,
    );
    expect(failed, isFalse);
    expect(controller.isUnlocked, isFalse);
    expect(controller.lastError, contains('PIN'));

    // Succeeds when Keystore stores the 32-byte wrapKey, then locks and unlocks.
    allowKeystoreSave = true;
    final created = await controller.createVault(
      nickname: 'AndroidOK',
      offlineMode: true,
    );
    expect(created, isTrue);
    expect(storedKey, isNotNull);
    expect(storedKey!.length, 32);

    await controller.lockVault();
    expect(controller.isUnlocked, isFalse);

    final unlocked = await controller.unlockVault(offlineMode: true);
    expect(unlocked, isTrue);
    expect(controller.isUnlocked, isTrue);
  });
}
