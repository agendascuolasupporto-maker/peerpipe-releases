import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:p2pvault_app/core/vault_service.dart';
import 'package:p2pvault_app/widgets/privacy_export_dialog.dart';

void main() {
  testWidgets('Cancel returns false and never triggers export', (
    WidgetTester tester,
  ) async {
    bool? dialogResult;

    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: Builder(
            builder: (BuildContext context) => ElevatedButton(
              onPressed: () async {
                dialogResult = await PrivacyExportDialog.show(
                  context,
                  displayName: 'documento_segreto.pdf',
                );
              },
              child: const Text('Apri dialogo'),
            ),
          ),
        ),
      ),
    );

    await tester.tap(find.text('Apri dialogo'));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('privacy_export_dialog')), findsOneWidget);

    await tester.tap(find.byKey(const Key('privacy_export_cancel')));
    await tester.pumpAndSettle();

    expect(dialogResult, isFalse);
  });

  testWidgets('Confirm stays disabled until awareness checkbox is checked', (
    WidgetTester tester,
  ) async {
    bool? dialogResult;

    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: Builder(
            builder: (BuildContext context) => ElevatedButton(
              onPressed: () async {
                dialogResult = await PrivacyExportDialog.show(
                  context,
                  displayName: 'contratto.pdf',
                );
              },
              child: const Text('Esporta'),
            ),
          ),
        ),
      ),
    );

    await tester.tap(find.text('Esporta'));
    await tester.pumpAndSettle();

    // Tapping outside does NOT dismiss the blocking modal.
    await tester.tapAt(const Offset(5, 5));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('privacy_export_dialog')), findsOneWidget);

    final confirmButton = tester.widget<FilledButton>(
      find.byKey(const Key('privacy_export_confirm')),
    );
    expect(confirmButton.onPressed, isNull);

    await tester.tap(find.byKey(const Key('privacy_export_checkbox')));
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('privacy_export_confirm')));
    await tester.pumpAndSettle();

    expect(dialogResult, isTrue);
  });

  test('VaultBridgeService strictly blocks export without explicit confirmation', () async {
    final service = LocalStateVaultBridgeService(seedDemoData: true);
    addTearDown(service.dispose);

    await service.initVault(
      stateDir: './test_vault',
      nickname: 'Tester',
      offlineMode: true,
    );
    final files = await service.listVaultFiles();
    expect(files, isNotEmpty);

    await expectLater(
      service.exportVaultFile(
        fileIdHex: files.first.fileIdHex,
        destPath: 'C:/tmp/out.bin',
        userConfirmedPrivacyLoss: false,
      ),
      throwsA(isA<VaultBridgeException>()),
    );

    final exported = await service.exportVaultFile(
      fileIdHex: files.first.fileIdHex,
      destPath: 'C:/tmp/out.bin',
      userConfirmedPrivacyLoss: true,
    );
    expect(exported, 'C:/tmp/out.bin');
  });
}
