import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';

import 'models.dart';

/// Result returned when opening a vault file with the OS default application.
class OpenVaultFileResult {
  const OpenVaultFileResult({
    required this.opened,
    required this.usedWinFspFallback,
    this.errorMessage,
  });

  final bool opened;
  final bool usedWinFspFallback;
  final String? errorMessage;
}

/// Typed wrapper around the `com.p2pvault/native` platform MethodChannel.
///
/// Android:
/// - `VaultContentProvider` (`android:exported="false"`) with `openProxyFileDescriptor`
/// - Android Keystore wrapping for device seed protection
/// - UnifiedPush/FCM connector notifications
///
/// Windows:
/// - Read-only WinFsp virtual mount (with ACL-protected temp fallback + explicit warning)
/// - Windows DPAPI seed protection
/// - System Tray status & Toast notifications with Accetta/Rifiuta actions
class NativeChannelService {
  NativeChannelService({
    MethodChannel? channel,
    this._isWindowsOverride,
    this._isAndroidOverride,
  }) : _channel = channel ?? const MethodChannel(_channelName) {
    _channel.setMethodCallHandler(_handleIncomingCall);
  }

  static const String _channelName = 'com.p2pvault/native';
  final MethodChannel _channel;
  final bool? _isWindowsOverride;
  final bool? _isAndroidOverride;
  final StreamController<NativeActionEvent> _actionController =
      StreamController<NativeActionEvent>.broadcast();

  Stream<NativeActionEvent> get onNativeAction => _actionController.stream;

  bool get isWindows => _isWindowsOverride ?? _safeIsWindows();
  bool get isAndroid => _isAndroidOverride ?? _safeIsAndroid();

  static bool _safeIsWindows() {
    try {
      return Platform.isWindows;
    } catch (_) {
      return false;
    }
  }

  static bool _safeIsAndroid() {
    try {
      return Platform.isAndroid;
    } catch (_) {
      return false;
    }
  }

  Future<dynamic> _handleIncomingCall(MethodCall call) async {
    switch (call.method) {
      case 'onNativeAction':
        final args = call.arguments;
        if (args is Map) {
          final action = args['action']?.toString() ?? '';
          final fileIdHex = args['fileIdHex']?.toString();
          final rawPayload = args['payload'];
          Uint8List? payload;
          if (rawPayload is Uint8List) {
            payload = rawPayload;
          }
          _actionController.add(
            NativeActionEvent(
              action: action,
              fileIdHex: fileIdHex,
              payload: payload,
            ),
          );
        }
        return null;
      default:
        return null;
    }
  }

  /// Checks whether the WinFsp driver is installed on Windows.
  /// Always returns `true` on non-Windows platforms (no WinFsp needed).
  Future<bool> checkWinFspAvailable() async {
    if (!isWindows) return true;
    try {
      final result = await _channel.invokeMethod<bool>('checkWinFspAvailable');
      return result ?? false;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    }
  }

  /// Opens a vault file using the OS viewer without writing plaintext to shared storage.
  Future<OpenVaultFileResult> openVaultFileWithSystemApp({
    required String fileIdHex,
    required String mimeType,
    required String displayName,
    bool allowWinFspFallback = false,
  }) async {
    try {
      final map = await _channel.invokeMapMethod<String, dynamic>(
        'openVaultFileWithSystemApp',
        <String, dynamic>{
          'fileIdHex': fileIdHex,
          'mimeType': mimeType,
          'displayName': displayName,
          'allowWinFspFallback': allowWinFspFallback,
        },
      );
      if (map == null) {
        return const OpenVaultFileResult(
          opened: false,
          usedWinFspFallback: false,
          errorMessage: 'Risposta vuota dal bridge nativo.',
        );
      }
      return OpenVaultFileResult(
        opened: map['opened'] == true,
        usedWinFspFallback: map['usedWinFspFallback'] == true,
        errorMessage: map['errorMessage']?.toString(),
      );
    } on MissingPluginException {
      return OpenVaultFileResult(
        opened: false,
        usedWinFspFallback: isWindows,
        errorMessage:
            'Bridge nativo non ancora registrato su questa piattaforma. '
            'L\'apertura diretta verrà attivata al collegamento del plugin nativo.',
      );
    } on PlatformException catch (e) {
      return OpenVaultFileResult(
        opened: false,
        usedWinFspFallback: false,
        errorMessage: e.message ?? 'Errore del bridge nativo.',
      );
    }
  }

  /// Saves the encrypted/protected seed via Android Keystore or Windows DPAPI.
  Future<bool> saveProtectedSeed(Uint8List bytes) async {
    try {
      final ok = await _channel.invokeMethod<bool>(
        'saveProtectedSeed',
        <String, dynamic>{'bytes': bytes},
      );
      return ok ?? false;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    }
  }

  /// Loads the protected seed via Android Keystore or Windows DPAPI.
  Future<Uint8List?> loadProtectedSeed() async {
    try {
      return await _channel.invokeMethod<Uint8List>('loadProtectedSeed');
    } on MissingPluginException {
      return null;
    } on PlatformException {
      return null;
    }
  }

  /// Triggers a native notification (Android notification or Windows Toast).
  Future<void> showNativeNotification({
    required String title,
    required String body,
    String? fileIdHex,
    bool showTransferActions = false,
  }) async {
    try {
      await _channel.invokeMethod<void>(
        'showNativeNotification',
        <String, dynamic>{
          'title': title,
          'body': body,
          'fileIdHex': fileIdHex,
          'showTransferActions': showTransferActions,
        },
      );
    } on MissingPluginException {
      // Silently ignored in headless tests or environments without native plugin.
    } on PlatformException {
      // Do not crash UI if notification permission is denied.
    }
  }

  /// Updates the desktop System Tray status indicator.
  Future<void> updateTrayStatus({
    required bool online,
    required int standbyCount,
    required int activeSeeders,
  }) async {
    try {
      await _channel.invokeMethod<void>(
        'updateTrayStatus',
        <String, dynamic>{
          'online': online,
          'standbyCount': standbyCount,
          'activeSeeders': activeSeeders,
        },
      );
    } on MissingPluginException {
      // Ignored on platforms without system tray support.
    } on PlatformException {
      // Non-fatal UI status update.
    }
  }

  /// Returns a writable app-private directory for vault state storage.
  /// Android: `context.filesDir/p2pvault_data`. Windows: `%LOCALAPPDATA%\P2PVault\vault`.
  Future<String?> getAppDataDir() async {
    try {
      final path = await _channel.invokeMethod<String>('getAppDataDir');
      if (path != null && path.trim().isNotEmpty) {
        return path.trim();
      }
      return null;
    } on MissingPluginException {
      return null;
    } on PlatformException {
      return null;
    }
  }

  /// Requests an Android camera QR scan through the native channel when supported.
  /// Returns `null` on desktop platforms or if the user cancels.
  Future<String?> scanQrCodeNative() async {
    if (!isAndroid) return null;
    try {
      return await _channel.invokeMethod<String>('scanQrCode');
    } on MissingPluginException {
      return null;
    } on PlatformException {
      return null;
    }
  }

  void dispose() {
    _actionController.close();
  }
}
