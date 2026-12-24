import 'dart:async';
import 'dart:math';

import 'package:flutter/foundation.dart';

import 'models.dart';
import 'native_channel.dart';
import 'vault_service.dart';

/// Central reactive controller managing vault lifecycle, contacts, groups,
/// live transfer queue, vault explorer filters, and native notifications.
class VaultController extends ChangeNotifier {
  VaultController({
    required this._bridge,
    required this._nativeChannel,
    String? stateDir,
  }) : _stateDir = stateDir ?? './p2pvault_data',
       _hasExplicitStateDir = stateDir != null {
    _eventSub = _bridge.events.listen(_handleBridgeEvent);
    _nativeActionSub = _nativeChannel.onNativeAction.listen(_handleNativeAction);
  }

  final VaultBridgeService _bridge;
  final NativeChannelService _nativeChannel;
  String _stateDir;
  final bool _hasExplicitStateDir;
  bool _stateDirResolved = false;

  String get stateDir => _stateDir;

  Future<String> _ensureStateDir() async {
    if (_hasExplicitStateDir || _stateDirResolved) {
      return _stateDir;
    }
    final resolved = await _nativeChannel.getAppDataDir();
    if (resolved != null && resolved.isNotEmpty) {
      _stateDir = resolved;
      _stateDirResolved = true;
      return _stateDir;
    }
    if (_nativeChannel.isAndroid) {
      throw const VaultBridgeException(
        'Impossibile ottenere una cartella dati scrivibile su Android.',
      );
    }
    _stateDirResolved = true;
    return _stateDir;
  }

  StreamSubscription<BridgeEvent>? _eventSub;
  StreamSubscription<NativeActionEvent>? _nativeActionSub;

  bool _initializing = true;
  bool _busy = false;
  bool _vaultExists = false;
  bool _isUnlocked = false;
  bool _nodeOnline = false;
  int _activeSeeders = 0;
  bool _offlineMode = false;
  String? _lastError;
  String? _statusMessage;

  VaultIdentity? _identity;
  List<ContactItem> _contacts = const <ContactItem>[];
  List<GroupItem> _groups = const <GroupItem>[];
  List<TransferItem> _transfers = const <TransferItem>[];
  List<VaultFileItem> _vaultFiles = const <VaultFileItem>[];
  final Set<String> _notifiedOfferIds = <String>{};

  // Vault explorer filters
  String _searchQuery = '';
  FileCategory _selectedCategory = FileCategory.all;
  String? _selectedGroupFilter;

  // Navigation tab index
  int _selectedTabIndex = 0;

  // Getters
  bool get initializing => _initializing;
  bool get busy => _busy;
  bool get vaultExists => _vaultExists;
  bool get isUnlocked => _isUnlocked;
  bool get nodeOnline => _nodeOnline;
  int get activeSeeders => _activeSeeders;
  bool get offlineMode => _offlineMode;
  String? get lastError => _lastError;
  String? get statusMessage => _statusMessage;
  VaultIdentity? get identity => _identity;
  List<ContactItem> get contacts => _contacts;
  List<GroupItem> get groups => _groups;
  List<TransferItem> get transfers => _transfers;
  List<VaultFileItem> get vaultFiles => _vaultFiles;
  String get searchQuery => _searchQuery;
  FileCategory get selectedCategory => _selectedCategory;
  String? get selectedGroupFilter => _selectedGroupFilter;
  int get selectedTabIndex => _selectedTabIndex;
  NativeChannelService get nativeChannel => _nativeChannel;
  VaultBridgeService get bridge => _bridge;

  int get standbyCount =>
      _transfers.where((t) => t.isIncomingStandby).length;

  void setSelectedTab(int index) {
    if (_selectedTabIndex == index) return;
    _selectedTabIndex = index;
    notifyListeners();
  }

  void clearMessages() {
    if (_lastError == null && _statusMessage == null) return;
    _lastError = null;
    _statusMessage = null;
    notifyListeners();
  }

  Future<void> bootstrap() async {
    _initializing = true;
    notifyListeners();
    try {
      final dir = await _ensureStateDir();
      _vaultExists = await _bridge.vaultExists(dir);
    } catch (e) {
      _lastError = e.toString();
    } finally {
      _initializing = false;
      notifyListeners();
    }
  }

  Future<bool> createVault({
    required String nickname,
    String? pin,
    required bool offlineMode,
  }) async {
    return _runBusy(() async {
      final dir = await _ensureStateDir();
      _offlineMode = offlineMode;
      final normalizedPin = (pin != null && pin.isNotEmpty) ? pin : null;
      final VaultIdentity id;

      if (normalizedPin != null || _nativeChannel.isWindows) {
        // Argon2id (PIN) on all platforms, or Windows DPAPI when PIN is omitted.
        id = await _bridge.initVault(
          stateDir: dir,
          nickname: nickname,
          pin: normalizedPin,
          offlineMode: offlineMode,
        );
      } else {
        // Android / non-Windows without PIN: protect a 32-byte wrapKey via OS Keystore.
        final rng = Random.secure();
        final wrapKey = Uint8List.fromList(
          List<int>.generate(32, (_) => rng.nextInt(256)),
        );
        try {
          final saved = await _nativeChannel.saveProtectedSeed(wrapKey);
          if (!saved) {
            throw const VaultBridgeException(
              'Impossibile proteggere la chiave del vault nel keystore hardware. '
              'Imposta un PIN locale per continuare in sicurezza.',
            );
          }
          id = await _bridge.initVaultWithWrapKey(
            stateDir: dir,
            nickname: nickname,
            wrapKey: wrapKey,
            offlineMode: offlineMode,
          );
        } finally {
          wrapKey.fillRange(0, wrapKey.length, 0);
        }
      }

      _identity = id;
      _vaultExists = true;
      _isUnlocked = true;
      _nodeOnline = true;
      await refreshAll();
      await _syncTray();
      return true;
    });
  }

  Future<bool> unlockVault({
    String? pin,
    required bool offlineMode,
  }) async {
    return _runBusy(() async {
      final dir = await _ensureStateDir();
      _offlineMode = offlineMode;
      final normalizedPin = (pin != null && pin.isNotEmpty) ? pin : null;
      final VaultIdentity id;

      if (normalizedPin != null || _nativeChannel.isWindows) {
        id = await _bridge.unlockVault(
          stateDir: dir,
          pin: normalizedPin,
          offlineMode: offlineMode,
        );
      } else {
        final rawKey = await _nativeChannel.loadProtectedSeed();
        if (rawKey == null || rawKey.length != 32) {
          throw const VaultBridgeException(
            'Chiave protetta non trovata nel keystore di sistema. '
            'Inserisci il PIN per sbloccare il vault.',
          );
        }
        final wrapKey = Uint8List.fromList(rawKey);
        try {
          rawKey.fillRange(0, rawKey.length, 0);
          id = await _bridge.unlockVaultWithWrapKey(
            stateDir: dir,
            wrapKey: wrapKey,
            offlineMode: offlineMode,
          );
        } finally {
          wrapKey.fillRange(0, wrapKey.length, 0);
        }
      }

      _identity = id;
      _isUnlocked = true;
      _nodeOnline = true;
      await refreshAll();
      await _syncTray();
      return true;
    });
  }

  Future<void> lockVault() async {
    await _runBusy(() async {
      await _bridge.lockVault();
      _isUnlocked = false;
      _nodeOnline = false;
      _activeSeeders = 0;
      _identity = null;
      _contacts = const <ContactItem>[];
      _groups = const <GroupItem>[];
      _transfers = const <TransferItem>[];
      _vaultFiles = const <VaultFileItem>[];
      _notifiedOfferIds.clear();
      _selectedTabIndex = 0;
      await _syncTray();
      return true;
    });
  }

  Future<void> refreshAll() async {
    if (!_isUnlocked) return;
    final results = await Future.wait<dynamic>(<Future<dynamic>>[
      _bridge.listContacts(),
      _bridge.listGroups(),
      _bridge.listTransfers(),
      _bridge.listVaultFiles(
        query: _searchQuery.isEmpty ? null : _searchQuery,
        category: _selectedCategory,
        groupIdHex: _selectedGroupFilter,
      ),
    ]);
    _contacts = results[0] as List<ContactItem>;
    _groups = results[1] as List<GroupItem>;
    _transfers = results[2] as List<TransferItem>;
    _vaultFiles = results[3] as List<VaultFileItem>;
    _activeSeeders = _transfers
        .where((t) => t.status == TransferStatus.seeding)
        .fold<int>(0, (acc, t) => acc + t.seederCount);
    notifyListeners();
    await _syncTray();
  }

  Future<void> refreshVaultFiles() async {
    if (!_isUnlocked) return;
    _vaultFiles = await _bridge.listVaultFiles(
      query: _searchQuery.isEmpty ? null : _searchQuery,
      category: _selectedCategory,
      groupIdHex: _selectedGroupFilter,
    );
    notifyListeners();
  }

  Future<void> setSearchQuery(String query) async {
    _searchQuery = query;
    await refreshVaultFiles();
  }

  Future<void> setCategoryFilter(FileCategory category) async {
    _selectedCategory = category;
    await refreshVaultFiles();
  }

  Future<void> setGroupFilter(String? groupIdHex) async {
    _selectedGroupFilter = groupIdHex;
    await refreshVaultFiles();
  }

  Future<void> removeContact(String nodeId) async {
    await _runBusy(() async {
      await _bridge.removeContact(nodeId);
      _contacts = await _bridge.listContacts();
      _statusMessage = 'Contatto rimosso.';
      return true;
    });
  }

  Future<InviteLink?> generateInviteLink({
    int expiresInSecs = 3600,
    String? groupIdHex,
  }) async {
    try {
      clearMessages();
      return await _bridge.generateInviteLink(
        expiresInSecs: expiresInSecs,
        groupIdHex: groupIdHex,
      );
    } catch (e) {
      _lastError = e.toString();
      notifyListeners();
      return null;
    }
  }

  Future<ContactItem?> importInviteLink({
    required String uri,
    required String label,
  }) async {
    ContactItem? added;
    await _runBusy(() async {
      added = await _bridge.importInviteLink(uri: uri, label: label);
      _contacts = await _bridge.listContacts();
      _statusMessage = 'Contatto "${added!.label}" aggiunto tramite link #fragment.';
      return true;
    });
    return added;
  }

  Future<GroupItem?> createGroup({
    required String name,
    required List<String> memberNodeIds,
  }) async {
    GroupItem? created;
    await _runBusy(() async {
      created = await _bridge.createGroup(
        name: name,
        memberNodeIds: memberNodeIds,
      );
      _groups = await _bridge.listGroups();
      _statusMessage = 'Gruppo "${created!.name}" creato (Epoca ${created!.epoch}).';
      return true;
    });
    return created;
  }

  Future<GroupItem?> addGroupMember({
    required String groupIdHex,
    required String nodeId,
  }) async {
    GroupItem? updated;
    await _runBusy(() async {
      updated = await _bridge.addGroupMember(
        groupIdHex: groupIdHex,
        nodeId: nodeId,
      );
      _groups = await _bridge.listGroups();
      _statusMessage =
          'Membro aggiunto: chiave di gruppo ruotata (Epoca ${updated!.epoch}).';
      return true;
    });
    return updated;
  }

  Future<GroupItem?> removeGroupMember({
    required String groupIdHex,
    required String nodeId,
  }) async {
    GroupItem? updated;
    await _runBusy(() async {
      updated = await _bridge.removeGroupMember(
        groupIdHex: groupIdHex,
        nodeId: nodeId,
      );
      _groups = await _bridge.listGroups();
      _statusMessage =
          'Membro rimosso: epoca aggiornata a ${updated!.epoch} con nuova chiave.';
      return true;
    });
    return updated;
  }

  Future<TransferItem?> sendFile1v1({
    required String filePath,
    required String contactNodeId,
    String? displayName,
    String? mimeType,
  }) async {
    TransferItem? item;
    await _runBusy(() async {
      item = await _bridge.sendFile1v1(
        filePath: filePath,
        contactNodeId: contactNodeId,
        displayName: displayName,
        mimeType: mimeType,
      );
      await refreshAll();
      _statusMessage = 'Offerta cifrata inviata.';
      return true;
    });
    return item;
  }

  Future<TransferItem?> sendFileToGroup({
    required String filePath,
    required String groupIdHex,
    String? displayName,
    String? mimeType,
  }) async {
    TransferItem? item;
    await _runBusy(() async {
      item = await _bridge.sendFileToGroup(
        filePath: filePath,
        groupIdHex: groupIdHex,
        displayName: displayName,
        mimeType: mimeType,
      );
      await refreshAll();
      _statusMessage = 'Offerta cifrata distribuita al gruppo.';
      return true;
    });
    return item;
  }

  Future<void> acceptTransfer(String fileIdHex) async {
    await _runBusy(() async {
      await _bridge.acceptTransfer(fileIdHex);
      await refreshAll();
      _statusMessage = 'Trasferimento accettato e salvato nel vault cifrato.';
      return true;
    });
  }

  Future<void> rejectTransfer(String fileIdHex) async {
    await _runBusy(() async {
      await _bridge.rejectTransfer(fileIdHex);
      await refreshAll();
      _statusMessage = 'Offerta rifiutata: nessun byte scaricato.';
      return true;
    });
  }

  Future<void> pauseTransfer(String fileIdHex) async {
    await _runBusy(() async {
      await _bridge.pauseTransfer(fileIdHex);
      await refreshAll();
      _statusMessage = 'Trasferimento messo in pausa.';
      return true;
    });
  }

  Future<void> resumeTransfer(String fileIdHex) async {
    await _runBusy(() async {
      await _bridge.resumeTransfer(fileIdHex);
      await refreshAll();
      _statusMessage = 'Trasferimento ripreso.';
      return true;
    });
  }

  Future<void> cancelTransfer(String fileIdHex) async {
    await _runBusy(() async {
      await _bridge.cancelTransfer(fileIdHex);
      await refreshAll();
      _statusMessage = 'Trasferimento annullato.';
      return true;
    });
  }

  Future<void> deleteVaultFile(String fileIdHex) async {
    await _runBusy(() async {
      await _bridge.deleteVaultFile(fileIdHex);
      await refreshAll();
      _statusMessage = 'File cifrato eliminato dal vault.';
      return true;
    });
  }

  Future<String?> exportVaultFile({
    required String fileIdHex,
    required String destPath,
    required bool userConfirmedPrivacyLoss,
  }) async {
    String? resultPath;
    await _runBusy(() async {
      resultPath = await _bridge.exportVaultFile(
        fileIdHex: fileIdHex,
        destPath: destPath,
        userConfirmedPrivacyLoss: userConfirmedPrivacyLoss,
      );
      _statusMessage = 'Esportazione completata.';
      return true;
    });
    return resultPath;
  }

  Future<OpenVaultFileResult> openVaultFile(
    VaultFileItem file, {
    bool allowWinFspFallback = false,
  }) {
    return _nativeChannel.openVaultFileWithSystemApp(
      fileIdHex: file.fileIdHex,
      mimeType: file.mimeType,
      displayName: file.displayName,
      allowWinFspFallback: allowWinFspFallback,
    );
  }

  String? groupNameFor(String? groupIdHex) {
    if (groupIdHex == null || groupIdHex.isEmpty) return null;
    for (final g in _groups) {
      if (g.groupIdHex == groupIdHex) return g.name;
    }
    return formatShortHex(groupIdHex);
  }

  String? contactLabelFor(String? nodeId) {
    if (nodeId == null || nodeId.isEmpty) return null;
    if (_identity != null && _identity!.nodeId == nodeId) {
      return '${_identity!.nickname} (Tu)';
    }
    for (final c in _contacts) {
      if (c.nodeId == nodeId) return c.label;
    }
    return formatShortHex(nodeId);
  }

  Future<bool> _runBusy(Future<bool> Function() action) async {
    _busy = true;
    _lastError = null;
    _statusMessage = null;
    notifyListeners();
    try {
      return await action();
    } catch (e) {
      _lastError = e.toString();
      return false;
    } finally {
      _busy = false;
      notifyListeners();
    }
  }

  void _handleBridgeEvent(BridgeEvent event) {
    switch (event) {
      case TransferUpdatedEvent(:final transfer):
        final list = List<TransferItem>.from(_transfers);
        final idx = list.indexWhere((t) => t.fileIdHex == transfer.fileIdHex);
        final wasAlreadyIncomingStandby =
            idx >= 0 && list[idx].isIncomingStandby;
        if (idx >= 0) {
          final prev = list[idx];
          list[idx] = (transfer.senderNodeId == null && prev.senderNodeId != null) ? TransferItem(fileIdHex: transfer.fileIdHex, displayName: transfer.displayName, mimeType: transfer.mimeType, category: transfer.category, plaintextSize: transfer.plaintextSize, blobSize: transfer.blobSize, blobHashHex: transfer.blobHashHex, groupIdHex: transfer.groupIdHex ?? prev.groupIdHex, senderNodeId: prev.senderNodeId, isIncoming: transfer.isIncoming, status: transfer.status, seederCount: transfer.seederCount, progressPercent: transfer.progressPercent, createdAt: transfer.createdAt) : transfer;
        } else {
          list.insert(0, transfer);
        }
        _transfers = list;
        if (transfer.isIncomingStandby &&
            !wasAlreadyIncomingStandby &&
            _notifiedOfferIds.add(transfer.fileIdHex)) {
          _nativeChannel.showNativeNotification(
            title: 'Nuova offerta in attesa',
            body: 'File cifrato ricevuto: tocca per accettare o rifiutare.',
            fileIdHex: transfer.fileIdHex,
            showTransferActions: true,
          );
        }
        _syncTray();
        notifyListeners();
      case GroupUpdatedEvent(:final group):
        final list = List<GroupItem>.from(_groups);
        final idx = list.indexWhere((g) => g.groupIdHex == group.groupIdHex);
        if (idx >= 0) {
          list[idx] = group;
        } else {
          list.add(group);
        }
        _groups = list;
        notifyListeners();
      case ContactAddedEvent(:final contact):
        final list = List<ContactItem>.from(_contacts);
        list.removeWhere((c) => c.nodeId == contact.nodeId);
        list.add(contact);
        _contacts = list;
        notifyListeners();
      case NodeStatusChangedEvent(:final online, :final activeSeeders):
        _nodeOnline = online;
        _activeSeeders = activeSeeders;
        _syncTray();
        notifyListeners();
      case ErrorOccurredEvent(:final message):
        _lastError = message;
        notifyListeners();
    }
  }

  void _handleNativeAction(NativeActionEvent event) {
    if (event.action == 'open_transfers') {
      setSelectedTab(1);
      if (_isUnlocked) {
        refreshAll();
      }
      return;
    }
    final fileId = event.fileIdHex;
    if (fileId == null || fileId.isEmpty) return;
    if (event.action == 'accept_transfer') {
      acceptTransfer(fileId);
    } else if (event.action == 'reject_transfer') {
      rejectTransfer(fileId);
    }
  }

  Future<void> _syncTray() {
    return _nativeChannel.updateTrayStatus(
      online: _nodeOnline,
      standbyCount: standbyCount,
      activeSeeders: _activeSeeders,
    );
  }

  @override
  void dispose() {
    _eventSub?.cancel();
    _nativeActionSub?.cancel();
    super.dispose();
  }
}
