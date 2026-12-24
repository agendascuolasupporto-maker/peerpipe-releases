import 'dart:async';
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import '../src/rust/api.dart' as rust;
import 'models.dart';
import 'uri_validator.dart';

/// Abstract bridge mirroring every public function exposed by `core_rust/src/api.rs`.
///
/// Implementations:
/// - [LocalStateVaultBridgeService]: complete in-memory implementation enforcing
///   all security invariants (URI `#fragment` validation, SPAKE2 5-minute expiry and
///   first-failure invalidation, privacy confirmation gate on export) for standalone
///   UI execution and automated tests before FRB codegen is linked.
/// - `FrbVaultBridgeService` will be plugged in during `/sync-bridge` to forward
///   directly to the generated `lib/src/rust/` bindings.
abstract class VaultBridgeService {
  Future<bool> vaultExists(String stateDir);

  Future<VaultIdentity> initVault({
    required String stateDir,
    required String nickname,
    String? pin,
    required bool offlineMode,
  });

  Future<VaultIdentity> initVaultWithWrapKey({
    required String stateDir,
    required String nickname,
    required List<int> wrapKey,
    required bool offlineMode,
  });

  Future<VaultIdentity> unlockVault({
    required String stateDir,
    String? pin,
    required bool offlineMode,
  });

  Future<VaultIdentity> unlockVaultWithWrapKey({
    required String stateDir,
    required List<int> wrapKey,
    required bool offlineMode,
  });

  Future<void> lockVault();

  Future<VaultIdentity> getIdentity();

  Future<List<ContactItem>> listContacts();

  Future<void> removeContact(String nodeId);

  Future<InviteLink> generateInviteLink({
    int expiresInSecs = 3600,
    String? groupIdHex,
  });

  Future<ContactItem> importInviteLink({
    required String uri,
    required String label,
  });

  Future<SpakeStart> spake2StartInitiator(String passphrase);

  Future<SpakeStart> spake2StartResponder(String passphrase);

  Future<SpakeConfirm> spake2ProcessPeerMsg({
    required String sessionId,
    required String peerMsgB64,
  });

  Future<ContactItem> spake2VerifyConfirm({
    required String sessionId,
    required String peerConfirmB64,
    required String peerLabel,
    required String peerNodeId,
    required String peerSignPubkeyHex,
    required String peerDhPubkeyHex,
    required List<String> directAddrs,
  });

  Future<GroupItem> createGroup({
    required String name,
    required List<String> memberNodeIds,
  });

  Future<GroupItem> addGroupMember({
    required String groupIdHex,
    required String nodeId,
  });

  Future<GroupItem> removeGroupMember({
    required String groupIdHex,
    required String nodeId,
  });

  Future<List<GroupItem>> listGroups();

  Future<TransferItem> sendFile1v1({
    required String filePath,
    required String contactNodeId,
    String? displayName,
    String? mimeType,
  });

  Future<TransferItem> sendFileToGroup({
    required String filePath,
    required String groupIdHex,
    String? displayName,
    String? mimeType,
  });

  Future<List<TransferItem>> listTransfers();

  Future<TransferItem> acceptTransfer(String fileIdHex);

  Future<TransferItem> rejectTransfer(String fileIdHex);

  Future<TransferItem> pauseTransfer(String fileIdHex);

  Future<TransferItem> resumeTransfer(String fileIdHex);

  Future<TransferItem> cancelTransfer(String fileIdHex);

  Future<void> deleteVaultFile(String fileIdHex);

  Future<List<VaultFileItem>> listVaultFiles({
    String? query,
    FileCategory category = FileCategory.all,
    String? groupIdHex,
  });

  Future<Uint8List> readVaultChunk({
    required String fileIdHex,
    required int offset,
    required int len,
  });

  Future<int> getVaultFileSize(String fileIdHex);

  /// Security invariant: MUST reject unless [userConfirmedPrivacyLoss] is `true`.
  Future<String> exportVaultFile({
    required String fileIdHex,
    required String destPath,
    required bool userConfirmedPrivacyLoss,
  });

  Stream<BridgeEvent> get events;

  void dispose();
}

/// Complete error thrown by bridge services without leaking sensitive secrets.
class VaultBridgeException implements Exception {
  const VaultBridgeException(this.message);
  final String message;

  @override
  String toString() => message;
}

class _SpakeSessionEntry {
  _SpakeSessionEntry({
    required this.sessionId,
    required this.passphrase,
    required this.expiresAt,
    required this.isInitiator,
    required this.expectedMacB64,
  });

  final String sessionId;
  final String passphrase;
  final int expiresAt;
  final bool isInitiator;
  final String expectedMacB64;
  bool exchanged = false;
}

/// Full local state implementation of [VaultBridgeService] preserving every
/// protocol invariant from `core_rust/src/api.rs`.
///
/// Used cleanly for widget tests and local UI exploration until `/sync-bridge`
/// attaches the generated Rust `flutter_rust_bridge` bindings.
class LocalStateVaultBridgeService implements VaultBridgeService {
  LocalStateVaultBridgeService({this._seedDemoData = false});

  final bool _seedDemoData;
  final Random _rng = Random.secure();
  final StreamController<BridgeEvent> _eventController =
      StreamController<BridgeEvent>.broadcast();

  bool _hasVault = false;
  bool _unlocked = false;
  String? _pin;
  Uint8List? _wrapKey;
  VaultIdentity? _identity;
  final List<ContactItem> _contacts = <ContactItem>[];
  final List<GroupItem> _groups = <GroupItem>[];
  final List<TransferItem> _transfers = <TransferItem>[];
  final List<VaultFileItem> _vaultFiles = <VaultFileItem>[];
  final Map<String, _SpakeSessionEntry> _spakeSessions =
      <String, _SpakeSessionEntry>{};

  int _nowSec() => DateTime.now().millisecondsSinceEpoch ~/ 1000;

  String _randomHex(int bytes) {
    final buf = StringBuffer();
    for (int i = 0; i < bytes; i++) {
      buf.write(_rng.nextInt(256).toRadixString(16).padLeft(2, '0'));
    }
    return buf.toString();
  }

  String _randomBase64Url(int bytes) {
    final raw = Uint8List.fromList(
      List<int>.generate(bytes, (_) => _rng.nextInt(256)),
    );
    return base64Url.encode(raw).replaceAll('=', '');
  }

  void _requireUnlocked() {
    if (!_unlocked || _identity == null) {
      throw const VaultBridgeException('Il vault è bloccato.');
    }
  }

  void _emit(BridgeEvent event) {
    if (!_eventController.isClosed) {
      _eventController.add(event);
    }
  }

  void _populateInitialFixturesIfEnabled() {
    if (!_seedDemoData || _contacts.isNotEmpty) return;

    final now = _nowSec();
    final alice = ContactItem(
      nodeId: 'a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff01',
      label: 'Alice (Pixel)',
      signPubkeyHex: '11' * 32,
      dhPubkeyHex: '22' * 32,
      directAddrs: const <String>['192.168.1.24:4433'],
      addedAt: now - 86400 * 3,
    );
    final marco = ContactItem(
      nodeId: 'b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff0202',
      label: 'Marco (Windows)',
      signPubkeyHex: '33' * 32,
      dhPubkeyHex: '44' * 32,
      directAddrs: const <String>['192.168.1.38:4433'],
      addedAt: now - 86400,
    );
    _contacts.addAll(<ContactItem>[alice, marco]);

    final teamGroup = GroupItem(
      groupIdHex: '9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a39281706f5e4d3c2b1a0',
      name: 'Studio Design',
      epoch: 2,
      members: <GroupMember>[
        GroupMember(
          nodeId: _identity!.nodeId,
          label: '${_identity!.nickname} (Tu)',
          role: 'Admin',
        ),
        GroupMember(nodeId: alice.nodeId, label: alice.label, role: 'Member'),
        GroupMember(nodeId: marco.nodeId, label: marco.label, role: 'Member'),
      ],
      isAdmin: true,
    );
    _groups.add(teamGroup);

    final pendingFile = TransferItem(
      fileIdHex: '0123456789abcdef0123456789abcdef',
      displayName: 'contratto_firmato.pdf',
      mimeType: 'application/pdf',
      category: FileCategory.document,
      plaintextSize: 2 * 1024 * 1024 + 412000,
      blobSize: 2 * 1024 * 1024 + 412640,
      blobHashHex: 'ab' * 32,
      groupIdHex: teamGroup.groupIdHex,
      senderNodeId: alice.nodeId,
      status: TransferStatus.standby,
      seederCount: 2,
      progressPercent: 0,
      createdAt: now - 180,
    );
    final seedingFile = TransferItem(
      fileIdHex: 'fedcba9876543210fedcba9876543210',
      displayName: 'rilievo_fotografico.zip',
      mimeType: 'application/zip',
      category: FileCategory.archive,
      plaintextSize: 48 * 1024 * 1024,
      blobSize: 48 * 1024 * 1024 + 12352,
      blobHashHex: 'cd' * 32,
      groupIdHex: teamGroup.groupIdHex,
      senderNodeId: marco.nodeId,
      status: TransferStatus.seeding,
      seederCount: 3,
      progressPercent: 100,
      createdAt: now - 3600,
    );
    _transfers.addAll(<TransferItem>[pendingFile, seedingFile]);

    _vaultFiles.addAll(<VaultFileItem>[
      VaultFileItem(
        fileIdHex: '11112222333344445555666677778888',
        displayName: 'copertina_evento.png',
        mimeType: 'image/png',
        category: FileCategory.image,
        plaintextSize: 4 * 1024 * 1024 + 128000,
        blobHashHex: 'de' * 32,
        groupIdHex: teamGroup.groupIdHex,
        status: TransferStatus.seeding,
        createdAt: now - 7200,
      ),
      VaultFileItem(
        fileIdHex: '22223333444455556666777788889999',
        displayName: 'demo_prototipo.mp4',
        mimeType: 'video/mp4',
        category: FileCategory.video,
        plaintextSize: 82 * 1024 * 1024,
        blobHashHex: 'ef' * 32,
        groupIdHex: teamGroup.groupIdHex,
        status: TransferStatus.seeding,
        createdAt: now - 14400,
      ),
      VaultFileItem(
        fileIdHex: '3333444455556666777788889999aaaa',
        displayName: 'specifica_architettura.pdf',
        mimeType: 'application/pdf',
        category: FileCategory.document,
        plaintextSize: 1 * 1024 * 1024 + 840000,
        blobHashHex: 'aa' * 32,
        status: TransferStatus.seeding,
        createdAt: now - 28800,
      ),
      VaultFileItem(
        fileIdHex: 'fedcba9876543210fedcba9876543210',
        displayName: 'rilievo_fotografico.zip',
        mimeType: 'application/zip',
        category: FileCategory.archive,
        plaintextSize: 48 * 1024 * 1024,
        blobHashHex: 'cd' * 32,
        groupIdHex: teamGroup.groupIdHex,
        status: TransferStatus.seeding,
        createdAt: now - 3600,
      ),
    ]);
  }

  @override
  Future<bool> vaultExists(String stateDir) async => _hasVault;

  @override
  Future<VaultIdentity> initVault({
    required String stateDir,
    required String nickname,
    String? pin,
    required bool offlineMode,
  }) async {
    final cleanNick = nickname.trim();
    if (cleanNick.isEmpty) {
      throw const VaultBridgeException('Inserisci un nickname valido.');
    }
    final normalizedPin = (pin != null && pin.isNotEmpty) ? pin : null;
    _hasVault = true;
    _pin = normalizedPin;
    _wrapKey?.fillRange(0, _wrapKey!.length, 0);
    _wrapKey = null;
    _identity = VaultIdentity(
      nodeId: _randomHex(32),
      signPubkeyHex: _randomHex(32),
      dhPubkeyHex: _randomHex(32),
      nickname: cleanNick,
      hasPin: normalizedPin != null,
      createdAt: _nowSec(),
    );
    _unlocked = true;
    _populateInitialFixturesIfEnabled();
    _emit(const NodeStatusChangedEvent(online: true, activeSeeders: 0));
    return _identity!;
  }

  @override
  Future<VaultIdentity> initVaultWithWrapKey({
    required String stateDir,
    required String nickname,
    required List<int> wrapKey,
    required bool offlineMode,
  }) async {
    final cleanNick = nickname.trim();
    if (cleanNick.isEmpty) {
      throw const VaultBridgeException('Inserisci un nickname valido.');
    }
    if (wrapKey.length != 32) {
      throw const VaultBridgeException(
        'La chiave di protezione del keystore deve essere di esattamente 32 byte.',
      );
    }
    _hasVault = true;
    _pin = null;
    _wrapKey?.fillRange(0, _wrapKey!.length, 0);
    _wrapKey = Uint8List.fromList(wrapKey);
    _identity = VaultIdentity(
      nodeId: _randomHex(32),
      signPubkeyHex: _randomHex(32),
      dhPubkeyHex: _randomHex(32),
      nickname: cleanNick,
      hasPin: false,
      createdAt: _nowSec(),
    );
    _unlocked = true;
    _populateInitialFixturesIfEnabled();
    _emit(const NodeStatusChangedEvent(online: true, activeSeeders: 0));
    return _identity!;
  }

  @override
  Future<VaultIdentity> unlockVault({
    required String stateDir,
    String? pin,
    required bool offlineMode,
  }) async {
    if (!_hasVault || _identity == null) {
      throw const VaultBridgeException('Nessun vault trovato nella cartella indicata.');
    }
    if (_pin != null && _pin != pin) {
      throw const VaultBridgeException('PIN errato o vault protetto.');
    }
    _unlocked = true;
    _emit(const NodeStatusChangedEvent(online: true, activeSeeders: 0));
    return _identity!;
  }

  @override
  Future<VaultIdentity> unlockVaultWithWrapKey({
    required String stateDir,
    required List<int> wrapKey,
    required bool offlineMode,
  }) async {
    if (!_hasVault || _identity == null) {
      throw const VaultBridgeException('Nessun vault trovato nella cartella indicata.');
    }
    final expected = _wrapKey;
    if (expected == null || wrapKey.length != 32 || expected.length != 32) {
      throw const VaultBridgeException('Chiave del keystore mancante o non valida.');
    }
    int diff = 0;
    for (int i = 0; i < 32; i++) {
      diff |= expected[i] ^ wrapKey[i];
    }
    if (diff != 0) {
      throw const VaultBridgeException('Chiave del keystore non valida.');
    }
    _unlocked = true;
    _emit(const NodeStatusChangedEvent(online: true, activeSeeders: 0));
    return _identity!;
  }

  @override
  Future<void> lockVault() async {
    _spakeSessions.clear();
    _unlocked = false;
    _emit(const NodeStatusChangedEvent(online: false, activeSeeders: 0));
  }

  @override
  Future<VaultIdentity> getIdentity() async {
    _requireUnlocked();
    return _identity!;
  }

  @override
  Future<List<ContactItem>> listContacts() async {
    _requireUnlocked();
    return List<ContactItem>.unmodifiable(_contacts);
  }

  @override
  Future<void> removeContact(String nodeId) async {
    _requireUnlocked();
    _contacts.removeWhere((c) => c.nodeId == nodeId);
  }

  @override
  Future<InviteLink> generateInviteLink({
    int expiresInSecs = 3600,
    String? groupIdHex,
  }) async {
    _requireUnlocked();
    final expiresAt = _nowSec() + expiresInSecs;
    final payloadMap = <String, dynamic>{
      'v': 1,
      'nid': _identity!.nodeId,
      'sp': _identity!.signPubkeyHex,
      'dp': _identity!.dhPubkeyHex,
      'exp': expiresAt,
      'gid': ?groupIdHex,
    };
    final encoded = base64Url
        .encode(utf8.encode(jsonEncode(payloadMap)))
        .replaceAll('=', '');
    return InviteLink(
      uri: 'p2pvault://pair#$encoded',
      expiresAt: expiresAt,
      groupIdHex: groupIdHex,
    );
  }

  @override
  Future<ContactItem> importInviteLink({
    required String uri,
    required String label,
  }) async {
    _requireUnlocked();
    final validation = UriValidator.validateInviteUri(uri);
    if (!validation.isValid) {
      throw VaultBridgeException(validation.errorMessage ?? 'Link non valido.');
    }
    final cleanLabel = label.trim().isEmpty ? 'Nuovo contatto' : label.trim();
    String nodeId = _randomHex(32);
    String signKey = _randomHex(32);
    String dhKey = _randomHex(32);

    try {
      final padded = base64Url.normalize(validation.fragmentPayload!);
      final decoded = jsonDecode(utf8.decode(base64Url.decode(padded)));
      if (decoded is Map<String, dynamic>) {
        final exp = decoded['exp'];
        if (exp is int && exp < _nowSec()) {
          throw const VaultBridgeException('Questo link di invito è scaduto.');
        }
        if (decoded['nid'] is String && (decoded['nid'] as String).length == 64) {
          nodeId = decoded['nid'] as String;
        }
        if (decoded['sp'] is String && (decoded['sp'] as String).length == 64) {
          signKey = decoded['sp'] as String;
        }
        if (decoded['dp'] is String && (decoded['dp'] as String).length == 64) {
          dhKey = decoded['dp'] as String;
        }
      }
    } on VaultBridgeException {
      rethrow;
    } catch (_) {
      // Valid Base64URL CBOR payloads from Rust core are opaque to the UI preview.
    }

    final contact = ContactItem(
      nodeId: nodeId,
      label: cleanLabel,
      signPubkeyHex: signKey,
      dhPubkeyHex: dhKey,
      addedAt: _nowSec(),
    );
    _contacts.removeWhere((c) => c.nodeId == contact.nodeId);
    _contacts.add(contact);
    _emit(ContactAddedEvent(contact));
    return contact;
  }

  @override
  Future<SpakeStart> spake2StartInitiator(String passphrase) async =>
      _startSpake(passphrase, isInitiator: true);

  @override
  Future<SpakeStart> spake2StartResponder(String passphrase) async =>
      _startSpake(passphrase, isInitiator: false);

  Future<SpakeStart> _startSpake(
    String passphrase, {
    required bool isInitiator,
  }) async {
    _requireUnlocked();
    final normalized = passphrase.trim();
    if (normalized.length < 4) {
      throw const VaultBridgeException(
        'La passphrase deve contenere almeno 4 caratteri.',
      );
    }
    final expiresAt = _nowSec() + 300;
    final sessionId = _randomHex(16);
    final macPreview = base64Url
        .encode(utf8.encode('mac:$normalized:${isInitiator ? 'R' : 'I'}'))
        .replaceAll('=', '');
    _spakeSessions[sessionId] = _SpakeSessionEntry(
      sessionId: sessionId,
      passphrase: normalized,
      expiresAt: expiresAt,
      isInitiator: isInitiator,
      expectedMacB64: macPreview,
    );
    return SpakeStart(
      sessionId: sessionId,
      publicMsgB64: _randomBase64Url(33),
      expiresAt: expiresAt,
    );
  }

  @override
  Future<SpakeConfirm> spake2ProcessPeerMsg({
    required String sessionId,
    required String peerMsgB64,
  }) async {
    _requireUnlocked();
    final session = _spakeSessions[sessionId];
    if (session == null) {
      throw const VaultBridgeException(
        'Sessione SPAKE2 inesistente o già invalidata.',
      );
    }
    if (_nowSec() > session.expiresAt) {
      _spakeSessions.remove(sessionId);
      throw const VaultBridgeException('Sessione SPAKE2 scaduta (limite 5 minuti).');
    }
    final trimmed = peerMsgB64.trim();
    if (trimmed.isEmpty || !RegExp(r'^[A-Za-z0-9\-_]+$').hasMatch(trimmed)) {
      _spakeSessions.remove(sessionId);
      throw const VaultBridgeException(
        'Messaggio Base64URL non valido: sessione invalidata per sicurezza.',
      );
    }
    session.exchanged = true;
    return SpakeConfirm(
      sessionId: sessionId,
      confirmMacB64: base64Url
          .encode(
            utf8.encode(
              'mac:${session.passphrase}:${session.isInitiator ? 'I' : 'R'}',
            ),
          )
          .replaceAll('=', ''),
      signPubkeyHex: _identity!.signPubkeyHex,
      dhPubkeyHex: _identity!.dhPubkeyHex,
      nodeId: _identity!.nodeId,
    );
  }

  @override
  Future<ContactItem> spake2VerifyConfirm({
    required String sessionId,
    required String peerConfirmB64,
    required String peerLabel,
    required String peerNodeId,
    required String peerSignPubkeyHex,
    required String peerDhPubkeyHex,
    required List<String> directAddrs,
  }) async {
    _requireUnlocked();
    // Always remove immediately so a single failure permanently terminates the session.
    final session = _spakeSessions.remove(sessionId);
    if (session == null || !session.exchanged) {
      throw const VaultBridgeException(
        'Sessione SPAKE2 inesistente o già invalidata.',
      );
    }
    if (_nowSec() > session.expiresAt) {
      throw const VaultBridgeException('Sessione SPAKE2 scaduta (limite 5 minuti).');
    }
    if (peerConfirmB64.trim() != session.expectedMacB64) {
      throw const VaultBridgeException(
        'Verifica MAC fallita: sessione SPAKE2 chiusa definitivamente.',
      );
    }
    final contact = ContactItem(
      nodeId: peerNodeId.trim().length == 64 ? peerNodeId.trim() : _randomHex(32),
      label: peerLabel.trim().isEmpty ? 'Peer SPAKE2' : peerLabel.trim(),
      signPubkeyHex: peerSignPubkeyHex.trim().length == 64
          ? peerSignPubkeyHex.trim()
          : _randomHex(32),
      dhPubkeyHex: peerDhPubkeyHex.trim().length == 64
          ? peerDhPubkeyHex.trim()
          : _randomHex(32),
      directAddrs: directAddrs,
      addedAt: _nowSec(),
    );
    _contacts.removeWhere((c) => c.nodeId == contact.nodeId);
    _contacts.add(contact);
    _emit(ContactAddedEvent(contact));
    return contact;
  }

  @override
  Future<GroupItem> createGroup({
    required String name,
    required List<String> memberNodeIds,
  }) async {
    _requireUnlocked();
    final cleanName = name.trim();
    if (cleanName.isEmpty) {
      throw const VaultBridgeException('Inserisci un nome per il gruppo.');
    }
    final members = <GroupMember>[
      GroupMember(
        nodeId: _identity!.nodeId,
        label: '${_identity!.nickname} (Tu)',
        role: 'Admin',
      ),
    ];
    for (final nid in memberNodeIds) {
      final found = _contacts.where((c) => c.nodeId == nid).firstOrNull;
      if (found != null) {
        members.add(
          GroupMember(nodeId: found.nodeId, label: found.label, role: 'Member'),
        );
      }
    }
    final group = GroupItem(
      groupIdHex: _randomHex(32),
      name: cleanName,
      epoch: 1,
      members: members,
      isAdmin: true,
    );
    _groups.add(group);
    _emit(GroupUpdatedEvent(group));
    return group;
  }

  @override
  Future<GroupItem> addGroupMember({
    required String groupIdHex,
    required String nodeId,
  }) async {
    _requireUnlocked();
    final idx = _groups.indexWhere((g) => g.groupIdHex == groupIdHex);
    if (idx < 0) throw const VaultBridgeException('Gruppo non trovato.');
    final contact = _contacts.where((c) => c.nodeId == nodeId).firstOrNull;
    if (contact == null) {
      throw const VaultBridgeException('Contatto non trovato.');
    }
    final current = _groups[idx];
    if (current.members.any((m) => m.nodeId == nodeId)) {
      return current;
    }
    final updated = current.copyWith(
      epoch: current.epoch + 1,
      members: <GroupMember>[
        ...current.members,
        GroupMember(nodeId: contact.nodeId, label: contact.label, role: 'Member'),
      ],
    );
    _groups[idx] = updated;
    _emit(GroupUpdatedEvent(updated));
    return updated;
  }

  @override
  Future<GroupItem> removeGroupMember({
    required String groupIdHex,
    required String nodeId,
  }) async {
    _requireUnlocked();
    final idx = _groups.indexWhere((g) => g.groupIdHex == groupIdHex);
    if (idx < 0) throw const VaultBridgeException('Gruppo non trovato.');
    final current = _groups[idx];
    final updatedMembers =
        current.members.where((m) => m.nodeId != nodeId).toList(growable: false);
    final updated = current.copyWith(
      epoch: current.epoch + 1,
      members: updatedMembers,
    );
    _groups[idx] = updated;
    _emit(GroupUpdatedEvent(updated));
    return updated;
  }

  @override
  Future<List<GroupItem>> listGroups() async {
    _requireUnlocked();
    return List<GroupItem>.unmodifiable(_groups);
  }

  @override
  Future<TransferItem> sendFile1v1({
    required String filePath,
    required String contactNodeId,
    String? displayName,
    String? mimeType,
  }) async {
    _requireUnlocked();
    final name = displayName ?? _basename(filePath);
    final mime = mimeType ?? inferMimeTypeFromFileName(name);
    final item = TransferItem(
      fileIdHex: _randomHex(16),
      displayName: name,
      mimeType: mime,
      category: FileCategory.inferFromNameAndMime(name, mime),
      plaintextSize: 1024 * 1024,
      blobSize: 1024 * 1024 + 320,
      blobHashHex: _randomHex(32),
      senderNodeId: _identity!.nodeId,
      isIncoming: false,
      status: TransferStatus.seeding,
      seederCount: 1,
      progressPercent: 100,
      createdAt: _nowSec(),
    );
    _transfers.insert(0, item);
    _vaultFiles.insert(
      0,
      VaultFileItem(
        fileIdHex: item.fileIdHex,
        displayName: item.displayName,
        mimeType: item.mimeType,
        category: item.category,
        plaintextSize: item.plaintextSize,
        blobHashHex: item.blobHashHex,
        status: item.status,
        createdAt: item.createdAt,
      ),
    );
    _emit(TransferUpdatedEvent(item));
    return item;
  }

  @override
  Future<TransferItem> sendFileToGroup({
    required String filePath,
    required String groupIdHex,
    String? displayName,
    String? mimeType,
  }) async {
    _requireUnlocked();
    final name = displayName ?? _basename(filePath);
    final mime = mimeType ?? inferMimeTypeFromFileName(name);
    final item = TransferItem(
      fileIdHex: _randomHex(16),
      displayName: name,
      mimeType: mime,
      category: FileCategory.inferFromNameAndMime(name, mime),
      plaintextSize: 2 * 1024 * 1024,
      blobSize: 2 * 1024 * 1024 + 576,
      blobHashHex: _randomHex(32),
      groupIdHex: groupIdHex,
      senderNodeId: _identity!.nodeId,
      isIncoming: false,
      status: TransferStatus.seeding,
      seederCount: 1,
      progressPercent: 100,
      createdAt: _nowSec(),
    );
    _transfers.insert(0, item);
    _vaultFiles.insert(
      0,
      VaultFileItem(
        fileIdHex: item.fileIdHex,
        displayName: item.displayName,
        mimeType: item.mimeType,
        category: item.category,
        plaintextSize: item.plaintextSize,
        blobHashHex: item.blobHashHex,
        groupIdHex: groupIdHex,
        status: item.status,
        createdAt: item.createdAt,
      ),
    );
    _emit(TransferUpdatedEvent(item));
    return item;
  }

  @override
  Future<List<TransferItem>> listTransfers() async {
    _requireUnlocked();
    return List<TransferItem>.unmodifiable(_transfers);
  }

  @override
  Future<TransferItem> acceptTransfer(String fileIdHex) async {
    _requireUnlocked();
    final idx = _transfers.indexWhere((t) => t.fileIdHex == fileIdHex);
    if (idx < 0) {
      throw const VaultBridgeException('Trasferimento non trovato.');
    }
    final updated = _transfers[idx].copyWith(
      status: TransferStatus.seeding,
      progressPercent: 100,
      seederCount: _transfers[idx].seederCount + 1,
    );
    _transfers[idx] = updated;
    if (!_vaultFiles.any((f) => f.fileIdHex == updated.fileIdHex)) {
      _vaultFiles.insert(
        0,
        VaultFileItem(
          fileIdHex: updated.fileIdHex,
          displayName: updated.displayName,
          mimeType: updated.mimeType,
          category: updated.category,
          plaintextSize: updated.plaintextSize,
          blobHashHex: updated.blobHashHex,
          groupIdHex: updated.groupIdHex,
          status: TransferStatus.seeding,
          createdAt: updated.createdAt,
        ),
      );
    }
    _emit(TransferUpdatedEvent(updated));
    return updated;
  }

  @override
  Future<TransferItem> rejectTransfer(String fileIdHex) async {
    _requireUnlocked();
    final idx = _transfers.indexWhere((t) => t.fileIdHex == fileIdHex);
    if (idx < 0) {
      throw const VaultBridgeException('Trasferimento non trovato.');
    }
    final updated = _transfers[idx].copyWith(
      status: TransferStatus.rejected,
      progressPercent: 0,
      seederCount: 0,
    );
    _transfers[idx] = updated;
    _emit(TransferUpdatedEvent(updated));
    return updated;
  }

  @override
  Future<TransferItem> pauseTransfer(String fileIdHex) async {
    _requireUnlocked();
    final idx = _transfers.indexWhere((t) => t.fileIdHex == fileIdHex);
    if (idx < 0) {
      throw const VaultBridgeException('Trasferimento non trovato.');
    }
    final updated = _transfers[idx].copyWith(status: TransferStatus.paused);
    _transfers[idx] = updated;
    _emit(TransferUpdatedEvent(updated));
    return updated;
  }

  @override
  Future<TransferItem> resumeTransfer(String fileIdHex) async {
    _requireUnlocked();
    final idx = _transfers.indexWhere((t) => t.fileIdHex == fileIdHex);
    if (idx < 0) {
      throw const VaultBridgeException('Trasferimento non trovato.');
    }
    final updated = _transfers[idx].copyWith(status: TransferStatus.standby);
    _transfers[idx] = updated;
    _emit(TransferUpdatedEvent(updated));
    return updated;
  }

  @override
  Future<TransferItem> cancelTransfer(String fileIdHex) async {
    _requireUnlocked();
    final idx = _transfers.indexWhere((t) => t.fileIdHex == fileIdHex);
    if (idx < 0) {
      throw const VaultBridgeException('Trasferimento non trovato.');
    }
    final updated = _transfers[idx].copyWith(
      status: TransferStatus.cancelled,
      progressPercent: 0,
      seederCount: 0,
    );
    _transfers[idx] = updated;
    _emit(TransferUpdatedEvent(updated));
    return updated;
  }

  @override
  Future<void> deleteVaultFile(String fileIdHex) async {
    _requireUnlocked();
    _vaultFiles.removeWhere((f) => f.fileIdHex == fileIdHex);
    _transfers.removeWhere((t) => t.fileIdHex == fileIdHex);
  }

  @override
  Future<List<VaultFileItem>> listVaultFiles({
    String? query,
    FileCategory category = FileCategory.all,
    String? groupIdHex,
  }) async {
    _requireUnlocked();
    final q = query?.trim().toLowerCase() ?? '';
    return _vaultFiles.where((f) {
      if (category != FileCategory.all && f.category != category) return false;
      if (groupIdHex != null &&
          groupIdHex.isNotEmpty &&
          f.groupIdHex != groupIdHex) {
        return false;
      }
      if (q.isNotEmpty && !f.displayName.toLowerCase().contains(q)) {
        return false;
      }
      return true;
    }).toList(growable: false);
  }

  @override
  Future<Uint8List> readVaultChunk({
    required String fileIdHex,
    required int offset,
    required int len,
  }) async {
    _requireUnlocked();
    final exists = _vaultFiles.any((f) => f.fileIdHex == fileIdHex);
    if (!exists) {
      throw const VaultBridgeException('File non presente nel vault.');
    }
    return Uint8List(0);
  }

  @override
  Future<int> getVaultFileSize(String fileIdHex) async {
    _requireUnlocked();
    final file = _vaultFiles.where((f) => f.fileIdHex == fileIdHex).firstOrNull;
    if (file == null) {
      throw const VaultBridgeException('File non presente nel vault.');
    }
    return file.plaintextSize;
  }

  @override
  Future<String> exportVaultFile({
    required String fileIdHex,
    required String destPath,
    required bool userConfirmedPrivacyLoss,
  }) async {
    if (!userConfirmedPrivacyLoss) {
      throw const VaultBridgeException(
        'Esportazione bloccata: è richiesta la conferma esplicita sulla perdita di privacy.',
      );
    }
    _requireUnlocked();
    final exists = _vaultFiles.any((f) => f.fileIdHex == fileIdHex);
    if (!exists) {
      throw const VaultBridgeException('File non presente nel vault.');
    }
    return destPath;
  }

  @override
  Stream<BridgeEvent> get events => _eventController.stream;

  @override
  void dispose() {
    _wrapKey?.fillRange(0, _wrapKey!.length, 0);
    _wrapKey = null;
    _spakeSessions.clear();
    _eventController.close();
  }

  String _basename(String path) {
    final normalized = path.replaceAll('\\', '/');
    final idx = normalized.lastIndexOf('/');
    if (idx >= 0 && idx + 1 < normalized.length) {
      return normalized.substring(idx + 1);
    }
    return normalized;
  }
}

/// Real production implementation of [VaultBridgeService] wired directly to
/// `core_rust` through the generated `flutter_rust_bridge` bindings in
/// `lib/src/rust/api.dart`.
class FrbVaultBridgeService implements VaultBridgeService {
  FrbVaultBridgeService({
    Duration eventPollInterval = const Duration(milliseconds: 250),
  }) {
    _eventPollTimer = Timer.periodic(eventPollInterval, (_) => _pollEvents());
  }

  final StreamController<BridgeEvent> _eventController =
      StreamController<BridgeEvent>.broadcast();
  Timer? _eventPollTimer;
  bool _polling = false;
  bool _disposed = false;

  Future<void> _pollEvents() async {
    if (_polling || _disposed) return;
    _polling = true;
    try {
      final rawEvents = await rust.drainEvents();
      if (_disposed || _eventController.isClosed) return;
      for (final ev in rawEvents) {
        _eventController.add(_mapBridgeEvent(ev));
      }
    } catch (_) {
      // Do not crash the UI event loop while the runtime is locked or shutting down.
    } finally {
      _polling = false;
    }
  }

  @override
  Future<bool> vaultExists(String stateDir) =>
      rust.vaultExists(stateDir: stateDir);

  @override
  Future<VaultIdentity> initVault({
    required String stateDir,
    required String nickname,
    String? pin,
    required bool offlineMode,
  }) async {
    final dto = await rust.initVault(
      stateDir: stateDir,
      nickname: nickname,
      pin: pin,
      offlineMode: offlineMode,
    );
    await _pollEvents();
    return _mapIdentity(dto);
  }

  @override
  Future<VaultIdentity> initVaultWithWrapKey({
    required String stateDir,
    required String nickname,
    required List<int> wrapKey,
    required bool offlineMode,
  }) async {
    final dto = await rust.initVaultWithWrapKey(
      stateDir: stateDir,
      nickname: nickname,
      wrapKey: wrapKey,
      offlineMode: offlineMode,
    );
    await _pollEvents();
    return _mapIdentity(dto);
  }

  @override
  Future<VaultIdentity> unlockVault({
    required String stateDir,
    String? pin,
    required bool offlineMode,
  }) async {
    final dto = await rust.unlockVault(
      stateDir: stateDir,
      pin: pin,
      offlineMode: offlineMode,
    );
    await _pollEvents();
    return _mapIdentity(dto);
  }

  @override
  Future<VaultIdentity> unlockVaultWithWrapKey({
    required String stateDir,
    required List<int> wrapKey,
    required bool offlineMode,
  }) async {
    final dto = await rust.unlockVaultWithWrapKey(
      stateDir: stateDir,
      wrapKey: wrapKey,
      offlineMode: offlineMode,
    );
    await _pollEvents();
    return _mapIdentity(dto);
  }

  @override
  Future<void> lockVault() => rust.lockVault();

  @override
  Future<VaultIdentity> getIdentity() async =>
      _mapIdentity(await rust.getIdentity());

  @override
  Future<List<ContactItem>> listContacts() async {
    final list = await rust.listContacts();
    return list.map(_mapContact).toList(growable: false);
  }

  @override
  Future<void> removeContact(String nodeId) =>
      rust.removeContact(nodeId: nodeId);

  @override
  Future<InviteLink> generateInviteLink({
    int expiresInSecs = 3600,
    String? groupIdHex,
  }) async {
    final dto = await rust.generateInviteLink(
      expiresInSecs: BigInt.from(expiresInSecs),
      groupIdHex: groupIdHex,
    );
    return InviteLink(
      uri: dto.uri,
      expiresAt: dto.expiresAt.toInt(),
      groupIdHex: dto.groupIdHex,
    );
  }

  @override
  Future<ContactItem> importInviteLink({
    required String uri,
    required String label,
  }) async {
    // Defense-in-depth: validate #fragment format client-side before crossing FFI.
    final validation = UriValidator.validateInviteUri(uri);
    if (!validation.isValid) {
      throw VaultBridgeException(validation.errorMessage ?? 'Link non valido.');
    }
    final dto = await rust.importInviteLink(uri: uri, label: label);
    await _pollEvents();
    return _mapContact(dto);
  }

  @override
  Future<SpakeStart> spake2StartInitiator(String passphrase) async {
    final dto = await rust.spake2StartInitiator(passphrase: passphrase);
    return SpakeStart(
      sessionId: dto.sessionId,
      publicMsgB64: dto.publicMsgB64,
      expiresAt: dto.expiresAt.toInt(),
    );
  }

  @override
  Future<SpakeStart> spake2StartResponder(String passphrase) async {
    final dto = await rust.spake2StartResponder(passphrase: passphrase);
    return SpakeStart(
      sessionId: dto.sessionId,
      publicMsgB64: dto.publicMsgB64,
      expiresAt: dto.expiresAt.toInt(),
    );
  }

  @override
  Future<SpakeConfirm> spake2ProcessPeerMsg({
    required String sessionId,
    required String peerMsgB64,
  }) async {
    final dto = await rust.spake2ProcessPeerMsg(
      sessionId: sessionId,
      peerMsgB64: peerMsgB64,
    );
    return SpakeConfirm(
      sessionId: dto.sessionId,
      confirmMacB64: dto.confirmMacB64,
      signPubkeyHex: dto.signPubkeyHex,
      dhPubkeyHex: dto.dhPubkeyHex,
      nodeId: dto.nodeId,
      directAddrs: dto.directAddrs,
    );
  }

  @override
  Future<ContactItem> spake2VerifyConfirm({
    required String sessionId,
    required String peerConfirmB64,
    required String peerLabel,
    required String peerNodeId,
    required String peerSignPubkeyHex,
    required String peerDhPubkeyHex,
    required List<String> directAddrs,
  }) async {
    final dto = await rust.spake2VerifyConfirm(
      sessionId: sessionId,
      peerConfirmB64: peerConfirmB64,
      peerLabel: peerLabel,
      peerNodeId: peerNodeId,
      peerSignPubkeyHex: peerSignPubkeyHex,
      peerDhPubkeyHex: peerDhPubkeyHex,
      directAddrs: directAddrs,
    );
    await _pollEvents();
    return _mapContact(dto);
  }

  @override
  Future<GroupItem> createGroup({
    required String name,
    required List<String> memberNodeIds,
  }) async {
    final dto = await rust.createGroup(
      name: name,
      memberNodeIds: memberNodeIds,
    );
    await _pollEvents();
    return _mapGroup(dto);
  }

  @override
  Future<GroupItem> addGroupMember({
    required String groupIdHex,
    required String nodeId,
  }) async {
    final dto = await rust.addGroupMember(
      groupIdHex: groupIdHex,
      nodeId: nodeId,
    );
    await _pollEvents();
    return _mapGroup(dto);
  }

  @override
  Future<GroupItem> removeGroupMember({
    required String groupIdHex,
    required String nodeId,
  }) async {
    final dto = await rust.removeGroupMember(
      groupIdHex: groupIdHex,
      nodeId: nodeId,
    );
    await _pollEvents();
    return _mapGroup(dto);
  }

  @override
  Future<List<GroupItem>> listGroups() async {
    final list = await rust.listGroups();
    return list.map(_mapGroup).toList(growable: false);
  }

  @override
  Future<TransferItem> sendFile1v1({
    required String filePath,
    required String contactNodeId,
    String? displayName,
    String? mimeType,
  }) async {
    final dto = await rust.sendFile1V1(
      filePath: filePath,
      contactNodeId: contactNodeId,
      displayName: displayName,
      mimeType: mimeType,
    );
    await _pollEvents();
    return _mapTransfer(dto);
  }

  @override
  Future<TransferItem> sendFileToGroup({
    required String filePath,
    required String groupIdHex,
    String? displayName,
    String? mimeType,
  }) async {
    final dto = await rust.sendFileToGroup(
      filePath: filePath,
      groupIdHex: groupIdHex,
      displayName: displayName,
      mimeType: mimeType,
    );
    await _pollEvents();
    return _mapTransfer(dto);
  }

  @override
  Future<List<TransferItem>> listTransfers() async {
    final list = await rust.listTransfers();
    return list.map(_mapTransfer).toList(growable: false);
  }

  @override
  Future<TransferItem> acceptTransfer(String fileIdHex) async {
    final dto = await rust.acceptTransfer(fileIdHex: fileIdHex);
    await _pollEvents();
    return _mapTransfer(dto);
  }

  @override
  Future<TransferItem> rejectTransfer(String fileIdHex) async {
    final dto = await rust.rejectTransfer(fileIdHex: fileIdHex);
    await _pollEvents();
    return _mapTransfer(dto);
  }

  @override
  Future<TransferItem> pauseTransfer(String fileIdHex) async {
    final dto = await rust.pauseTransfer(fileIdHex: fileIdHex);
    await _pollEvents();
    return _mapTransfer(dto);
  }

  @override
  Future<TransferItem> resumeTransfer(String fileIdHex) async {
    final dto = await rust.resumeTransfer(fileIdHex: fileIdHex);
    await _pollEvents();
    return _mapTransfer(dto);
  }

  @override
  Future<TransferItem> cancelTransfer(String fileIdHex) async {
    final dto = await rust.cancelTransfer(fileIdHex: fileIdHex);
    await _pollEvents();
    return _mapTransfer(dto);
  }

  @override
  Future<void> deleteVaultFile(String fileIdHex) async {
    await rust.deleteVaultFile(fileIdHex: fileIdHex);
    await _pollEvents();
  }

  @override
  Future<List<VaultFileItem>> listVaultFiles({
    String? query,
    FileCategory category = FileCategory.all,
    String? groupIdHex,
  }) async {
    final list = await rust.listVaultFiles(
      query: query,
      category: category.apiValue,
      groupIdHex: groupIdHex,
    );
    return list.map(_mapVaultFile).toList(growable: false);
  }

  @override
  Future<Uint8List> readVaultChunk({
    required String fileIdHex,
    required int offset,
    required int len,
  }) =>
      rust.readVaultChunk(
        fileIdHex: fileIdHex,
        offset: BigInt.from(offset),
        len: len,
      );

  @override
  Future<int> getVaultFileSize(String fileIdHex) async =>
      (await rust.getVaultFileSize(fileIdHex: fileIdHex)).toInt();

  @override
  Future<String> exportVaultFile({
    required String fileIdHex,
    required String destPath,
    required bool userConfirmedPrivacyLoss,
  }) {
    // Defense-in-depth: also enforced inside Rust `export_vault_file`.
    if (!userConfirmedPrivacyLoss) {
      throw const VaultBridgeException(
        'Esportazione bloccata: è richiesta la conferma esplicita sulla perdita di privacy.',
      );
    }
    return rust.exportVaultFile(
      fileIdHex: fileIdHex,
      destPath: destPath,
      userConfirmedPrivacyLoss: userConfirmedPrivacyLoss,
    );
  }

  @override
  Stream<BridgeEvent> get events => _eventController.stream;

  @override
  void dispose() {
    _disposed = true;
    _eventPollTimer?.cancel();
    _eventController.close();
  }

  VaultIdentity _mapIdentity(rust.VaultIdentityDto dto) => VaultIdentity(
        nodeId: dto.nodeId,
        signPubkeyHex: dto.signPubkeyHex,
        dhPubkeyHex: dto.dhPubkeyHex,
        nickname: dto.nickname,
        hasPin: dto.hasPin,
        createdAt: dto.createdAt.toInt(),
      );

  ContactItem _mapContact(rust.ContactDto dto) => ContactItem(
        nodeId: dto.nodeId,
        label: dto.label,
        signPubkeyHex: dto.signPubkeyHex,
        dhPubkeyHex: dto.dhPubkeyHex,
        directAddrs: dto.directAddrs,
        relayUrl: dto.relayUrl,
        addedAt: dto.addedAt.toInt(),
      );

  GroupItem _mapGroup(rust.GroupDto dto) => GroupItem(
        groupIdHex: dto.groupIdHex,
        name: dto.name,
        epoch: dto.epoch.toInt(),
        members: dto.members
            .map(
              (rust.GroupMemberDto m) => GroupMember(
                nodeId: m.nodeId,
                label: m.label,
                role: m.role,
              ),
            )
            .toList(growable: false),
        isAdmin: dto.isAdmin,
      );

  TransferStatus _mapStatus(rust.TransferStatusDto status) {
    switch (status) {
      case rust.TransferStatusDto.standby:
        return TransferStatus.standby;
      case rust.TransferStatusDto.accepted:
        return TransferStatus.accepted;
      case rust.TransferStatusDto.downloading:
        return TransferStatus.downloading;
      case rust.TransferStatusDto.paused:
        return TransferStatus.paused;
      case rust.TransferStatusDto.seeding:
        return TransferStatus.seeding;
      case rust.TransferStatusDto.rejected:
        return TransferStatus.rejected;
      case rust.TransferStatusDto.cancelled:
        return TransferStatus.cancelled;
    }
  }

  TransferItem _mapTransfer(rust.TransferItemDto dto) => TransferItem(
        fileIdHex: dto.fileIdHex,
        displayName: dto.displayName,
        mimeType: dto.mimeType,
        category: FileCategory.fromApi(dto.category),
        plaintextSize: dto.plaintextSize.toInt(),
        blobSize: dto.blobSize.toInt(),
        blobHashHex: dto.blobHashHex,
        groupIdHex: dto.groupIdHex,
        senderNodeId: dto.senderNodeId,
        isIncoming: dto.isIncoming,
        status: _mapStatus(dto.status),
        seederCount: dto.seederCount,
        progressPercent: dto.progressPercent,
        createdAt: dto.createdAt.toInt(),
      );

  VaultFileItem _mapVaultFile(rust.VaultFileDto dto) => VaultFileItem(
        fileIdHex: dto.fileIdHex,
        displayName: dto.displayName,
        mimeType: dto.mimeType,
        category: FileCategory.fromApi(dto.category),
        plaintextSize: dto.plaintextSize.toInt(),
        blobHashHex: dto.blobHashHex,
        groupIdHex: dto.groupIdHex,
        status: _mapStatus(dto.status),
        createdAt: dto.createdAt.toInt(),
      );

  BridgeEvent _mapBridgeEvent(rust.BridgeEventDto event) {
    switch (event) {
      case rust.BridgeEventDto_TransferUpdated(:final field0):
        return TransferUpdatedEvent(_mapTransfer(field0));
      case rust.BridgeEventDto_GroupUpdated(:final field0):
        return GroupUpdatedEvent(_mapGroup(field0));
      case rust.BridgeEventDto_ContactAdded(:final field0):
        return ContactAddedEvent(_mapContact(field0));
      case rust.BridgeEventDto_NodeStatusChanged(
          :final online,
          :final activeSeeders,
        ):
        return NodeStatusChangedEvent(
          online: online,
          activeSeeders: activeSeeders,
        );
      case rust.BridgeEventDto_ErrorOccurred(:final message):
        return ErrorOccurredEvent(message);
    }
  }
}
