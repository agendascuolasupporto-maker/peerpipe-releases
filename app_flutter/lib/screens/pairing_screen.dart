import 'dart:async';
import 'dart:convert';
import 'dart:math';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:qr_flutter/qr_flutter.dart';

import '../core/models.dart';
import '../core/uri_validator.dart';
import '../core/vault_controller.dart';

/// Pairing screen with three tabs:
/// 1. QR Code (generates QR from `#fragment` invite URI, copy, native scan on Android / paste on Windows)
/// 2. Link Invito (strict `#fragment` validator rejecting `?query` and missing `#`)
/// 3. Password (SPAKE2) with role selector, 5:00 countdown, step-by-step Base64URL exchange,
///    and irreversible session invalidation on first MAC failure.
class PairingScreen extends StatelessWidget {
  const PairingScreen({
    super.key,
    required this.controller,
  });

  final VaultController controller;

  @override
  Widget build(BuildContext context) {
    return DefaultTabController(
      length: 3,
      child: Column(
        children: <Widget>[
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 12, 16, 8),
            child: Row(
              children: <Widget>[
                Expanded(
                  child: Text(
                    'Pairing sicuro',
                    style: Theme.of(context)
                        .textTheme
                        .headlineSmall
                        ?.copyWith(fontWeight: FontWeight.w700),
                  ),
                ),
              ],
            ),
          ),
          const TabBar(
            tabs: <Tab>[
              Tab(icon: Icon(Icons.qr_code_2_rounded), text: 'QR Code'),
              Tab(icon: Icon(Icons.link_rounded), text: 'Link Invito'),
              Tab(icon: Icon(Icons.password_rounded), text: 'SPAKE2'),
            ],
          ),
          Expanded(
            child: TabBarView(
              children: <Widget>[
                _QrPairingTab(controller: controller),
                _LinkPairingTab(controller: controller),
                _Spake2PairingTab(controller: controller),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

class _QrPairingTab extends StatefulWidget {
  const _QrPairingTab({required this.controller});
  final VaultController controller;

  @override
  State<_QrPairingTab> createState() => _QrPairingTabState();
}

class _QrPairingTabState extends State<_QrPairingTab> {
  InviteLink? _invite;
  bool _loading = false;
  final _scanPasteCtrl = TextEditingController();
  final _scanLabelCtrl = TextEditingController();
  String? _scanError;

  @override
  void dispose() {
    _scanPasteCtrl.dispose();
    _scanLabelCtrl.dispose();
    super.dispose();
  }

  Future<void> _generateQr() async {
    setState(() => _loading = true);
    final link = await widget.controller.generateInviteLink(expiresInSecs: 3600);
    if (!mounted) return;
    setState(() {
      _invite = link;
      _loading = false;
    });
  }

  Future<void> _copyInvite() async {
    final uri = _invite?.uri;
    if (uri == null) return;
    await Clipboard.setData(ClipboardData(text: uri));
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(
      const SnackBar(content: Text('Link di invito copiato negli appunti.')),
    );
  }

  Future<void> _scanWithCamera() async {
    final scanned = await widget.controller.nativeChannel.scanQrCodeNative();
    if (!mounted) return;
    if (scanned != null && scanned.isNotEmpty) {
      _scanPasteCtrl.text = scanned;
      _validateAndImport();
    } else {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text(
            'Scanner fotocamera non disponibile su questo dispositivo: incolla il link #fragment sotto.',
          ),
        ),
      );
    }
  }

  Future<void> _validateAndImport() async {
    final validation = UriValidator.validateInviteUri(_scanPasteCtrl.text);
    if (!validation.isValid) {
      setState(() => _scanError = validation.errorMessage);
      return;
    }
    setState(() => _scanError = null);
    final added = await widget.controller.importInviteLink(
      uri: _scanPasteCtrl.text.trim(),
      label: _scanLabelCtrl.text.trim().isEmpty
          ? 'Contatto QR'
          : _scanLabelCtrl.text.trim(),
    );
    if (added != null && mounted) {
      _scanPasteCtrl.clear();
      _scanLabelCtrl.clear();
    }
  }

  @override
  Widget build(BuildContext context) {
    final isAndroid = widget.controller.nativeChannel.isAndroid;
    final scheme = Theme.of(context).colorScheme;

    return SingleChildScrollView(
      padding: const EdgeInsets.all(16),
      child: Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 680),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              Card(
                child: Padding(
                  padding: const EdgeInsets.all(20),
                  child: Column(
                    children: <Widget>[
                      Text(
                        'Il tuo codice QR di invito',
                        style: Theme.of(context)
                            .textTheme
                            .titleMedium
                            ?.copyWith(fontWeight: FontWeight.w700),
                      ),
                      const SizedBox(height: 6),
                      Text(
                        'Il payload Base64URL risiede esclusivamente nel fragment URI dopo "#".',
                        textAlign: TextAlign.center,
                        style: Theme.of(context).textTheme.bodySmall?.copyWith(
                              color: scheme.onSurfaceVariant,
                            ),
                      ),
                      const SizedBox(height: 16),
                      if (_invite != null) ...<Widget>[
                        Container(
                          padding: const EdgeInsets.all(14),
                          decoration: BoxDecoration(
                            color: Colors.white,
                            borderRadius: BorderRadius.circular(16),
                            border: Border.all(color: scheme.outlineVariant),
                          ),
                          child: QrImageView(
                            data: _invite!.uri,
                            version: QrVersions.auto,
                            size: 210,
                            backgroundColor: Colors.white,
                          ),
                        ),
                        const SizedBox(height: 12),
                        Text(
                          'Scade: ${formatTimestamp(_invite!.expiresAt)}',
                          style: Theme.of(context).textTheme.bodySmall,
                        ),
                        const SizedBox(height: 12),
                      ],
                      Wrap(
                        spacing: 10,
                        runSpacing: 8,
                        alignment: WrapAlignment.center,
                        children: <Widget>[
                          FilledButton.icon(
                            onPressed: _loading ? null : _generateQr,
                            icon: const Icon(Icons.qr_code_rounded, size: 18),
                            label: Text(
                              _invite == null ? 'Genera QR' : 'Rigenera QR',
                            ),
                          ),
                          if (_invite != null)
                            OutlinedButton.icon(
                              onPressed: _copyInvite,
                              icon: const Icon(Icons.copy_rounded, size: 18),
                              label: const Text('Copia link'),
                            ),
                        ],
                      ),
                    ],
                  ),
                ),
              ),
              const SizedBox(height: 14),
              Card(
                child: Padding(
                  padding: const EdgeInsets.all(20),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: <Widget>[
                      Text(
                        isAndroid
                            ? 'Scansiona o incolla invito'
                            : 'Importa invito (modalità Desktop Windows)',
                        style: Theme.of(context)
                            .textTheme
                            .titleMedium
                            ?.copyWith(fontWeight: FontWeight.w700),
                      ),
                      const SizedBox(height: 12),
                      if (isAndroid) ...<Widget>[
                        FilledButton.tonalIcon(
                          onPressed: _scanWithCamera,
                          icon: const Icon(Icons.qr_code_scanner_rounded),
                          label: const Text('Scansiona QR con fotocamera'),
                        ),
                        const SizedBox(height: 12),
                      ],
                      TextField(
                        controller: _scanLabelCtrl,
                        decoration: const InputDecoration(
                          labelText: 'Nome contatto',
                          hintText: 'es. Chiara',
                          prefixIcon: Icon(Icons.person_outline_rounded),
                        ),
                      ),
                      const SizedBox(height: 10),
                      TextField(
                        controller: _scanPasteCtrl,
                        decoration: InputDecoration(
                          labelText: 'Link QR / #fragment',
                          hintText: 'p2pvault://pair#<base64url>',
                          errorText: _scanError,
                          prefixIcon: const Icon(Icons.link_rounded),
                        ),
                      ),
                      const SizedBox(height: 12),
                      FilledButton.icon(
                        onPressed: _validateAndImport,
                        icon: const Icon(Icons.person_add_rounded, size: 18),
                        label: const Text('Valida e aggiungi contatto'),
                      ),
                    ],
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _LinkPairingTab extends StatefulWidget {
  const _LinkPairingTab({required this.controller});
  final VaultController controller;

  @override
  State<_LinkPairingTab> createState() => _LinkPairingTabState();
}

class _LinkPairingTabState extends State<_LinkPairingTab> {
  final _importUriCtrl = TextEditingController();
  final _importLabelCtrl = TextEditingController();
  InviteLink? _generated;
  String? _validationError;

  @override
  void dispose() {
    _importUriCtrl.dispose();
    _importLabelCtrl.dispose();
    super.dispose();
  }

  Future<void> _generate() async {
    final link = await widget.controller.generateInviteLink(expiresInSecs: 3600);
    if (!mounted) return;
    setState(() => _generated = link);
  }

  void _onUriChanged(String value) {
    if (value.trim().isEmpty) {
      setState(() => _validationError = null);
      return;
    }
    final res = UriValidator.validateInviteUri(value);
    setState(() => _validationError = res.isValid ? null : res.errorMessage);
  }

  Future<void> _import() async {
    final res = UriValidator.validateInviteUri(_importUriCtrl.text);
    if (!res.isValid) {
      setState(() => _validationError = res.errorMessage);
      return;
    }
    setState(() => _validationError = null);
    final contact = await widget.controller.importInviteLink(
      uri: _importUriCtrl.text.trim(),
      label: _importLabelCtrl.text.trim().isEmpty
          ? 'Nuovo peer'
          : _importLabelCtrl.text.trim(),
    );
    if (contact != null && mounted) {
      _importUriCtrl.clear();
      _importLabelCtrl.clear();
    }
  }

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return SingleChildScrollView(
      padding: const EdgeInsets.all(16),
      child: Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 680),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              Card(
                child: Padding(
                  padding: const EdgeInsets.all(20),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: <Widget>[
                      Text(
                        'Genera link di invito #fragment',
                        style: Theme.of(context)
                            .textTheme
                            .titleMedium
                            ?.copyWith(fontWeight: FontWeight.w700),
                      ),
                      const SizedBox(height: 6),
                      Text(
                        'I link usano solo il fragment URI dopo "#" (mai query string "?"), '
                        'evitando l\'invio del token ai server web.',
                        style: Theme.of(context).textTheme.bodySmall?.copyWith(
                              color: scheme.onSurfaceVariant,
                            ),
                      ),
                      const SizedBox(height: 12),
                      if (_generated != null) ...<Widget>[
                        Container(
                          padding: const EdgeInsets.all(12),
                          decoration: BoxDecoration(
                            color: scheme.surfaceContainerHighest,
                            borderRadius: BorderRadius.circular(12),
                          ),
                          child: SelectableText(
                            _generated!.uri,
                            style: const TextStyle(
                              fontSize: 12,
                              fontFamily: 'monospace',
                            ),
                          ),
                        ),
                        const SizedBox(height: 10),
                      ],
                      Wrap(
                        spacing: 10,
                        runSpacing: 8,
                        children: <Widget>[
                          FilledButton.icon(
                            onPressed: _generate,
                            icon: const Icon(Icons.add_link_rounded, size: 18),
                            label: const Text('Genera link'),
                          ),
                          if (_generated != null)
                            OutlinedButton.icon(
                              onPressed: () async {
                                await Clipboard.setData(
                                  ClipboardData(text: _generated!.uri),
                                );
                                if (!context.mounted) return;
                                ScaffoldMessenger.of(context).showSnackBar(
                                  const SnackBar(
                                    content: Text('Link copiato negli appunti.'),
                                  ),
                                );
                              },
                              icon: const Icon(Icons.copy_rounded, size: 18),
                              label: const Text('Copia'),
                            ),
                        ],
                      ),
                    ],
                  ),
                ),
              ),
              const SizedBox(height: 14),
              Card(
                child: Padding(
                  padding: const EdgeInsets.all(20),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: <Widget>[
                      Text(
                        'Importa link ricevuto',
                        style: Theme.of(context)
                            .textTheme
                            .titleMedium
                            ?.copyWith(fontWeight: FontWeight.w700),
                      ),
                      const SizedBox(height: 12),
                      TextField(
                        controller: _importLabelCtrl,
                        decoration: const InputDecoration(
                          labelText: 'Etichetta contatto',
                          hintText: 'es. Studio Legale',
                          prefixIcon: Icon(Icons.badge_outlined),
                        ),
                      ),
                      const SizedBox(height: 10),
                      TextField(
                        key: const Key('invite_link_input'),
                        controller: _importUriCtrl,
                        onChanged: _onUriChanged,
                        maxLines: 2,
                        decoration: InputDecoration(
                          labelText: 'URI di invito (solo #fragment)',
                          hintText: 'p2pvault://pair#<base64url>',
                          errorText: _validationError,
                          errorMaxLines: 3,
                          prefixIcon: const Icon(Icons.link_rounded),
                        ),
                      ),
                      const SizedBox(height: 12),
                      FilledButton.icon(
                        key: const Key('invite_link_import_button'),
                        onPressed: _import,
                        icon: const Icon(Icons.verified_user_outlined, size: 18),
                        label: const Text('Importa contatto'),
                      ),
                    ],
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _Spake2PairingTab extends StatefulWidget {
  const _Spake2PairingTab({required this.controller});
  final VaultController controller;

  @override
  State<_Spake2PairingTab> createState() => _Spake2PairingTabState();
}

class _Spake2PairingTabState extends State<_Spake2PairingTab> {
  final _passphraseCtrl = TextEditingController();
  final _peerMsgCtrl = TextEditingController();
  final _peerBundleCtrl = TextEditingController();
  final _peerMacCtrl = TextEditingController();
  final _peerLabelCtrl = TextEditingController();
  final _peerNodeIdCtrl = TextEditingController();
  final _peerSignKeyCtrl = TextEditingController();
  final _peerDhKeyCtrl = TextEditingController();
  final _peerDirectAddrsCtrl = TextEditingController();

  static final RegExp _hex64Regex = RegExp(r'^[0-9a-fA-F]{64}$');
  static const String _step1Prefix = 'P2P1:';
  static const String _confirmPrefix = 'P2PC:';

  bool _isInitiator = true;
  bool _showManualFields = false;
  SpakeStart? _started;
  SpakeConfirm? _confirm;
  String? _localError;
  String? _localSuccess;
  bool _invalidated = false;
  Timer? _countdownTimer;
  int _remainingSeconds = 0;

  @override
  void dispose() {
    _countdownTimer?.cancel();
    _passphraseCtrl.dispose();
    _peerMsgCtrl.dispose();
    _peerBundleCtrl.dispose();
    _peerMacCtrl.dispose();
    _peerLabelCtrl.dispose();
    _peerNodeIdCtrl.dispose();
    _peerSignKeyCtrl.dispose();
    _peerDhKeyCtrl.dispose();
    _peerDirectAddrsCtrl.dispose();
    super.dispose();
  }

  void _generateShortCode() {
    final rng = Random.secure();
    String grp() => rng.nextInt(1000).toString().padLeft(3, '0');
    setState(() {
      _passphraseCtrl.text = '${grp()}-${grp()}-${grp()}';
    });
  }

  String _encodeStep1(String publicMsgB64) => '$_step1Prefix$publicMsgB64';

  String _decodeStep1(String raw) {
    final trimmed = raw.trim();
    if (trimmed.startsWith(_step1Prefix)) {
      return trimmed.substring(_step1Prefix.length).trim();
    }
    return trimmed;
  }

  String _encodeConfirmBundle(SpakeConfirm c) {
    final payload = <String, dynamic>{
      'm': c.confirmMacB64,
      'n': c.nodeId,
      's': c.signPubkeyHex,
      'd': c.dhPubkeyHex,
      if (c.directAddrs.isNotEmpty) 'a': c.directAddrs,
    };
    final b64 = base64Url.encode(utf8.encode(jsonEncode(payload))).replaceAll('=', '');
    return '$_confirmPrefix$b64';
  }

  bool _tryApplyConfirmBundle(String raw) {
    final trimmed = raw.trim();
    if (!trimmed.startsWith(_confirmPrefix)) return false;
    final b64Raw = trimmed.substring(_confirmPrefix.length).trim();
    if (b64Raw.isEmpty) return false;
    try {
      final padded = b64Raw.padRight((b64Raw.length + 3) & ~3, '=');
      final decoded = jsonDecode(utf8.decode(base64Url.decode(padded)));
      if (decoded is! Map) return false;
      final mac = decoded['m']?.toString() ?? '';
      final nodeId = decoded['n']?.toString() ?? '';
      final signKey = decoded['s']?.toString() ?? '';
      final dhKey = decoded['d']?.toString() ?? '';
      final rawAddrs = decoded['a'];
      final addrs = rawAddrs is List
          ? rawAddrs.map((dynamic e) => e.toString().trim()).where((String s) => s.isNotEmpty).toList()
          : const <String>[];
      _peerMacCtrl.text = mac;
      _peerNodeIdCtrl.text = nodeId;
      _peerSignKeyCtrl.text = signKey;
      _peerDhKeyCtrl.text = dhKey;
      _peerDirectAddrsCtrl.text = addrs.join(', ');
      return true;
    } catch (_) {
      return false;
    }
  }

  void _startTimer(int expiresAt) {
    _countdownTimer?.cancel();
    final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    _remainingSeconds = (expiresAt - now).clamp(0, 300);
    _countdownTimer = Timer.periodic(const Duration(seconds: 1), (Timer t) {
      if (!mounted) {
        t.cancel();
        return;
      }
      final current = DateTime.now().millisecondsSinceEpoch ~/ 1000;
      final left = expiresAt - current;
      if (left <= 0) {
        t.cancel();
        setState(() {
          _remainingSeconds = 0;
          _invalidated = true;
          _localError = 'Sessione SPAKE2 scaduta (limite massimo 5:00).';
        });
      } else {
        setState(() => _remainingSeconds = left);
      }
    });
  }

  Future<void> _startSession() async {
    setState(() {
      _localError = null;
      _localSuccess = null;
      _invalidated = false;
      _confirm = null;
    });
    try {
      final bridge = widget.controller.bridge;
      final res = _isInitiator
          ? await bridge.spake2StartInitiator(_passphraseCtrl.text)
          : await bridge.spake2StartResponder(_passphraseCtrl.text);
      if (!mounted) return;
      setState(() => _started = res);
      _startTimer(res.expiresAt);
    } catch (e) {
      if (!mounted) return;
      setState(() => _localError = e.toString());
    }
  }

  Future<void> _processPeerMsg() async {
    final started = _started;
    if (started == null || _invalidated) return;
    setState(() => _localError = null);
    try {
      final res = await widget.controller.bridge.spake2ProcessPeerMsg(
        sessionId: started.sessionId,
        peerMsgB64: _decodeStep1(_peerMsgCtrl.text),
      );
      if (!mounted) return;
      setState(() => _confirm = res);
    } catch (e) {
      _countdownTimer?.cancel();
      if (!mounted) return;
      setState(() {
        _invalidated = true;
        _localError = e.toString();
      });
    }
  }

  Future<void> _verifyConfirmMac() async {
    final started = _started;
    if (started == null || _invalidated) return;

    final bundleText = _peerBundleCtrl.text.trim();
    if (bundleText.isNotEmpty) {
      if (!_tryApplyConfirmBundle(bundleText)) {
        setState(() {
          _localError =
              'Codice Conferma non valido: incolla la stringa completa che inizia con "$_confirmPrefix".';
        });
        return;
      }
    }

    final peerMac = _peerMacCtrl.text.trim();
    final peerNodeId = _peerNodeIdCtrl.text.trim();
    final peerSignKey = _peerSignKeyCtrl.text.trim();
    final peerDhKey = _peerDhKeyCtrl.text.trim();
    final directAddrs = _peerDirectAddrsCtrl.text
        .split(',')
        .map((String s) => s.trim())
        .where((String s) => s.isNotEmpty)
        .toList(growable: false);

    if (peerMac.isEmpty) {
      setState(() {
        _localError = 'Inserisci il MAC di conferma Base64URL ricevuto dal peer.';
      });
      return;
    }
    if (!_hex64Regex.hasMatch(peerNodeId)) {
      setState(() {
        _localError = 'Node ID peer obbligatorio: inserisci esattamente 64 caratteri esadecimali.';
      });
      return;
    }
    if (!_hex64Regex.hasMatch(peerSignKey)) {
      setState(() {
        _localError =
            'Chiave firma Ed25519 peer obbligatoria: inserisci esattamente 64 caratteri esadecimali.';
      });
      return;
    }
    if (!_hex64Regex.hasMatch(peerDhKey)) {
      setState(() {
        _localError =
            'Chiave DH X25519 peer obbligatoria: inserisci esattamente 64 caratteri esadecimali.';
      });
      return;
    }

    setState(() => _localError = null);
    try {
      final contact = await widget.controller.bridge.spake2VerifyConfirm(
        sessionId: started.sessionId,
        peerConfirmB64: peerMac,
        peerLabel: _peerLabelCtrl.text,
        peerNodeId: peerNodeId,
        peerSignPubkeyHex: peerSignKey,
        peerDhPubkeyHex: peerDhKey,
        directAddrs: directAddrs,
      );
      _countdownTimer?.cancel();
      await widget.controller.refreshAll();
      if (!mounted) return;
      setState(() {
        _localSuccess = 'Pairing SPAKE2 completato con "${contact.label}".';
        _started = null;
        _confirm = null;
        _passphraseCtrl.clear();
        _peerMsgCtrl.clear();
        _peerBundleCtrl.clear();
        _peerMacCtrl.clear();
        _peerLabelCtrl.clear();
        _peerNodeIdCtrl.clear();
        _peerSignKeyCtrl.clear();
        _peerDhKeyCtrl.clear();
        _peerDirectAddrsCtrl.clear();
      });
    } catch (e) {
      _countdownTimer?.cancel();
      if (!mounted) return;
      setState(() {
        _invalidated = true;
        _localError = '$e — Avvia una nuova sessione per riprovare.';
      });
    }
  }

  void _resetSession() {
    _countdownTimer?.cancel();
    setState(() {
      _started = null;
      _confirm = null;
      _invalidated = false;
      _localError = null;
      _localSuccess = null;
      _remainingSeconds = 0;
    });
  }

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;

    return SingleChildScrollView(
      padding: const EdgeInsets.all(16),
      child: Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 680),
          child: Card(
            child: Padding(
              padding: const EdgeInsets.all(20),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: <Widget>[
                  Row(
                    children: <Widget>[
                      Expanded(
                        child: Text(
                          'Pairing con password (SPAKE2 + Argon2id)',
                          style: Theme.of(context)
                              .textTheme
                              .titleMedium
                              ?.copyWith(fontWeight: FontWeight.w700),
                        ),
                      ),
                      if (_started != null)
                        Chip(
                          avatar: const Icon(Icons.timer_outlined, size: 16),
                          label: Text(
                            formatCountdown(_remainingSeconds),
                            style: TextStyle(
                              fontWeight: FontWeight.w700,
                              color: _remainingSeconds < 60
                                  ? scheme.error
                                  : scheme.primary,
                            ),
                          ),
                        ),
                    ],
                  ),
                  const SizedBox(height: 6),
                  Text(
                    'Scadenza automatica 5:00. Al primo errore del MAC di conferma '
                    'la sessione viene invalidata definitivamente.',
                    style: Theme.of(context).textTheme.bodySmall?.copyWith(
                          color: scheme.onSurfaceVariant,
                        ),
                  ),
                  const SizedBox(height: 16),
                  SegmentedButton<bool>(
                    segments: const <ButtonSegment<bool>>[
                      ButtonSegment<bool>(
                        value: true,
                        label: Text('Iniziatore'),
                        icon: Icon(Icons.north_east_rounded),
                      ),
                      ButtonSegment<bool>(
                        value: false,
                        label: Text('Rispondente'),
                        icon: Icon(Icons.south_west_rounded),
                      ),
                    ],
                    selected: <bool>{_isInitiator},
                    onSelectionChanged: _started == null
                        ? (Set<bool> s) => setState(() => _isInitiator = s.first)
                        : null,
                  ),
                  const SizedBox(height: 14),
                  Row(
                    children: <Widget>[
                      Expanded(
                        child: TextField(
                          controller: _passphraseCtrl,
                          enabled: _started == null,
                          decoration: const InputDecoration(
                            labelText: 'Codice / passphrase condivisa',
                            hintText: 'es. 842-195-307',
                            prefixIcon: Icon(Icons.key_rounded),
                          ),
                        ),
                      ),
                      if (_started == null) ...<Widget>[
                        const SizedBox(width: 8),
                        OutlinedButton.icon(
                          onPressed: _generateShortCode,
                          icon: const Icon(Icons.casino_outlined, size: 18),
                          label: const Text('Genera'),
                        ),
                      ],
                    ],
                  ),
                  const SizedBox(height: 12),
                  if (_started == null)
                    FilledButton.icon(
                      onPressed: _startSession,
                      icon: const Icon(Icons.play_arrow_rounded),
                      label: const Text('Avvia sessione (5:00)'),
                    )
                  else ...<Widget>[
                    _CopyableValueBox(
                      title: '1. Copia e invia questo Codice 1 al peer',
                      value: _encodeStep1(_started!.publicMsgB64),
                    ),
                    const SizedBox(height: 12),
                    TextField(
                      controller: _peerMsgCtrl,
                      enabled: !_invalidated && _confirm == null,
                      decoration: const InputDecoration(
                        labelText: '2. Incolla Codice 1 del peer',
                        hintText: 'P2P1:...',
                        prefixIcon: Icon(Icons.sync_alt_rounded),
                      ),
                    ),
                    const SizedBox(height: 10),
                    if (_confirm == null)
                      FilledButton.icon(
                        onPressed: _invalidated ? null : _processPeerMsg,
                        icon: const Icon(Icons.auto_fix_high_rounded, size: 18),
                        label: const Text('Genera Codice Conferma'),
                      ),
                    if (_confirm != null) ...<Widget>[
                      const SizedBox(height: 10),
                      _CopyableValueBox(
                        title: '3. Copia e invia questo unico Codice Conferma al peer',
                        value: _encodeConfirmBundle(_confirm!),
                      ),
                      const SizedBox(height: 12),
                      TextField(
                        key: const Key('spake2_peer_label_field'),
                        controller: _peerLabelCtrl,
                        enabled: !_invalidated,
                        decoration: const InputDecoration(
                          labelText: 'Nome contatto peer',
                          prefixIcon: Icon(Icons.person_outline_rounded),
                        ),
                      ),
                      const SizedBox(height: 10),
                      TextField(
                        key: const Key('spake2_peer_bundle_field'),
                        controller: _peerBundleCtrl,
                        enabled: !_invalidated,
                        onChanged: (String value) {
                          if (_tryApplyConfirmBundle(value)) {
                            setState(() => _localError = null);
                          }
                        },
                        decoration: const InputDecoration(
                          labelText: '4. Incolla Codice Conferma del peer',
                          hintText: 'P2PC:...',
                          helperText:
                              'Include e autentica automaticamente MAC, chiavi e indirizzi contro MitM.',
                          prefixIcon: Icon(Icons.verified_rounded),
                        ),
                      ),
                      const SizedBox(height: 4),
                      ExpansionTile(
                        tilePadding: EdgeInsets.zero,
                        initiallyExpanded: _showManualFields,
                        onExpansionChanged: (bool open) {
                          setState(() => _showManualFields = open);
                        },
                        title: Text(
                          'Dettagli tecnici / inserimento manuale',
                          style: Theme.of(context).textTheme.bodySmall?.copyWith(
                                color: scheme.onSurfaceVariant,
                              ),
                        ),
                        children: <Widget>[
                          const SizedBox(height: 6),
                          TextField(
                            key: const Key('spake2_peer_mac_field'),
                            controller: _peerMacCtrl,
                            enabled: !_invalidated,
                            decoration: const InputDecoration(
                              labelText: 'MAC di conferma (Base64URL)',
                            ),
                          ),
                          const SizedBox(height: 8),
                          TextField(
                            key: const Key('spake2_peer_node_id_field'),
                            controller: _peerNodeIdCtrl,
                            enabled: !_invalidated,
                            decoration: const InputDecoration(
                              labelText: 'Node ID peer (hex 64 char)',
                            ),
                          ),
                          const SizedBox(height: 8),
                          TextField(
                            key: const Key('spake2_peer_sign_key_field'),
                            controller: _peerSignKeyCtrl,
                            enabled: !_invalidated,
                            decoration: const InputDecoration(
                              labelText: 'Chiave firma Ed25519 peer (hex 64 char)',
                            ),
                          ),
                          const SizedBox(height: 8),
                          TextField(
                            key: const Key('spake2_peer_dh_key_field'),
                            controller: _peerDhKeyCtrl,
                            enabled: !_invalidated,
                            decoration: const InputDecoration(
                              labelText: 'Chiave DH X25519 peer (hex 64 char)',
                            ),
                          ),
                          const SizedBox(height: 8),
                          TextField(
                            key: const Key('spake2_peer_direct_addrs_field'),
                            controller: _peerDirectAddrsCtrl,
                            enabled: !_invalidated,
                            decoration: const InputDecoration(
                              labelText: 'Indirizzi diretti peer (virgola)',
                            ),
                          ),
                          const SizedBox(height: 8),
                        ],
                      ),
                      const SizedBox(height: 12),
                      FilledButton.icon(
                        key: const Key('spake2_verify_button'),
                        onPressed: _invalidated ? null : _verifyConfirmMac,
                        icon: const Icon(Icons.check_circle_outline_rounded),
                        label: const Text('Verifica e completa pairing'),
                      ),
                    ],
                    const SizedBox(height: 8),
                    TextButton.icon(
                      onPressed: _resetSession,
                      icon: const Icon(Icons.refresh_rounded, size: 18),
                      label: const Text('Chiudi / Nuova sessione'),
                    ),
                  ],
                  if (_localError != null) ...<Widget>[
                    const SizedBox(height: 12),
                    Container(
                      padding: const EdgeInsets.all(12),
                      decoration: BoxDecoration(
                        color: scheme.errorContainer,
                        borderRadius: BorderRadius.circular(12),
                      ),
                      child: Text(
                        _localError!,
                        style: TextStyle(color: scheme.onErrorContainer),
                      ),
                    ),
                  ],
                  if (_localSuccess != null) ...<Widget>[
                    const SizedBox(height: 12),
                    Container(
                      padding: const EdgeInsets.all(12),
                      decoration: BoxDecoration(
                        color: scheme.secondaryContainer,
                        borderRadius: BorderRadius.circular(12),
                      ),
                      child: Text(
                        _localSuccess!,
                        style: TextStyle(color: scheme.onSecondaryContainer),
                      ),
                    ),
                  ],
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _CopyableValueBox extends StatelessWidget {
  const _CopyableValueBox({
    required this.title,
    required this.value,
  });

  final String title;
  final String value;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Container(
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: scheme.surfaceContainerHighest,
        borderRadius: BorderRadius.circular(12),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            children: <Widget>[
              Expanded(
                child: Text(
                  title,
                  style: Theme.of(context)
                      .textTheme
                      .labelMedium
                      ?.copyWith(fontWeight: FontWeight.w700),
                ),
              ),
              IconButton(
                visualDensity: VisualDensity.compact,
                tooltip: 'Copia',
                onPressed: () async {
                  await Clipboard.setData(ClipboardData(text: value));
                  if (!context.mounted) return;
                  ScaffoldMessenger.of(context).showSnackBar(
                    const SnackBar(content: Text('Valore copiato negli appunti.')),
                  );
                },
                icon: const Icon(Icons.copy_rounded, size: 18),
              ),
            ],
          ),
          SelectableText(
            value,
            style: const TextStyle(fontSize: 12, fontFamily: 'monospace'),
          ),
        ],
      ),
    );
  }
}
