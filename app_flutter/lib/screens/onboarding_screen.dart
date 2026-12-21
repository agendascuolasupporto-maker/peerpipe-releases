import 'package:material_ui/material_ui.dart';

import '../core/vault_controller.dart';

/// Zero-account onboarding screen (create new local vault) or unlock screen
/// if a vault seed already exists in `stateDir`.
class OnboardingScreen extends StatefulWidget {
  const OnboardingScreen({
    super.key,
    required this.controller,
  });

  final VaultController controller;

  @override
  State<OnboardingScreen> createState() => _OnboardingScreenState();
}

class _OnboardingScreenState extends State<OnboardingScreen> {
  final _formKey = GlobalKey<FormState>();
  final _nicknameCtrl = TextEditingController();
  final _pinCtrl = TextEditingController();
  final _pinConfirmCtrl = TextEditingController();

  bool _usePin = false;
  bool _obscurePin = true;
  bool _offlineMode = false;

  @override
  void dispose() {
    _nicknameCtrl.dispose();
    _pinCtrl.dispose();
    _pinConfirmCtrl.dispose();
    super.dispose();
  }

  Future<void> _submitCreate() async {
    if (!(_formKey.currentState?.validate() ?? false)) return;
    final pin = _usePin ? _pinCtrl.text : null;
    await widget.controller.createVault(
      nickname: _nicknameCtrl.text.trim(),
      pin: pin,
      offlineMode: _offlineMode,
    );
  }

  Future<void> _submitUnlock() async {
    if (!(_formKey.currentState?.validate() ?? false)) return;
    final pin = _pinCtrl.text.isEmpty ? null : _pinCtrl.text;
    await widget.controller.unlockVault(
      pin: pin,
      offlineMode: _offlineMode,
    );
  }

  @override
  Widget build(BuildContext context) {
    final c = widget.controller;
    final scheme = Theme.of(context).colorScheme;
    final isUnlock = c.vaultExists;

    return Scaffold(
      body: SafeArea(
        child: Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(24),
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 460),
              child: Card(
                child: Padding(
                  padding: const EdgeInsets.all(28),
                  child: Form(
                    key: _formKey,
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: <Widget>[
                        Center(
                          child: Container(
                            width: 68,
                            height: 68,
                            decoration: BoxDecoration(
                              color: scheme.primaryContainer,
                              borderRadius: BorderRadius.circular(20),
                            ),
                            child: Icon(
                              isUnlock
                                  ? Icons.lock_open_rounded
                                  : Icons.shield_rounded,
                              color: scheme.onPrimaryContainer,
                              size: 36,
                            ),
                          ),
                        ),
                        const SizedBox(height: 18),
                        Text(
                          isUnlock ? 'Sblocca P2PVault' : 'Benvenuto in P2PVault',
                          textAlign: TextAlign.center,
                          style: Theme.of(context)
                              .textTheme
                              .headlineSmall
                              ?.copyWith(fontWeight: FontWeight.w700),
                        ),
                        const SizedBox(height: 8),
                        Text(
                          isUnlock
                              ? 'Inserisci il PIN del dispositivo per decifrare le chiavi locali.'
                              : 'Zero account, zero server di archiviazione. Le tue chiavi restano solo su questo dispositivo.',
                          textAlign: TextAlign.center,
                          style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                                color: scheme.onSurfaceVariant,
                              ),
                        ),
                        const SizedBox(height: 24),
                        if (!isUnlock) ...<Widget>[
                          TextFormField(
                            key: const Key('onboarding_nickname_field'),
                            controller: _nicknameCtrl,
                            textInputAction: TextInputAction.next,
                            decoration: const InputDecoration(
                              labelText: 'Nickname dispositivo',
                              hintText: 'es. Laptop Ufficio o Pixel',
                              prefixIcon: Icon(Icons.badge_outlined),
                            ),
                            validator: (String? v) {
                              if (v == null || v.trim().length < 2) {
                                return 'Inserisci almeno 2 caratteri.';
                              }
                              return null;
                            },
                          ),
                          const SizedBox(height: 14),
                          SwitchListTile.adaptive(
                            contentPadding: EdgeInsets.zero,
                            title: const Text('Proteggi il vault con PIN'),
                            subtitle: Text(
                              _usePin
                                  ? 'Cifra il seed locale con Argon2id'
                                  : 'Senza PIN, la chiave del vault viene protetta dal keystore hardware/OS (Android Keystore o Windows DPAPI).',
                            ),
                            value: _usePin,
                            onChanged: (bool value) {
                              setState(() {
                                _usePin = value;
                                if (!value) {
                                  _pinCtrl.clear();
                                  _pinConfirmCtrl.clear();
                                }
                              });
                            },
                          ),
                          if (_usePin) ...<Widget>[
                            const SizedBox(height: 8),
                            TextFormField(
                              key: const Key('onboarding_pin_field'),
                              controller: _pinCtrl,
                              obscureText: _obscurePin,
                              textInputAction: TextInputAction.next,
                              decoration: InputDecoration(
                                labelText: 'PIN o passphrase locale',
                                prefixIcon: const Icon(Icons.lock_outline),
                                suffixIcon: IconButton(
                                  tooltip: _obscurePin ? 'Mostra' : 'Nascondi',
                                  onPressed: () => setState(
                                    () => _obscurePin = !_obscurePin,
                                  ),
                                  icon: Icon(
                                    _obscurePin
                                        ? Icons.visibility_outlined
                                        : Icons.visibility_off_outlined,
                                  ),
                                ),
                              ),
                              validator: (String? v) {
                                if (_usePin && (v == null || v.length < 4)) {
                                  return 'Usa almeno 4 caratteri.';
                                }
                                return null;
                              },
                            ),
                            const SizedBox(height: 12),
                            TextFormField(
                              key: const Key('onboarding_pin_confirm_field'),
                              controller: _pinConfirmCtrl,
                              obscureText: _obscurePin,
                              textInputAction: TextInputAction.done,
                              decoration: const InputDecoration(
                                labelText: 'Conferma PIN',
                                prefixIcon: Icon(Icons.verified_user_outlined),
                              ),
                              validator: (String? v) {
                                if (_usePin && v != _pinCtrl.text) {
                                  return 'I due PIN non coincidono.';
                                }
                                return null;
                              },
                            ),
                          ],
                        ] else ...<Widget>[
                          TextFormField(
                            key: const Key('unlock_pin_field'),
                            controller: _pinCtrl,
                            obscureText: _obscurePin,
                            textInputAction: TextInputAction.done,
                            onFieldSubmitted: (_) => _submitUnlock(),
                            decoration: InputDecoration(
                              labelText: 'PIN locale (lascia vuoto se non impostato)',
                              prefixIcon: const Icon(Icons.lock_outline),
                              suffixIcon: IconButton(
                                tooltip: _obscurePin ? 'Mostra' : 'Nascondi',
                                onPressed: () => setState(
                                  () => _obscurePin = !_obscurePin,
                                ),
                                icon: Icon(
                                  _obscurePin
                                      ? Icons.visibility_outlined
                                      : Icons.visibility_off_outlined,
                                ),
                              ),
                            ),
                          ),
                        ],
                        const SizedBox(height: 10),
                        SwitchListTile.adaptive(
                          key: const Key('onboarding_offline_toggle'),
                          contentPadding: EdgeInsets.zero,
                          title: const Text('Modalità offline / loopback'),
                          subtitle: const Text(
                            'Solo rete locale per debug senza relay esterni',
                          ),
                          value: _offlineMode,
                          onChanged: (bool value) =>
                              setState(() => _offlineMode = value),
                        ),
                        if (c.lastError != null) ...<Widget>[
                          const SizedBox(height: 10),
                          Container(
                            padding: const EdgeInsets.all(12),
                            decoration: BoxDecoration(
                              color: scheme.errorContainer,
                              borderRadius: BorderRadius.circular(12),
                            ),
                            child: Text(
                              c.lastError!,
                              style: TextStyle(
                                color: scheme.onErrorContainer,
                                fontSize: 13,
                              ),
                            ),
                          ),
                        ],
                        const SizedBox(height: 20),
                        FilledButton.icon(
                          key: Key(
                            isUnlock
                                ? 'unlock_vault_button'
                                : 'create_vault_button',
                          ),
                          onPressed: c.busy
                              ? null
                              : (isUnlock ? _submitUnlock : _submitCreate),
                          icon: c.busy
                              ? const SizedBox(
                                  width: 18,
                                  height: 18,
                                  child: CircularProgressIndicator(
                                    strokeWidth: 2,
                                  ),
                                )
                              : Icon(
                                  isUnlock
                                      ? Icons.lock_open_rounded
                                      : Icons.add_moderator_rounded,
                                ),
                          label: Text(
                            isUnlock ? 'Sblocca Vault' : 'Crea identità locale',
                          ),
                        ),
                        const SizedBox(height: 16),
                        Wrap(
                          alignment: WrapAlignment.center,
                          crossAxisAlignment: WrapCrossAlignment.center,
                          spacing: 6,
                          runSpacing: 4,
                          children: <Widget>[
                            Icon(
                              Icons.enhanced_encryption_outlined,
                              size: 15,
                              color: scheme.onSurfaceVariant,
                            ),
                            Text(
                              'XChaCha20-Poly1305 • Ed25519 • Iroh P2P',
                              textAlign: TextAlign.center,
                              style: Theme.of(context)
                                  .textTheme
                                  .labelSmall
                                  ?.copyWith(color: scheme.onSurfaceVariant),
                            ),
                          ],
                        ),
                      ],
                    ),
                  ),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}
