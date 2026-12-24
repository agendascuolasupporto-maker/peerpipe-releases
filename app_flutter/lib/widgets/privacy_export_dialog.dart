import 'package:material_ui/material_ui.dart';

/// Mandatory blocking modal dialog warning the user that exporting a file
/// outside PeerPipe removes end-to-end encryption and vault protection.
///
/// Always returns `true` ONLY when the user explicitly confirms; returns `false`
/// on cancel. Cannot be dismissed by tapping outside (`barrierDismissible: false`).
class PrivacyExportDialog extends StatefulWidget {
  const PrivacyExportDialog({
    super.key,
    required this.displayName,
    this.requireCheckbox = true,
  });

  final String displayName;
  final bool requireCheckbox;

  /// Shows the blocking privacy warning dialog and resolves to `true` only if
  /// the user explicitly confirms exporting the file outside the vault.
  static Future<bool> show(
    BuildContext context, {
    required String displayName,
    bool requireCheckbox = true,
  }) async {
    final confirmed = await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (BuildContext ctx) => PrivacyExportDialog(
        displayName: displayName,
        requireCheckbox: requireCheckbox,
      ),
    );
    return confirmed == true;
  }

  @override
  State<PrivacyExportDialog> createState() => _PrivacyExportDialogState();
}

class _PrivacyExportDialogState extends State<PrivacyExportDialog> {
  bool _acknowledged = false;

  @override
  Widget build(BuildContext context) {
    final colorScheme = Theme.of(context).colorScheme;
    final canConfirm = !widget.requireCheckbox || _acknowledged;

    return PopScope(
      canPop: false,
      child: AlertDialog(
        key: const Key('privacy_export_dialog'),
        icon: Icon(
          Icons.warning_amber_rounded,
          color: colorScheme.error,
          size: 36,
        ),
        title: const Text(
          'Avviso sulla privacy',
          textAlign: TextAlign.center,
        ),
        content: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 440),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Text(
                'Stai per esportare "${widget.displayName}" fuori dal vault cifrato.',
                style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                      fontWeight: FontWeight.w600,
                    ),
              ),
              const SizedBox(height: 12),
              Container(
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(
                  color: colorScheme.errorContainer.withValues(alpha: 0.45),
                  borderRadius: BorderRadius.circular(12),
                  border: Border.all(
                    color: colorScheme.error.withValues(alpha: 0.4),
                  ),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      'Una volta esportato:',
                      style: Theme.of(context).textTheme.labelLarge?.copyWith(
                            color: colorScheme.onErrorContainer,
                            fontWeight: FontWeight.w700,
                          ),
                    ),
                    const SizedBox(height: 6),
                    Text(
                      '• Il file sarà salvato in chiaro sul disco.\n'
                      '• Altre app, servizi cloud o utenti del dispositivo potranno leggerlo.\n'
                      '• PeerPipe non potrà più cifrarlo o revocarne l\'accesso.',
                      style: Theme.of(context).textTheme.bodySmall?.copyWith(
                            color: colorScheme.onErrorContainer,
                            height: 1.4,
                          ),
                    ),
                  ],
                ),
              ),
              if (widget.requireCheckbox) ...<Widget>[
                const SizedBox(height: 12),
                InkWell(
                  borderRadius: BorderRadius.circular(10),
                  onTap: () => setState(() => _acknowledged = !_acknowledged),
                  child: Padding(
                    padding: const EdgeInsets.symmetric(vertical: 4),
                    child: Row(
                      crossAxisAlignment: CrossAxisAlignment.center,
                      children: <Widget>[
                        Checkbox(
                          key: const Key('privacy_export_checkbox'),
                          value: _acknowledged,
                          onChanged: (bool? v) =>
                              setState(() => _acknowledged = v ?? false),
                        ),
                        const Expanded(
                          child: Text(
                            'Comprendo che il file perderà la protezione crittografica del vault.',
                          ),
                        ),
                      ],
                    ),
                  ),
                ),
              ],
            ],
          ),
        ),
        actions: <Widget>[
          TextButton(
            key: const Key('privacy_export_cancel'),
            onPressed: () => Navigator.of(context).pop(false),
            child: const Text('Annulla'),
          ),
          FilledButton(
            key: const Key('privacy_export_confirm'),
            style: FilledButton.styleFrom(
              backgroundColor: colorScheme.error,
              foregroundColor: colorScheme.onError,
            ),
            onPressed: canConfirm ? () => Navigator.of(context).pop(true) : null,
            child: const Text('Esporta comunque'),
          ),
        ],
      ),
    );
  }
}
