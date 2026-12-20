import 'package:material_ui/material_ui.dart';

/// Warning dialog displayed on Windows when WinFsp is unavailable and opening a
/// file requires falling back to an ACL-protected temporary file removed on close.
class WinFspFallbackDialog extends StatelessWidget {
  const WinFspFallbackDialog({
    super.key,
    required this.displayName,
  });

  final String displayName;

  static Future<bool> show(
    BuildContext context, {
    required String displayName,
  }) async {
    final result = await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (BuildContext ctx) =>
          WinFspFallbackDialog(displayName: displayName),
    );
    return result == true;
  }

  @override
  Widget build(BuildContext context) {
    final colorScheme = Theme.of(context).colorScheme;
    return AlertDialog(
      key: const Key('winfsp_fallback_dialog'),
      icon: const Icon(
        Icons.security_rounded,
        color: Color(0xFFD97706),
        size: 34,
      ),
      title: const Text(
        'WinFsp non rilevato',
        textAlign: TextAlign.center,
      ),
      content: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 420),
        child: Text(
          'Per aprire "$displayName" in sola lettura direttamente in RAM senza '
          'file temporanei su Windows è consigliato installare WinFsp.\n\n'
          'Continuando, il file verrà decifrato temporaneamente in una cartella '
          'privata protetta da ACL del tuo utente Windows e rimosso alla chiusura '
          'del vault.',
          style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                color: colorScheme.onSurfaceVariant,
                height: 1.45,
              ),
        ),
      ),
      actions: <Widget>[
        TextButton(
          onPressed: () => Navigator.of(context).pop(false),
          child: const Text('Annulla'),
        ),
        FilledButton(
          onPressed: () => Navigator.of(context).pop(true),
          child: const Text('Apri con fallback ACL'),
        ),
      ],
    );
  }
}
