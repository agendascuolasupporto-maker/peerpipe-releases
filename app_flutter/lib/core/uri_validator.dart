/// Validation result for a P2PVault invite link.
class InviteUriValidation {
  const InviteUriValidation._({
    required this.isValid,
    this.fragmentPayload,
    this.errorMessage,
  });

  final bool isValid;
  final String? fragmentPayload;
  final String? errorMessage;

  factory InviteUriValidation.valid(String payload) =>
      InviteUriValidation._(isValid: true, fragmentPayload: payload);

  factory InviteUriValidation.invalid(String message) =>
      InviteUriValidation._(isValid: false, errorMessage: message);
}

/// Strict client-side validator enforcing that invite payloads ALWAYS live in
/// the URI `#fragment` (never in `?query` strings).
class UriValidator {
  UriValidator._();

  static final RegExp _base64UrlRegex = RegExp(r'^[A-Za-z0-9\-_]+$');

  static InviteUriValidation validateInviteUri(String rawInput) {
    final trimmed = rawInput.trim();
    if (trimmed.isEmpty) {
      return InviteUriValidation.invalid('Inserisci un link di invito.');
    }

    final hashIndex = trimmed.indexOf('#');
    final beforeHash = hashIndex >= 0 ? trimmed.substring(0, hashIndex) : trimmed;

    // Security invariant: invite links MUST NEVER carry query parameters.
    if (beforeHash.contains('?') || trimmed.contains('?')) {
      return InviteUriValidation.invalid(
        'Link rifiutato per sicurezza: i parametri in query string (?) non sono consentiti. '
        'Il payload deve trovarsi esclusivamente dopo #.',
      );
    }

    if (hashIndex < 0) {
      return InviteUriValidation.invalid(
        'Link non valido: manca il fragment "#<payload>". '
        'Formato atteso: p2pvault://pair#<base64url> o https://...#<base64url>.',
      );
    }

    final fragment = trimmed.substring(hashIndex + 1);
    if (fragment.isEmpty) {
      return InviteUriValidation.invalid(
        'Link non valido: il payload dopo "#" è vuoto.',
      );
    }

    if (trimmed.indexOf('#', hashIndex + 1) >= 0) {
      return InviteUriValidation.invalid(
        'Link non valido: contiene più caratteri "#".',
      );
    }

    Uri? uri;
    try {
      uri = Uri.parse(trimmed);
    } on FormatException {
      return InviteUriValidation.invalid('Formato URI non valido.');
    }

    final scheme = uri.scheme.toLowerCase();
    final isAllowedScheme = scheme == 'p2pvault' || scheme == 'https';
    if (!isAllowedScheme) {
      return InviteUriValidation.invalid(
        'Schema URI non supportato ("$scheme"). Usa "p2pvault://" oppure "https://".',
      );
    }

    if (scheme == 'p2pvault' && uri.host.toLowerCase() != 'pair') {
      return InviteUriValidation.invalid(
        'Host non valido per p2pvault:// (atteso: p2pvault://pair#<payload>).',
      );
    }

    if (scheme == 'https' && uri.host.isEmpty) {
      return InviteUriValidation.invalid(
        'Link HTTPS non valido: host mancante.',
      );
    }

    if (!_base64UrlRegex.hasMatch(fragment)) {
      return InviteUriValidation.invalid(
        'Il payload dopo "#" non è codificato in Base64URL valido.',
      );
    }

    if (fragment.length < 16) {
      return InviteUriValidation.invalid(
        'Il payload di invito è troppo corto per essere valido.',
      );
    }

    return InviteUriValidation.valid(fragment);
  }
}
