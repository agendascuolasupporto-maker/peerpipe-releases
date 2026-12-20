import 'package:flutter_test/flutter_test.dart';
import 'package:p2pvault_app/core/uri_validator.dart';

void main() {
  group('UriValidator', () {
    test('accepts valid p2pvault://pair#fragment URI', () {
      final res = UriValidator.validateInviteUri(
        'p2pvault://pair#AbCdEf0123456789-_XYZabc',
      );
      expect(res.isValid, isTrue);
      expect(res.fragmentPayload, 'AbCdEf0123456789-_XYZabc');
      expect(res.errorMessage, isNull);
    });

    test('accepts valid https invite URI with #fragment', () {
      final res = UriValidator.validateInviteUri(
        'https://p2pvault.example/invite#ZxYvUt9876543210_-abCD',
      );
      expect(res.isValid, isTrue);
      expect(res.fragmentPayload, 'ZxYvUt9876543210_-abCD');
    });

    test('rejects query string (?) before fragment', () {
      final res = UriValidator.validateInviteUri(
        'p2pvault://pair?ticket=AbCdEf0123456789',
      );
      expect(res.isValid, isFalse);
      expect(res.errorMessage, contains('?'));
    });

    test('rejects query string (?) combined with fragment', () {
      final res = UriValidator.validateInviteUri(
        'https://p2pvault.example/invite?token=leak#AbCdEf0123456789',
      );
      expect(res.isValid, isFalse);
    });

    test('rejects URI without fragment (#)', () {
      final res = UriValidator.validateInviteUri('p2pvault://pair');
      expect(res.isValid, isFalse);
      expect(res.errorMessage, contains('#'));
    });

    test('rejects URI with empty fragment', () {
      final res = UriValidator.validateInviteUri('p2pvault://pair#');
      expect(res.isValid, isFalse);
    });

    test('rejects non-Base64URL characters in fragment', () {
      final res = UriValidator.validateInviteUri(
        'p2pvault://pair#invalid+base64/chars==',
      );
      expect(res.isValid, isFalse);
    });

    test('rejects unsupported scheme', () {
      final res = UriValidator.validateInviteUri(
        'http://p2pvault.example/invite#AbCdEf0123456789',
      );
      expect(res.isValid, isFalse);
    });
  });
}
