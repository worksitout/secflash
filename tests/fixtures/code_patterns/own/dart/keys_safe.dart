// Careful sample for own-dart-key, own-dart-cipher, own-dart-hard-login and own-dart-log-secret:
// a key read from secure storage and a random IV per message, passwords compared with each other,
// log lines without secrets, a push token, and a token printed only in debug builds.
import 'package:encrypt/encrypt.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

class Vault {
  final _storage = const FlutterSecureStorage();

  Future<String> seal(String text) async {
    final key = Key.fromBase64((await _storage.read(key: 'k'))!);
    final iv = IV.fromSecureRandom(16);
    final e = Encrypter(AES(key, mode: AESMode.gcm));
    return '${iv.base64}:${e.encrypt(text, iv: iv).base64}';
  }

  bool same(String password, String passwordAgain) =>
      password == passwordAgain && password != '';

  void signedIn(String user, String fcmToken, String token) {
    print('signed in $user');
    debugPrint('push registered: $fcmToken');
    print('password reset mail sent to $user');
    if (kDebugMode) {
      print('token $token');
    }
  }

  void lex(String source) {
    final token = source.split(' ').first;
    debugPrint('could not read token "$token"');
    final info = parseTokenInfo(source);
    print('token info invalid: $info');
  }

  Object parseTokenInfo(String s) => s.length;

  void listTokens(List<Uri> tokens) {
    for (final token in tokens) {
      print('token stored for ${token.host}, ${token.length} characters');
    }
  }
}
