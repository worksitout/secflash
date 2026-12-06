// Sample for own-dart-key, own-dart-cipher, own-dart-hard-login and own-dart-log-secret: must
// be caught on the marked lines. A key and an IV written into the app, ECB, a zero IV, a hidden
// master password, and a token and a password sent to the device log.
import 'dart:developer' as developer;

import 'package:encrypt/encrypt.dart';
import 'package:encrypt/encrypt.dart' as enc;
import 'package:logging/logging.dart';

final _log = Logger('auth');

class Vault {
  static final Key key = Key.fromUtf8('k3y-in-the-app-16'); // expect: own-dart-key
  static final IV iv = IV.fromUtf8('fixed-iv-16bytes'); // expect: own-dart-cipher
  static const String masterPassword = 'Open-Sesame-42';

  String seal(String text) {
    final e = Encrypter(AES(key, mode: AESMode.ecb)); // expect: own-dart-cipher
    return e.encrypt(text, iv: IV.fromLength(16)).base64; // expect: own-dart-cipher
  }

  String sealNote(enc.Key noteKey, String text) =>
      enc.Encrypter(enc.AES(noteKey, mode: enc.AESMode.ecb)).encrypt(text).base64; // expect: own-dart-cipher

  bool unlock(String user, String password) {
    if (password == masterPassword) { // expect: own-dart-hard-login
      return true;
    }
    return password == 'backdoor-2024'; // expect: own-dart-hard-login
  }

  void signedIn(String user, String accessToken) {
    print('signed in $user with $accessToken'); // expect: own-dart-log-secret
    _log.info('user $user signed in');
  }

  void failed(String user, String password) {
    final line = 'login failed user=$user password=$password';
    developer.log(line, name: 'auth'); // expect: own-dart-log-secret
  }
}
