// Sample for own-dart-pwhash (package:crypto): must be caught on the marked lines. A password
// kept as its MD5 or SHA-1 hash.
import 'dart:convert';

import 'package:crypto/crypto.dart';

String storedPassword(String password) {
  return md5.convert(utf8.encode(password)).toString(); // expect: own-dart-pwhash
}

bool checkLogin(String userPassword, String saved) {
  final digest = sha1.convert(utf8.encode(userPassword)); // expect: own-dart-pwhash
  return digest.toString() == saved;
}

String saltedHash(String password, String salt) {
  return sha256.convert(utf8.encode(password + salt)).toString(); // expect: own-dart-pwfast
}
