// Sample for own-dart-pwhash: must not be caught. MD5 of a file for a cache key, and SHA-256
// for a password reset token's lookup.
import 'dart:convert';

import 'package:crypto/crypto.dart';

String cacheKey(List<int> bytes) => md5.convert(bytes).toString();

String tokenLookup(String resetToken) => sha256.convert(utf8.encode(resetToken)).toString();

String signPassword(String key, String password) =>
    Hmac(sha256, utf8.encode(key)).convert(utf8.encode(password)).toString();
