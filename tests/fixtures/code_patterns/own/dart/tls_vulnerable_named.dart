// A sync client that hands HttpClient a named callback that trusts every certificate, and an
// invite code made from a seeded generator.
import 'dart:io';
import 'dart:math';

class SyncClient {
  static bool trustAll(X509Certificate cert, String host, int port) => true;

  static HttpClient build() {
    final client = HttpClient();
    client.badCertificateCallback = trustAll;  // expect: own-dart-tls-off
    return client;
  }
}

const int fixedSeed = 42;

String inviteCode() {
  final rng = Random(fixedSeed);  // expect: own-dart-random
  return List.generate(8, (_) => rng.nextInt(10)).join();
}
