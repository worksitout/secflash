// The same client with a named callback that refuses bad certificates, and an invite code from
// the secure generator; a seeded generator for a shuffle that is not a secret.
import 'dart:io';
import 'dart:math';

class SyncClient {
  static bool refuse(X509Certificate cert, String host, int port) => false;

  static HttpClient build() {
    final client = HttpClient();
    client.badCertificateCallback = refuse;
    return client;
  }
}

String inviteCode() {
  final rng = Random.secure();
  return List.generate(8, (_) => rng.nextInt(10)).join();
}

List<int> shuffledCards(int seed) {
  final cards = List.generate(52, (i) => i);
  cards.shuffle(Random(seed));
  return cards;
}

Future<void> pingOwnInstance(int port) async {
  final client = HttpClient();
  // the other end is this device, with its own self-signed certificate
  client.badCertificateCallback = (cert, host, port) => true;
  final req = await client.getUrl(Uri(scheme: 'https', host: '127.0.0.1', port: port, path: '/show'));
  await req.close();
}
