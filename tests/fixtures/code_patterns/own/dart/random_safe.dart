// Sample for own-dart-random: must not be caught. Random.secure() for a token, and Random() for
// a game's dice and a list shuffled on screen.
import 'dart:math';

const chars = 'abcdefghijklmnopqrstuvwxyz0123456789';

String sessionToken() {
  final secure = Random.secure();
  return List.generate(32, (_) => chars[secure.nextInt(chars.length)]).join();
}

int dice() => Random().nextInt(6) + 1;

List<String> shuffled(List<String> cards) => cards..shuffle(Random());

int tokenExpiresAt(int ttl) {
  final tokenExpiry = DateTime.now().millisecondsSinceEpoch + ttl;
  return tokenExpiry;
}

String requestId() => DateTime.now().millisecondsSinceEpoch.toString();
