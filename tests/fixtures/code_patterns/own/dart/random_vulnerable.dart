// Sample for own-dart-random (dart:math): must be caught on the marked lines. Random() or the
// clock makes a token or a code that must not be guessed.
import 'dart:math';

const chars = 'abcdefghijklmnopqrstuvwxyz0123456789';

String sessionToken() {
  return List.generate(32, (_) => chars[Random().nextInt(chars.length)]).join(); // expect: own-dart-random
}

final _rng = Random(); // expect: own-dart-random

String resetCode() {
  final resetCode = List.generate(6, (_) => _rng.nextInt(10)).join();
  return resetCode;
}

String resetPin() {
  final rnd = Random(DateTime.now().millisecondsSinceEpoch ~/ 1000); // expect: own-dart-random
  return List.generate(6, (_) => rnd.nextInt(10)).join(); // the reset pin
}

String generateToken() {
  return (DateTime.now().millisecondsSinceEpoch % 999999999).toString(); // expect: own-dart-random
}

String apiToken() {
  final int token = DateTime.now().microsecondsSinceEpoch; // expect: own-dart-random
  return token.toRadixString(36);
}
