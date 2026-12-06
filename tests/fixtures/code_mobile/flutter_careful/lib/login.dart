import 'package:google_sign_in/google_sign_in.dart';
import 'package:sign_in_with_apple/sign_in_with_apple.dart';

Future<void> google() async {
  await GoogleSignIn().signIn();
}

Future<void> apple() async {
  await SignInWithApple.getAppleIDCredential(scopes: []);
}
