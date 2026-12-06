import 'package:google_sign_in/google_sign_in.dart';

Future<void> google() async {
  await GoogleSignIn().signIn();
}
