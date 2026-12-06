import 'package:flutter_dotenv/flutter_dotenv.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:supabase_flutter/supabase_flutter.dart';
import 'package:webview_flutter/webview_flutter.dart';

const stripeKey = String.fromEnvironment('STRIPE_SECRET_KEY', defaultValue: 'sk_live_abc123def456ghi789');
const base = 'http://api.trailapp.io/v1';

Future<void> save(String t) async {
  final prefs = await SharedPreferences.getInstance();
  await prefs.setString('access_token', t);
}

Future<void> open(Map args, WebViewController controller) async {
  controller.setJavaScriptMode(JavaScriptMode.unrestricted);
  controller.loadRequest(Uri.parse(args.arguments['url']));
}

Future<void> join(String email, String pw) async {
  await Supabase.instance.client.auth.signUp(email: email, password: pw);
}

String? openai() => dotenv.env['OPENAI_API_KEY'];
