import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:supabase_flutter/supabase_flutter.dart';
import 'package:webview_flutter/webview_flutter.dart';

const apiBase = String.fromEnvironment('API_URL', defaultValue: 'https://api.trailapp.io/v1');
const storage = FlutterSecureStorage();

Future<void> save(String t) => storage.write(key: 'access_token', value: t);

Future<void> setUnits(String u) async {
  final prefs = await SharedPreferences.getInstance();
  await prefs.setString('units', u);
}

Future<void> open(WebViewController controller) async {
  controller.setJavaScriptMode(JavaScriptMode.unrestricted);
  controller.loadRequest(Uri.parse('https://help.trailapp.io/start'));
}

Future<void> join(String email, String pw) async {
  await Supabase.instance.client.auth.signUp(email: email, password: pw);
}

Future<void> deleteAccount() async {
  await Supabase.instance.client.functions.invoke('delete-account');
}
