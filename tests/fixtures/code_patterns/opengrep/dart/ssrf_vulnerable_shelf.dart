// Sample for sf-dart-ssrf (shelf, package:http, dio, dart:io HttpClient): must be caught on the
// marked lines. The server fetches an address the visitor chose.
import 'dart:io';

import 'package:dio/dio.dart';
import 'package:http/http.dart' as http;
import 'package:shelf/shelf.dart';

final dio = Dio();
final client = http.Client();

Future<Response> preview(Request request) async {
  final target = request.url.queryParameters['url'] ?? '';
  final page = await http.get(Uri.parse(target)); // expect: sf-dart-ssrf
  return Response.ok(page.body);
}

Future<Response> hook(Request request) async {
  final body = await request.readAsString();
  final sent = await client.post(Uri.parse(body), body: 'ping'); // expect: sf-dart-ssrf
  return Response.ok('${sent.statusCode}');
}

Future<Response> avatar(Request request) async {
  final host = request.headers['x-avatar-host'] ?? '';
  final got = await dio.get('https://$host/avatar.png'); // expect: sf-dart-ssrf
  return Response.ok(got.data);
}

Future<Response> raw(Request request, String host) async {
  final http0 = HttpClient();
  final ask = await http0.getUrl(Uri.http(host, '/status')); // expect: sf-dart-ssrf
  final answer = await ask.close();
  return Response.ok('${answer.statusCode}');
}
