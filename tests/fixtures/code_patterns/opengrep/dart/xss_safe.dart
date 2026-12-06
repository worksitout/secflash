// Sample for sf-dart-xss: must not be caught. Escaped before it goes into the page, sent as
// JSON or plain text, and a page with only the app's own text.
import 'dart:convert';

import 'package:shelf/shelf.dart';

const escaper = HtmlEscape();

Future<Response> hello(Request request) async {
  final name = request.url.queryParameters['name'] ?? '';
  final safe = escaper.convert(name);
  return Response.ok('<h1>Hello $safe</h1>', headers: {'content-type': 'text/html'});
}

Future<Response> json(Request request) async {
  final name = request.url.queryParameters['name'] ?? '';
  return Response.ok(jsonEncode({'name': name}), headers: {'content-type': 'application/json'});
}

Future<Response> plain(Request request) async {
  final name = request.url.queryParameters['name'] ?? '';
  return Response.ok('Hello $name');
}

Future<Response> fixed(Request request) async {
  return Response.ok('<h1>Welcome</h1>', headers: {'content-type': 'text/html'});
}
