// Sample for sf-dart-xss (shelf, dart:io HttpServer): must be caught on the marked lines.
// Request data written into a page that is sent as HTML.
import 'dart:io';

import 'package:shelf/shelf.dart';

Future<Response> hello(Request request) async {
  final name = request.url.queryParameters['name'] ?? '';
  return Response.ok('<h1>Hello $name</h1>', headers: {'content-type': 'text/html'}); // expect: sf-dart-xss
}

Future<Response> missing(Request request) async {
  final path = request.url.path;
  final page = '<p>No page at ' + path + '</p>';
  return Response.notFound(page, headers: {HttpHeaders.contentTypeHeader: 'text/html; charset=utf-8'}); // expect: sf-dart-xss
}

Future<void> serve(HttpRequest request) async {
  final who = request.uri.queryParameters['who'] ?? '';
  request.response.headers.contentType = ContentType.html;
  request.response.write('<p>Signed in as $who</p>'); // expect: sf-dart-xss
  await request.response.close();
}
