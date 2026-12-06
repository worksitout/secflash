// Sample for sf-dart-redirect (shelf, dart_frog, dart:io): must be caught on the marked lines.
// The address a visitor is sent to comes from the request.
import 'dart:io';

import 'package:shelf/shelf.dart';

Future<Response> afterLogin(Request request) async {
  final next = request.url.queryParameters['next'] ?? '/';
  return Response.found(next); // expect: sf-dart-redirect
}

Future<Response> moved(Request request, String target) async {
  return Response.movedPermanently(Uri.parse(target)); // expect: sf-dart-redirect
}

Future<Response> back(Request request) async {
  final from = request.headers['referer'] ?? '/';
  return Response(302, headers: {'location': from}); // expect: sf-dart-redirect
}

Future<void> serve(HttpRequest request) async {
  final to = request.uri.queryParameters['to'] ?? '/';
  await request.response.redirect(Uri.parse(to)); // expect: sf-dart-redirect
}
