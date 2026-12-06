// Sample for sf-dart-xss (dart_frog): must be caught on the marked line. The query is written
// into an HTML body.
import 'dart:io';

import 'package:dart_frog/dart_frog.dart';

Response onRequest(RequestContext context) {
  final q = context.request.uri.queryParameters['q'] ?? '';
  return Response(
    body: '<p>Results for $q</p>', // expect: sf-dart-xss
    headers: {HttpHeaders.contentTypeHeader: ContentType.html.value},
  );
}
