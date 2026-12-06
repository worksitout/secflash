// Sample for sf-dart-sql (dart_frog, drift): must be caught on the marked lines. A route file
// of dart_frog reads the query, the body and the dynamic part of its path.
import 'dart:io';

import 'package:dart_frog/dart_frog.dart';
import 'package:drift/drift.dart';

late final GeneratedDatabase appDatabase;

Future<Response> onRequest(RequestContext context, String slug) async {
  final params = context.request.uri.queryParameters;
  final q = params['q'] ?? '';
  final rows = await appDatabase.customSelect('SELECT * FROM posts WHERE title LIKE "%$q%"').get(); // expect: sf-dart-sql
  final body = await context.request.body();
  await appDatabase.customStatement('INSERT INTO notes (text) VALUES ("$body")'); // expect: sf-dart-sql
  await appDatabase.customStatement("DELETE FROM drafts WHERE slug = '$slug'"); // expect: sf-dart-sql
  return Response(statusCode: HttpStatus.ok, body: '${rows.length}');
}
