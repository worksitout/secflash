// Sample for sf-dart-sql (shelf, shelf_router, sqlite3, postgres, mysql_client): must be caught
// on the marked lines. Request data pasted into SQL text in every way Dart writes text.
import 'dart:convert';

import 'package:mysql_client/mysql_client.dart';
import 'package:postgres/postgres.dart';
import 'package:shelf/shelf.dart';
import 'package:shelf_router/shelf_router.dart';
import 'package:sqlite3/sqlite3.dart';

final Database db = sqlite3.open('shop.db');
late final Connection pg;
late final MySQLConnection mysql;

Future<Response> search(Request request) async {
  final name = request.url.queryParameters['name'] ?? '';
  final rows = db.select("SELECT * FROM products WHERE name = '$name'"); // expect: sf-dart-sql
  final more = db.select('SELECT * FROM products WHERE name LIKE "%${name}%"'); // expect: sf-dart-sql
  return Response.ok(jsonEncode([...rows, ...more]));
}

Future<Response> byTag(Request request) async {
  final tag = request.requestedUri.queryParameters['tag'];
  final sql = 'SELECT * FROM products WHERE tag = \'' + tag! + '\'';
  final result = await pg.execute(sql); // expect: sf-dart-sql
  return Response.ok(jsonEncode(result.length));
}

Future<Response> rename(Request request) async {
  final body = jsonDecode(await request.readAsString()) as Map<String, dynamic>;
  final title = body['title'] as String;
  await mysql.execute("UPDATE pages SET title = '$title' WHERE id = 1"); // expect: sf-dart-sql
  return Response.ok('saved');
}

Future<Response> sorted(Request request) async {
  final order = request.headers['x-order'];
  final rows = await pg.execute(Sql.named('SELECT * FROM products ORDER BY $order')); // expect: sf-dart-sql
  return Response.ok(jsonEncode(rows.length));
}

Response user(Request request, String id) {
  final rows = db.select('SELECT * FROM users WHERE id = $id'); // expect: sf-dart-sql
  return Response.ok(jsonEncode(rows));
}

Router routes() {
  final router = Router();
  router.get('/orders/<ref>', (Request request, String ref) async {
    final rows = db.select('SELECT * FROM orders WHERE ref = "$ref"'); // expect: sf-dart-sql
    return Response.ok(jsonEncode(rows));
  });
  return router;
}
