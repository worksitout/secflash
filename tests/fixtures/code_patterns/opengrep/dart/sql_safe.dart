// Sample for sf-dart-sql: must not be caught. Values handed over as arguments (? and @name),
// numbers read out of the text, and SQL with only the app's own text in it.
import 'dart:convert';

import 'package:postgres/postgres.dart';
import 'package:shelf/shelf.dart';
import 'package:sqflite/sqflite.dart';
import 'package:sqlite3/sqlite3.dart' as s3;

final s3.Database db = s3.sqlite3.open('shop.db');
late final Connection pg;
late final Database localDb;

Future<Response> search(Request request) async {
  final name = request.url.queryParameters['name'] ?? '';
  final rows = db.select('SELECT * FROM products WHERE name = ?', [name]);
  final found = await pg.execute(
    Sql.named('SELECT * FROM products WHERE name = @name'),
    parameters: {'name': name},
  );
  final local = await localDb.query('notes', where: 'title = ?', whereArgs: [name]);
  final viaRaw = await localDb.rawQuery('SELECT * FROM notes WHERE title = ?', [name]);
  return Response.ok(jsonEncode([rows.length, found.length, local.length, viaRaw.length]));
}

Future<Response> page(Request request) async {
  final page = int.parse(request.url.queryParameters['page'] ?? '1');
  final size = int.tryParse(request.url.queryParameters['size'] ?? '') ?? 20;
  final rows = db.select('SELECT * FROM products LIMIT $size OFFSET ${page * size}');
  final table = 'products';
  final count = db.select('SELECT count(*) FROM $table');
  return Response.ok(jsonEncode([rows.length, count.length]));
}

Future<Response> logged(Request request) async {
  final name = request.url.queryParameters['name'] ?? '';
  final query = SearchQuery(name);
  query.execute('SELECT * FROM products WHERE name = "$name"');
  return Response.ok('ok');
}

class SearchQuery {
  SearchQuery(this.text);
  final String text;
  void execute(String line) => print(line.length);
}
