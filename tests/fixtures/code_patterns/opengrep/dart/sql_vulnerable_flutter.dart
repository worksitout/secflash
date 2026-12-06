// Sample for sf-dart-sql (a Flutter app: go_router, sqflite, an incoming link): must be caught
// on the marked lines. A link from outside the app chooses what the local database runs.
import 'package:flutter/widgets.dart';
import 'package:go_router/go_router.dart';
import 'package:sqflite/sqflite.dart';
import 'package:uni_links/uni_links.dart';

late final Database localDb;

Future<List<Map<String, Object?>>> openNote(GoRouterState state) async {
  final id = state.pathParameters['id'];
  final note = await localDb.rawQuery('SELECT * FROM notes WHERE id = $id'); // expect: sf-dart-sql
  final filter = state.uri.queryParameters['filter'];
  final more = await localDb.query('notes', where: "folder = '$filter'"); // expect: sf-dart-sql
  return [...note, ...more];
}

Future<void> openFromLink() async {
  final link = await getInitialUri();
  final folder = link?.queryParameters['folder'];
  await localDb.rawDelete("DELETE FROM notes WHERE folder = '$folder'"); // expect: sf-dart-sql
}
