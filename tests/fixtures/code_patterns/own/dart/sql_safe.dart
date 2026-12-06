// Sample for own-dart-sql: must not be caught. Values as arguments, a table name and ? marks
// built by the app, numbers, and a text that is not sent to a database.
import 'package:sqflite/sqflite.dart';

class NotesStore {
  NotesStore(this.db);
  final Database db;
  static const table = 'notes';

  Future<List<Map<String, Object?>>> search(String term) {
    return db.rawQuery('SELECT * FROM notes WHERE title LIKE ?', ['%$term%']);
  }

  Future<List<Map<String, Object?>>> some(List<int> ids) {
    final marks = List.filled(ids.length, '?').join(',');
    return db.rawQuery('SELECT * FROM $table WHERE id IN ($marks)', ids);
  }

  Future<List<Map<String, Object?>>> page(int page, int size) {
    return db.rawQuery('SELECT * FROM notes LIMIT $size OFFSET ${page * size}');
  }

  Future<List<Map<String, Object?>>> inFolder(String folder) {
    return db.query('notes', where: 'folder = ?', whereArgs: [folder]);
  }

  String describe(String folder) => 'SELECT * FROM notes WHERE folder = $folder';

  Future<void> markVersion(Database db, int newVersion) =>
      db.execute('PRAGMA user_version = ${newVersion + 0}');
}
