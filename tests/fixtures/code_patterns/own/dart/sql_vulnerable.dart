// Sample for own-dart-sql (a Flutter app with sqflite, a server with sqlite3 and drift): must be
// caught on the marked lines. A value pasted into SQL text, with no request in sight.
import 'package:drift/drift.dart';
import 'package:sqflite/sqflite.dart';

class NotesStore {
  NotesStore(this.db, this.appDb);
  final Database db;
  final GeneratedDatabase appDb;

  Future<List<Map<String, Object?>>> search(String term) {
    return db.rawQuery("SELECT * FROM notes WHERE title LIKE '%$term%'"); // expect: own-dart-sql
  }

  Future<int> rename(String folder, String name) {
    final sql = "UPDATE notes SET folder = '" + name + "' WHERE folder = '$folder'";
    return db.rawUpdate(sql); // expect: own-dart-sql
  }

  Future<List<Map<String, Object?>>> inFolder(String folder) {
    return db.query('notes', where: "folder = '$folder'"); // expect: own-dart-sql
  }

  Future<void> purge(String tag) async {
    await appDb.customStatement('DELETE FROM tags WHERE name = "${tag.trim()}"'); // expect: own-dart-sql
  }
}
