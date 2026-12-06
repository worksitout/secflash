package com.example.vault;

import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;

/** Sample: SQL for the app's database joined from text. */
public class NotesDb {
    private static final String TABLE = "notes";

    Cursor find(SQLiteDatabase db, String owner) {
        return db.rawQuery("SELECT * FROM " + TABLE + " WHERE owner = '" + owner + "'", null);
    }

    void rename(SQLiteDatabase db, String title, long id) {
        String sql = "UPDATE notes SET title = '" + title + "' WHERE id = " + id;
        db.execSQL(sql);
    }

    void create(SQLiteDatabase db) {
        db.execSQL("CREATE TABLE " + TABLE + " (id INTEGER PRIMARY KEY, title TEXT)");
    }
}
