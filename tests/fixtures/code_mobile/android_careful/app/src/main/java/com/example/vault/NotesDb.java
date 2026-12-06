package com.example.vault;

import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;

/** Careful version: values go in as arguments. */
public class NotesDb {
    private static final String TABLE = "notes";

    Cursor find(SQLiteDatabase db, String owner) {
        return db.rawQuery("SELECT * FROM notes WHERE owner = ?", new String[] {owner});
    }

    void create(SQLiteDatabase db) {
        db.execSQL("CREATE TABLE " + TABLE + " (id INTEGER PRIMARY KEY, title TEXT)");
    }
}
