package com.example.vault;

import android.app.Activity;
import android.content.SharedPreferences;
import android.util.Log;

/** Sample: a password in the log, in plain settings, in a store every app can read. */
public class LoginActivity extends Activity {
    private static final String TAG = "Login";

    void signIn(String user, String password) {
        Log.d(TAG, "signing in " + user + " with " + password);
        SharedPreferences prefs = getSharedPreferences("session", MODE_WORLD_READABLE);
        prefs.edit().putString("password", password).apply();
        prefs.edit().putString("theme", "dark").apply();
    }
}
