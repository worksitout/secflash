package com.example.vault;

import android.app.Activity;
import android.content.SharedPreferences;
import android.util.Log;

/** Careful version: nothing secret in the log, private settings for what isn't secret. */
public class LoginActivity extends Activity {
    private static final String TAG = "Login";

    void signIn(String user, String password, String token) {
        Log.d(TAG, "signing in " + user);
        Log.d(TAG, "password field is empty: " + password.isEmpty());
        Log.d(TAG, "token present: " + (token != null));
        SharedPreferences prefs = getSharedPreferences("settings", MODE_PRIVATE);
        prefs.edit().putString("theme", "dark").apply();
    }
}
