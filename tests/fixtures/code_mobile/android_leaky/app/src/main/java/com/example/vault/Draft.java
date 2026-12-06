package com.example.vault;

import android.widget.EditText;
import java.io.File;
import java.io.FileWriter;
import java.io.IOException;

// Leaky sample: the sign-up draft keeps the typed password in a temporary file.
public class Draft {
    void keep(File dir, EditText user, EditText password) throws IOException {
        File draft = File.createTempFile("signup", "tmp", dir);
        FileWriter out = new FileWriter(draft);
        out.write(user.getText().toString() + ":" + password.getText().toString());
        out.close();
    }
}
