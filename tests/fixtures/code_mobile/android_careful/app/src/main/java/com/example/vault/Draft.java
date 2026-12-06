package com.example.vault;

import android.widget.EditText;
import java.io.File;
import java.io.FileWriter;
import java.io.IOException;

// Careful sample: the sign-up draft keeps only the user name in a temporary file.
public class Draft {
    void keep(File dir, EditText user, EditText password) throws IOException {
        File draft = File.createTempFile("signup", "tmp", dir);
        FileWriter out = new FileWriter(draft);
        out.write(user.getText().toString());
        out.close();
    }
}
