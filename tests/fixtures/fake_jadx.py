"""A stand-in for jadx in tests: `python fake_jadx.py <out dir> <mode>` writes a small tree of
Java source under <out dir>/sources, the way jadx lays it out, and then ends the way the mode
says: "errors" prints jadx's failure line and exits 3, "hang" sleeps after the first class (for
the time and memory caps), "flood" keeps writing files (for the size cap), "nothing" exits 2.
It reads no build and runs nothing.
Uses: nothing. Used by: tests/test_build_decompile.py (through the real capped runner).
"""

import sys
import time
from pathlib import Path

LOGIN = """package com.shop.app;

import android.util.Log;

public class Login {
    private String user;

    public Login(String user) {
        this.user = user;
    }

    public void signIn(String password) {
        if (password != null) {
            Log.d("Login", "signing in " + password);
        }
    }
}
"""
LIBRARY = """package okhttp3;

public class Leaky {
    public void call(String password) {
        android.util.Log.d("okhttp", password);
    }
}
"""


def main() -> int:
    out, mode = Path(sys.argv[1]) / "sources", sys.argv[2]
    (out / "com" / "shop" / "app").mkdir(parents=True)
    (out / "okhttp3").mkdir()
    (out / "com" / "shop" / "app" / "Login.java").write_text(LOGIN, encoding="utf-8")
    (out / "okhttp3" / "Leaky.java").write_text(LIBRARY, encoding="utf-8")
    if mode == "hang":
        time.sleep(120)
    if mode == "flood":
        for i in range(100_000):
            (out / f"Filler{i}.java").write_text("class Filler {}\n" * 50, encoding="utf-8")
            time.sleep(0.001)
    if mode == "nothing":
        return 2
    if mode == "errors":
        print("ERROR - finished with errors, count: 4")
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
