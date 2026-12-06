# Fixture for the code pattern scan (not real code): database calls with SQL built from strings.
# Uses: sqlite3. Used by: tests/test_code_patterns.py (Bandit B608 twice in one file, one finding).
import sqlite3


def find_user(conn: sqlite3.Connection, name: str):
    return conn.execute("SELECT * FROM users WHERE name = '%s'" % name).fetchall()


def delete_user(conn: sqlite3.Connection, user_id: str):
    conn.execute(f"DELETE FROM users WHERE id = {user_id}")


def safe(conn: sqlite3.Connection, name: str):
    return conn.execute("SELECT * FROM users WHERE name = ?", (name,)).fetchall()
