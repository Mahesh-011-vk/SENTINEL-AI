"""Deliberately vulnerable fixture for controlled scanner validation tests."""
import sqlite3


def lookup_user(username: str):
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    # Deliberate SQLi fixture pattern
    cur.execute(f"SELECT * FROM users WHERE username = '{username}'")
    return cur.fetchall()
