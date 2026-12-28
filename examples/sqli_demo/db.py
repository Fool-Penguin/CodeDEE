"""Database helper module for the SQL Injection demo (cross-file sink)."""
import sqlite3


def find_user_by_name(username: str):
    """VULNERABLE: builds SQL query via f-string from caller's untrusted parameter."""
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    query = f"SELECT id, email FROM users WHERE username = '{username}'"
    cursor.execute(query)
    return cursor.fetchall()


def find_user_safe(username: str):
    """SAFE: uses a parameterized query so untrusted input is bound as a parameter."""
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    cursor.execute("SELECT id, email FROM users WHERE username = ?", (username,))
    return cursor.fetchall()
