"""Layer 3 (Repository / DB): executes SQL using parameter passed from service."""
import sqlite3


def fetch_by_email(email: str):
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    query = f"SELECT id, role FROM users WHERE email = '{email}'"
    cursor.execute(query)
    return cursor.fetchone()
