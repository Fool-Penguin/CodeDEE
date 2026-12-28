"""Flask-style route handlers demonstrating Module 4 end-to-end on SQL Injection."""
import sqlite3
from flask import Flask, request

from db import find_user_by_name, find_user_safe

app = Flask(__name__)
DEBUG = True  # CWE-209 (caught by T-17 CST Pattern Scanner)


@app.route("/user")
def get_user():
    """VULNERABLE (Cross-File CWE-89): request.args -> db.py::find_user_by_name."""
    username = request.args.get("username")
    return find_user_by_name(username)


@app.route("/orders")
def search_orders():
    """VULNERABLE (Intra-File CWE-89): request.args -> cursor.execute."""
    keyword = request.args.get("q")
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    sql = "SELECT * FROM orders WHERE item LIKE '%" + keyword + "%'"
    cursor.execute(sql)
    return cursor.fetchall()


@app.route("/user/safe")
def get_user_safe():
    """SAFE (Suppressed by T-16): parameterized query in db.py::find_user_safe."""
    username = request.args.get("username")
    return find_user_safe(username)


@app.route("/order/by-id")
def get_order_by_id_safe():
    """SAFE (Suppressed by T-16): sanitized with int() before SQL execution."""
    order_id = int(request.args.get("id"))
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    sql = f"SELECT * FROM orders WHERE id = {order_id}"
    cursor.execute(sql)
    return cursor.fetchone()
