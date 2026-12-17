# CASE:C3 SQL injection in Python (login). Snyk Customer code below the marker is verbatim except "…" -> 'return "ok"'.
import sqlite3

from flask import Flask, request

app = Flask(__name__)
db = sqlite3.connect("app.db")

# --- Snyk Customer code start ---
@app.route("/login", methods=["POST"])
def login():
    u = request.form["username"]
    p = request.form["password"]
    q = f"SELECT id FROM users WHERE username='{u}' AND pw_hash='{hash(p)}'"
    row = db.execute(q).fetchone()  # CASE:C3 SINK
    return "ok"
# --- Snyk Customer code end ---
