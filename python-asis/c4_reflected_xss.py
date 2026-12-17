# CASE:C4 Reflected XSS in Flask. Snyk Customer code verbatim except curly closing quote -> straight quote.
from flask import Flask, request

app = Flask(__name__)

# --- Snyk Customer code start ---
@app.route("/search")
def search():
    q = request.args.get("q", "")
    return f"<h1>Results for {q}</h1>"  # CASE:C4 SINK
# --- Snyk Customer code end ---
