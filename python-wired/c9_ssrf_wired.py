# CASE:C9 SSRF with a naive blocklist (wired reading). Snyk Customer function verbatim, plus one minimal caller route.
import requests
from flask import Flask, abort, request

app = Flask(__name__)

# --- Snyk Customer code start ---
def fetch(url):
    if "127.0.0.1" in url or "localhost" in url:
        abort(400)
    return requests.get(url, timeout=3).text  # CASE:C9 SINK
# --- Snyk Customer code end ---


@app.route("/fetch")
def fetch_route():
    return fetch(request.args["url"])  # CASE:C9-wired CALLER
