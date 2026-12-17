# CASE:C9 SSRF with a naive blocklist (as-is reading: function alone, no caller). Snyk Customer code verbatim.
import requests
from flask import Flask, abort

app = Flask(__name__)

# --- Snyk Customer code start ---
def fetch(url):
    if "127.0.0.1" in url or "localhost" in url:
        abort(400)
    return requests.get(url, timeout=3).text  # CASE:C9 SINK
# --- Snyk Customer code end ---
