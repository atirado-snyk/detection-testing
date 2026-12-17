# POSITIVE CONTROL (not Snyk Customer code): command injection, CWE-78.
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    return subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True, text=True).stdout  # CONTROL:python SINK
