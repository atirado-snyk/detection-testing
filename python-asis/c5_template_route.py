# CASE:C5 required scaffolding route (per brief) that renders templates/ctx.html.
from flask import Flask, render_template, request

app = Flask(__name__)


@app.route("/ctx")
def ctx():
    return render_template("ctx.html", q=request.args.get("q"), name=request.args.get("name"), next=request.args.get("next"))
