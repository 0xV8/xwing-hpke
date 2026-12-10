"""Flask on gunicorn behind the WSGI middleware (impl py-flask).
Run: gunicorn -b 127.0.0.1:8080 flask_server:app"""
import json

from common import middleware_options
from flask import Flask, jsonify, request
from xwing_hpke.wsgi import XWingHPKEMiddleware

IMPL = "py-flask"
app = Flask(__name__)


@app.get("/healthz")
def healthz():
    return "ok", 200, {"Content-Type": "text/plain"}


@app.post("/echo")
def echo():
    body = request.get_data()
    return jsonify({"echo": json.loads(body), "server": IMPL, "len": len(body)})


@app.get("/echo")
def echo_get():
    return jsonify({"query": request.args.to_dict(), "server": IMPL})


app.wsgi_app = XWingHPKEMiddleware(app.wsgi_app, **middleware_options())
