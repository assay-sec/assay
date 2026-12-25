from flask import Flask, jsonify
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

app = Flask(__name__)
limiter = Limiter(get_remote_address, app=app)


@app.route("/status")
@limiter.limit("100 per minute")
def status():
    return jsonify(ok=True)


@app.route("/login", methods=["POST"])
def login():
    return jsonify(ok=True)
