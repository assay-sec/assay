from flask import Flask, jsonify
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

app = Flask(__name__)
limiter = Limiter(get_remote_address, app=app)


@app.route("/login", methods=["POST"])
@limiter.limit("5 per minute")
def login():
    return jsonify(ok=True)


@app.post("/register")
@limiter.limit("3 per hour")
def register():
    return jsonify(ok=True)
