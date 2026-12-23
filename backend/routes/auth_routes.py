import datetime
import os
import jwt
from flask import Blueprint, request, jsonify
from werkzeug.security import check_password_hash
from database.db import db_cursor

auth_bp = Blueprint("auth", __name__)
JWT_SECRET = os.environ.get("JWT_SECRET", "dev-secret-change-me")


@auth_bp.route("/api/auth/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    remember = bool(data.get("remember"))

    if not username or not password:
        return jsonify({"error": "Username and password are required."}), 400

    with db_cursor() as cur:
        cur.execute("SELECT * FROM users WHERE username = ?", (username,))
        user = cur.fetchone()

    if not user or not check_password_hash(user["password_hash"], password):
        return jsonify({"error": "Invalid username or password."}), 401

    exp_hours = 24 * 30 if remember else 8
    token = jwt.encode(
        {
            "sub": user["username"],
            "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=exp_hours),
        },
        JWT_SECRET,
        algorithm="HS256",
    )

    return jsonify({"token": token, "username": user["username"]})


@auth_bp.route("/api/auth/verify", methods=["GET"])
def verify():
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return jsonify({"valid": False}), 401
    token = auth_header.split(" ", 1)[1]
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
        return jsonify({"valid": True, "username": payload["sub"]})
    except jwt.PyJWTError:
        return jsonify({"valid": False}), 401
