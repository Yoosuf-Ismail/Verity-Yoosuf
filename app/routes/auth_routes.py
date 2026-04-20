import hashlib
import os
from datetime import datetime, timezone, timedelta

import bcrypt
import jwt
from flask import Blueprint, jsonify, request, make_response

from app.services.database_service import (
    create_user,
    get_user_by_username,
    get_user_by_id,
    update_user,
    update_username_in_scans,
    get_user_scan_stats,
)
from app.utils.logger import get_logger

logger = get_logger(__name__)

auth_bp = Blueprint("auth", __name__)

JWT_SECRET = os.getenv("JWT_SECRET", "change-this-secret-in-production")
JWT_ALGORITHM = "HS256"
JWT_EXPIRY_HOURS = 24
USE_COOKIE_AUTH = os.getenv("USE_COOKIE_AUTH", "true").lower() == "true"


def _hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def _check_scrypt_password(password: str, stored_hash: str) -> bool:
    try:
        import base64

        method_part, salt_b64, hash_b64 = stored_hash.split("$")
        _, n_str, r_str, p_str = method_part.split(":")
        salt = base64.b64decode(salt_b64)
        derived = hashlib.scrypt(
            password.encode(),
            salt=salt,
            n=int(n_str),
            r=int(r_str),
            p=int(p_str),
            dklen=32,
        )
        return derived == base64.b64decode(hash_b64)
    except Exception as exc:
        logger.error("scrypt verification failed: %s", exc)
        return False


def _check_password(password: str, stored_hash: str) -> bool:
    if not stored_hash:
        return False

    if stored_hash.startswith("scrypt:"):
        return _check_scrypt_password(password, stored_hash)

    if stored_hash.startswith(("$2b$", "$2a$", "$2y$")):
        try:
            return bcrypt.checkpw(password.encode(), stored_hash.encode())
        except ValueError:
            logger.error("bcrypt checkpw failed — hash may be malformed")
            return False

    logger.warning("Unknown hash format — rejecting login")
    return False


def _generate_token(user_id: str, username: str, role: str) -> str:
    payload = {
        "user_id": user_id,
        "username": username,
        "role": role,
        "exp": datetime.now(timezone.utc) + timedelta(hours=JWT_EXPIRY_HOURS),
        "iat": datetime.now(timezone.utc),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def _decode_token(token: str) -> dict | None:
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except (jwt.ExpiredSignatureError, jwt.InvalidTokenError):
        return None


def _get_token_from_request() -> str | None:
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        return auth.split(" ", 1)[1]

    if USE_COOKIE_AUTH:
        return request.cookies.get("auth_token")

    return None


def require_auth(f):
    from functools import wraps

    @wraps(f)
    def wrapper(*args, **kwargs):
        token = _get_token_from_request()
        if not token:
            return jsonify({"error": "You must be logged in to do this"}), 401

        payload = _decode_token(token)
        if not payload:
            return jsonify({"error": "Your session has expired. Please log in again."}), 401

        if not payload.get("user_id") or not payload.get("username"):
            return jsonify({"error": "Invalid token. Please log in again."}), 401

        if not payload.get("role"):
            payload["role"] = "user"

        kwargs["current_user_id"] = payload["user_id"]
        kwargs["current_username"] = payload["username"]
        kwargs["current_role"] = payload["role"]
        return f(*args, **kwargs)

    return wrapper


@auth_bp.route("/user/register", methods=["POST"])
def register():
    data = request.get_json() or {}
    if not data.get("username") or not data.get("password"):
        return jsonify({"error": "Username and password are required"}), 400

    username = data["username"].strip().lower()
    password = data["password"]

    if len(username) < 3:
        return jsonify({"error": "Username must be at least 3 characters"}), 400

    if len(password) < 8:
        return jsonify({"error": "Password must be at least 8 characters"}), 400

    if get_user_by_username(username):
        return jsonify({"error": "That username is already taken"}), 409

    user_id = create_user({
        "username": username,
        "password_hash": _hash_password(password),
        "role": "user",
        "created_at": datetime.now(timezone.utc).isoformat(),
    })

    if not user_id or str(user_id).startswith("error-"):
        logger.error("create_user failed: %s", user_id)
        return jsonify({"error": "Could not create account. Please try again."}), 500

    logger.info("Registered: username=%s id=%s", username, user_id)
    return jsonify({
        "message": "Account created successfully",
        "user_id": user_id,
        "username": username,
    }), 201


@auth_bp.route("/user/login", methods=["POST"])
def login():
    data = request.get_json() or {}
    if not data.get("username") or not data.get("password"):
        return jsonify({"error": "Username and password are required"}), 400

    username = data["username"].strip().lower()
    user = get_user_by_username(username)

    if not user or not _check_password(data["password"], user.get("password_hash", "")):
        return jsonify({"error": "Incorrect username or password"}), 401

    if user.get("password_hash", "").startswith("scrypt:"):
        try:
            update_user(user["id"], {"password_hash": _hash_password(data["password"])})
            logger.info("Migrated scrypt to bcrypt for user %s", username)
        except Exception as exc:
            logger.warning("Hash migration failed for %s: %s", username, exc)

    role = user.get("role", "user")
    token = _generate_token(user["id"], username, role)

    body = {
        "message": "Login successful",
        "user_id": user["id"],
        "username": username,
        "role": role,
    }

    if USE_COOKIE_AUTH:
        resp = make_response(jsonify(body), 200)
        resp.set_cookie(
            "auth_token",
            token,
            httponly=True,
            secure=os.getenv("FLASK_ENV") == "production",
            samesite="Lax",
            max_age=JWT_EXPIRY_HOURS * 3600,
        )
        return resp

    body["token"] = token
    return jsonify(body), 200


@auth_bp.route("/user/logout", methods=["POST"])
def logout():
    resp = make_response(jsonify({"message": "Logged out successfully"}), 200)
    resp.delete_cookie("auth_token")
    return resp


@auth_bp.route("/user/update", methods=["PUT"])
@require_auth
def update_account(**kwargs):
    current_user_id: str = kwargs["current_user_id"]
    data = request.get_json() or {}
    if not data:
        return jsonify({"error": "No fields provided to update"}), 400

    updates: dict = {}

    if "username" in data:
        new_name = data["username"].strip().lower()
        if len(new_name) < 3:
            return jsonify({"error": "Username must be at least 3 characters"}), 400

        existing = get_user_by_username(new_name)
        if existing and existing["id"] != current_user_id:
            return jsonify({"error": "That username is already taken"}), 409

        updates["username"] = new_name

    if "password" in data:
        if len(data["password"]) < 8:
            return jsonify({"error": "Password must be at least 8 characters"}), 400

        updates["password_hash"] = _hash_password(data["password"])

    if not updates:
        return jsonify({"error": "Provide username and/or password to update"}), 400

    updates["updated_at"] = datetime.now(timezone.utc).isoformat()

    success = update_user(current_user_id, updates)
    if not success:
        return jsonify({"error": "Could not update your account. Please try again."}), 500

    if "username" in updates:
        updated_count = update_username_in_scans(current_user_id, updates["username"])
        logger.info(
            "Username cascade: updated %d scan_results for user_id=%s",
            updated_count,
            current_user_id,
        )

    logger.info(
        "Account updated: user_id=%s fields=%s",
        current_user_id,
        list(updates.keys()),
    )
    return jsonify({"message": "Account updated successfully"}), 200


@auth_bp.route("/user/me", methods=["GET"])
@require_auth
def get_profile(**kwargs):
    user = get_user_by_id(kwargs["current_user_id"])
    if not user:
        return jsonify({"error": "User not found"}), 404

    return jsonify({
        "user_id": user["id"],
        "username": user.get("username"),
        "role": user.get("role", "user"),
        "created_at": user.get("created_at"),
    }), 200


@auth_bp.route("/user/stats", methods=["GET"])
@require_auth
def get_user_stats(**kwargs):
    stats = get_user_scan_stats(kwargs["current_user_id"])
    return jsonify(stats), 200
