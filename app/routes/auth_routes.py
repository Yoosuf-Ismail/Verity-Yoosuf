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
)
from app.utils.logger import get_logger

logger = get_logger(__name__)

auth_bp = Blueprint("auth", __name__)

JWT_SECRET = os.getenv("JWT_SECRET", "change-this-secret-in-production")
JWT_ALGORITHM = "HS256"
JWT_EXPIRY_HOURS = 24

# Whether to use HttpOnly cookies (True) or response body (False).
# Always True in production. Set to False only for local API testing if needed.
USE_COOKIE_AUTH = os.getenv("USE_COOKIE_AUTH", "true").lower() == "true"


def _hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def _check_password(password: str, hashed: str) -> bool:
    return bcrypt.checkpw(password.encode(), hashed.encode())


def _generate_token(user_id: str, username: str) -> str:
    payload = {
        "user_id":  user_id,
        "username": username,
        "exp":      datetime.now(timezone.utc) + timedelta(hours=JWT_EXPIRY_HOURS),
        "iat":      datetime.now(timezone.utc),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def _decode_token(token: str) -> dict | None:
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.ExpiredSignatureError:
        return None
    except jwt.InvalidTokenError:
        return None


def _get_token_from_request() -> str | None:
    """Extracts JWT from either the Authorization header or HttpOnly cookie."""
    # Try Authorization: Bearer <token> header first
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header.split(" ", 1)[1]
    # Fall back to cookie
    return request.cookies.get("auth_token")


def require_auth(f):
    """Decorator: validates JWT and injects user_id into kwargs."""
    from functools import wraps

    @wraps(f)
    def wrapper(*args, **kwargs):
        token = _get_token_from_request()
        if not token:
            return jsonify({"error": "Authentication required"}), 401
        payload = _decode_token(token)
        if not payload:
            return jsonify({"error": "Invalid or expired token"}), 401
        kwargs["current_user_id"] = payload["user_id"]
        kwargs["current_username"] = payload["username"]
        return f(*args, **kwargs)

    return wrapper


# ── Routes ─────────────────────────────────────────────────────────────────

@auth_bp.route("/user/register", methods=["POST"])
def register():
    """
    Public endpoint — no authentication required.
    Creates a new user account.
    """
    data = request.get_json()
    if not data or not data.get("username") or not data.get("password"):
        return jsonify({"error": "username and password are required"}), 400

    username = data["username"].strip().lower()
    password = data["password"]

    if len(username) < 3:
        return jsonify({"error": "Username must be at least 3 characters"}), 400
    if len(password) < 8:
        return jsonify({"error": "Password must be at least 8 characters"}), 400

    existing = get_user_by_username(username)
    if existing:
        return jsonify({"error": "Username already taken"}), 409

    user_data = {
        "username":      username,
        "password_hash": _hash_password(password),
        "created_at":    datetime.now(timezone.utc).isoformat(),
    }
    user_id = create_user(user_data)

    logger.info("New user registered: username=%s id=%s", username, user_id)

    # Return minimal info — no token, no password hash
    return jsonify({
        "message": "Account created successfully",
        "user_id": user_id,
        "username": username,
    }), 201


@auth_bp.route("/user/login", methods=["POST"])
def login():
    """
    Authenticates a user and issues a JWT.
    Token is set as an HttpOnly cookie (not exposed in response body).
    For Postman/API testing the token is also returned in the body
    when USE_COOKIE_AUTH=false in .env.
    """
    data = request.get_json()
    if not data or not data.get("username") or not data.get("password"):
        return jsonify({"error": "username and password are required"}), 400

    username = data["username"].strip().lower()
    user = get_user_by_username(username)

    if not user or not _check_password(data["password"], user.get("password_hash", "")):
        return jsonify({"error": "Invalid username or password"}), 401

    token = _generate_token(user["id"], username)
    logger.info("User logged in: username=%s id=%s", username, user["id"])

    response_body: dict = {
        "message":  "Login successful",
        "user_id":  user["id"],
        "username": username,
    }

    if USE_COOKIE_AUTH:
        # Secure HttpOnly cookie — token never touches JavaScript or response body
        resp = make_response(jsonify(response_body), 200)
        resp.set_cookie(
            "auth_token",
            token,
            httponly=True,
            secure=os.getenv("FLASK_ENV") == "production",
            samesite="Lax",
            max_age=JWT_EXPIRY_HOURS * 3600,
        )
        return resp
    else:
        # Development / Postman mode — token in body for easy testing
        # Set USE_COOKIE_AUTH=false in .env to enable this
        response_body["token"] = token
        return jsonify(response_body), 200


@auth_bp.route("/user/logout", methods=["POST"])
def logout():
    """Clears the auth cookie."""
    resp = make_response(jsonify({"message": "Logged out successfully"}), 200)
    resp.delete_cookie("auth_token")
    return resp


@auth_bp.route("/user/update", methods=["PUT"])
@require_auth
def update_account(**kwargs):
    """
    Updates user account details.
    Requires: Authorization: Bearer <token> header OR auth_token cookie.
    """
    current_user_id: str = kwargs["current_user_id"]

    data = request.get_json()
    if not data:
        return jsonify({"error": "No fields to update"}), 400

    allowed_updates: dict = {}

    if "username" in data:
        new_username = data["username"].strip().lower()
        if len(new_username) < 3:
            return jsonify({"error": "Username must be at least 3 characters"}), 400
        # Check username not already taken by someone else
        existing = get_user_by_username(new_username)
        if existing and existing["id"] != current_user_id:
            return jsonify({"error": "Username already taken"}), 409
        allowed_updates["username"] = new_username

    if "password" in data:
        if len(data["password"]) < 8:
            return jsonify({"error": "Password must be at least 8 characters"}), 400
        allowed_updates["password_hash"] = _hash_password(data["password"])

    if not allowed_updates:
        return jsonify({"error": "No valid fields provided (username or password)"}), 400

    allowed_updates["updated_at"] = datetime.now(timezone.utc).isoformat()
    update_user(current_user_id, allowed_updates)

    logger.info("User account updated: user_id=%s", current_user_id)
    return jsonify({"message": "Account updated successfully"}), 200


@auth_bp.route("/user/me", methods=["GET"])
@require_auth
def get_profile(**kwargs):
    """Returns the current user's profile (no password hash)."""
    current_user_id: str = kwargs["current_user_id"]
    user = get_user_by_id(current_user_id)
    if not user:
        return jsonify({"error": "User not found"}), 404

    return jsonify({
        "user_id":    user["id"],
        "username":   user.get("username"),
        "created_at": user.get("created_at"),
    }), 200