import hashlib
import os
import re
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

JWT_SECRET      = os.getenv("JWT_SECRET", "change-this-secret-in-production")
JWT_ALGORITHM   = "HS256"
# Default to 30 days so a logged-in user never gets unexpectedly signed out.
# The /user/refresh endpoint allows the frontend to extend the session
# silently before expiry, implementing a sliding-window pattern.
JWT_EXPIRY_DAYS = int(os.getenv("JWT_EXPIRY_DAYS", "30"))
USE_COOKIE_AUTH = os.getenv("USE_COOKIE_AUTH", "true").lower() == "true"

_JWT_EXPIRY_SECONDS = JWT_EXPIRY_DAYS * 86400

# ── Validation constants ──────────────────────────────────────────────────────

# Username: 5–30 characters, letters/digits/underscores/hyphens only.
# Minimum raised from 3 → 5: a 3-character username gives almost no
# identity signal and is trivially guessable / typo-prone.
USERNAME_MIN_LEN = 5
USERNAME_MAX_LEN = 30
_USERNAME_RE     = re.compile(r"^[a-zA-Z0-9_\-]+$")

# Password requirements (applied at registration and password change):
#   • At least 12 characters
#   • At least one uppercase letter  (A-Z)
#   • At least one lowercase letter  (a-z)
#   • At least one digit             (0-9)
#   • At least one special character (!@#$%^&*()_+-=[]{}|;':",.<>?/`~\\)
PASSWORD_MIN_LEN = 12
_SPECIAL_CHARS   = r"!@#$%^&*()\-_=+\[\]{}|;:'\",.<>?/`~\\"


def _validate_username(username: str) -> str | None:
    """Returns an error message string, or None if valid."""
    if len(username) < USERNAME_MIN_LEN:
        return f"Username must be at least {USERNAME_MIN_LEN} characters"
    if len(username) > USERNAME_MAX_LEN:
        return f"Username must be at most {USERNAME_MAX_LEN} characters"
    if not _USERNAME_RE.match(username):
        return "Username can only contain letters, numbers, underscores and hyphens"
    return None


def _validate_password(password: str) -> str | None:
    """
    Returns an error message string, or None if the password meets all rules.

    Rules (all must be satisfied):
      1. Minimum 12 characters
      2. At least one uppercase letter
      3. At least one lowercase letter
      4. At least one digit
      5. At least one special character
    """
    if len(password) < PASSWORD_MIN_LEN:
        return f"Password must be at least {PASSWORD_MIN_LEN} characters"
    if not re.search(r"[A-Z]", password):
        return "Password must contain at least one uppercase letter (A-Z)"
    if not re.search(r"[a-z]", password):
        return "Password must contain at least one lowercase letter (a-z)"
    if not re.search(r"[0-9]", password):
        return "Password must contain at least one number (0-9)"
    if not re.search(rf"[{_SPECIAL_CHARS}]", password):
        return "Password must contain at least one special character (e.g. ! @ # $ % ^ & *)"
    return None


# ── Password hashing ──────────────────────────────────────────────────────────

def _hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def _check_scrypt_password(password: str, stored_hash: str) -> bool:
    try:
        import base64
        method_part, salt_b64, hash_b64 = stored_hash.split("$")
        _, n_str, r_str, p_str = method_part.split(":")
        salt    = base64.b64decode(salt_b64)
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


# ── Token utilities ───────────────────────────────────────────────────────────

def _generate_token(user_id: str, username: str, role: str) -> tuple[str, datetime]:
    """
    Issues a JWT valid for JWT_EXPIRY_DAYS days and returns (token, expiry).

    Returning the expiry datetime lets callers embed expires_at / expires_in
    in the response without the client having to decode the JWT itself.
    """
    now    = datetime.now(timezone.utc)
    expiry = now + timedelta(days=JWT_EXPIRY_DAYS)
    payload = {
        "user_id":  user_id,
        "username": username,
        "role":     role,
        "exp":      expiry,
        "iat":      now,
    }
    token = jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)
    return token, expiry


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


def _set_auth_cookie(response, token: str) -> None:
    """Attaches the auth cookie to a response object."""
    response.set_cookie(
        "auth_token",
        token,
        httponly=True,
        secure=os.getenv("FLASK_ENV") == "production",
        samesite="Lax",
        max_age=_JWT_EXPIRY_SECONDS,
    )


# ── Auth decorator ────────────────────────────────────────────────────────────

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
        kwargs["current_role"]     = payload["role"]
        return f(*args, **kwargs)

    return wrapper


# ── Routes ────────────────────────────────────────────────────────────────────

@auth_bp.route("/user/register", methods=["POST"])
def register():
    data = request.get_json() or {}
    if not data.get("username") or not data.get("password"):
        return jsonify({"error": "Username and password are required"}), 400

    username = data["username"].strip().lower()
    password = data["password"]

    # Username validation
    username_error = _validate_username(username)
    if username_error:
        return jsonify({"error": username_error}), 400

    # Password validation — all rules checked before any DB call
    password_error = _validate_password(password)
    if password_error:
        return jsonify({"error": password_error}), 400

    if get_user_by_username(username):
        return jsonify({"error": "That username is already taken"}), 409

    user_id = create_user({
        "username":      username,
        "password_hash": _hash_password(password),
        "role":          "user",
        "created_at":    datetime.now(timezone.utc).isoformat(),
    })

    if not user_id or str(user_id).startswith("error-"):
        logger.error("create_user failed: %s", user_id)
        return jsonify({"error": "Could not create account. Please try again."}), 500

    logger.info("Registered: username=%s id=%s", username, user_id)
    return jsonify({
        "message":  "Account created successfully",
        "user_id":  user_id,
        "username": username,
    }), 201


@auth_bp.route("/user/login", methods=["POST"])
def login():
    data = request.get_json() or {}
    if not data.get("username") or not data.get("password"):
        return jsonify({"error": "Username and password are required"}), 400

    username = data["username"].strip().lower()
    user     = get_user_by_username(username)

    if not user or not _check_password(data["password"], user.get("password_hash", "")):
        return jsonify({"error": "Incorrect username or password"}), 401

    # Migrate scrypt → bcrypt on successful login
    if user.get("password_hash", "").startswith("scrypt:"):
        try:
            update_user(user["id"], {"password_hash": _hash_password(data["password"])})
            logger.info("Migrated scrypt to bcrypt for user %s", username)
        except Exception as exc:
            logger.warning("Hash migration failed for %s: %s", username, exc)

    role           = user.get("role", "user")
    token, expiry  = _generate_token(user["id"], username, role)

    body: dict = {
        "message":    "Login successful",
        "user_id":    user["id"],
        "username":   username,
        "role":       role,
        # Expiry info lets the frontend schedule a silent refresh before
        # the token actually expires, implementing sliding-window sessions.
        "expires_at": expiry.isoformat(),
        "expires_in": _JWT_EXPIRY_SECONDS,
    }

    if USE_COOKIE_AUTH:
        resp = make_response(jsonify(body), 200)
        _set_auth_cookie(resp, token)
        return resp

    body["token"] = token
    return jsonify(body), 200


@auth_bp.route("/user/refresh", methods=["POST"])
def refresh_token():
    """
    Sliding-session token refresh.

    Issues a fresh JWT with a new expiry window, effectively keeping
    the user logged in as long as they call this endpoint before their
    current token expires (the frontend should call it ~24 h before
    expiry, e.g. on app startup when expires_at is within 24 h).

    The old token is validated first — an already-expired token cannot
    be refreshed (the user must log in again).
    """
    token = _get_token_from_request()
    if not token:
        return jsonify({"error": "No token provided"}), 401

    payload = _decode_token(token)
    if not payload:
        return jsonify({"error": "Token has expired or is invalid. Please log in again."}), 401

    user_id  = payload.get("user_id", "")
    username = payload.get("username", "")
    role     = payload.get("role", "user")

    # Verify the user still exists in the database before issuing a new token
    user = get_user_by_id(user_id)
    if not user:
        return jsonify({"error": "Account not found. Please log in again."}), 401

    new_token, expiry = _generate_token(user_id, username, role)

    body: dict = {
        "message":    "Token refreshed",
        "user_id":    user_id,
        "username":   username,
        "role":       role,
        "expires_at": expiry.isoformat(),
        "expires_in": _JWT_EXPIRY_SECONDS,
    }

    if USE_COOKIE_AUTH:
        resp = make_response(jsonify(body), 200)
        _set_auth_cookie(resp, new_token)
        return resp

    body["token"] = new_token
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
        error    = _validate_username(new_name)
        if error:
            return jsonify({"error": error}), 400

        existing = get_user_by_username(new_name)
        if existing and existing["id"] != current_user_id:
            return jsonify({"error": "That username is already taken"}), 409

        updates["username"] = new_name

    if "password" in data:
        error = _validate_password(data["password"])
        if error:
            return jsonify({"error": error}), 400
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
        "user_id":    user["id"],
        "username":   user.get("username"),
        "role":       user.get("role", "user"),
        "created_at": user.get("created_at"),
    }), 200


@auth_bp.route("/user/stats", methods=["GET"])
@require_auth
def get_user_stats(**kwargs):
    stats = get_user_scan_stats(kwargs["current_user_id"])
    return jsonify(stats), 200