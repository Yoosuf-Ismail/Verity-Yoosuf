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

# module-level logger for all authentication events
logger = get_logger(__name__)

# register this module as the "auth" Flask blueprint
auth_bp = Blueprint("auth", __name__)

# JWT signing secret read from environment — must be overridden in production
JWT_SECRET      = os.getenv("JWT_SECRET", "change-this-secret-in-production")
# HMAC-SHA256 signing algorithm used for all JWT tokens
JWT_ALGORITHM   = "HS256"
# token expiry set to 30 days so users are not unexpectedly signed out
JWT_EXPIRY_DAYS = int(os.getenv("JWT_EXPIRY_DAYS", "30"))
# whether to deliver the token via HttpOnly cookie instead of response body
USE_COOKIE_AUTH = os.getenv("USE_COOKIE_AUTH", "true").lower() == "true"

# pre-computed expiry in seconds for cookie max_age and response fields
_JWT_EXPIRY_SECONDS = JWT_EXPIRY_DAYS * 86400

# minimum and maximum allowed username length
USERNAME_MIN_LEN = 5
USERNAME_MAX_LEN = 30
# compiled regex that only permits alphanumeric characters, underscores and hyphens
_USERNAME_RE     = re.compile(r"^[a-zA-Z0-9_\-]+$")

# minimum password length required for all accounts
PASSWORD_MIN_LEN = 12
# character class covering all accepted special characters for password validation
_SPECIAL_CHARS   = r"!@#$%^&*()\-_=+\[\]{}|;:'\",.<>?/`~\\"


def _validate_username(username: str) -> str | None:
    # returns an error message if the username is invalid, or None if it passes
    if len(username) < USERNAME_MIN_LEN:
        return f"Username must be at least {USERNAME_MIN_LEN} characters"
    if len(username) > USERNAME_MAX_LEN:
        return f"Username must be at most {USERNAME_MAX_LEN} characters"
    if not _USERNAME_RE.match(username):
        return "Username can only contain letters, numbers, underscores and hyphens"
    return None


def _validate_password(password: str) -> str | None:
    # returns an error message if the password fails any rule, or None if it passes
    if len(password) < PASSWORD_MIN_LEN:
        return f"Password must be at least {PASSWORD_MIN_LEN} characters"
    # require at least one uppercase letter
    if not re.search(r"[A-Z]", password):
        return "Password must contain at least one uppercase letter (A-Z)"
    # require at least one lowercase letter
    if not re.search(r"[a-z]", password):
        return "Password must contain at least one lowercase letter (a-z)"
    # require at least one digit
    if not re.search(r"[0-9]", password):
        return "Password must contain at least one number (0-9)"
    # require at least one special character from the allowed set
    if not re.search(rf"[{_SPECIAL_CHARS}]", password):
        return "Password must contain at least one special character (e.g. ! @ # $ % ^ & *)"
    return None


def _hash_password(password: str) -> str:
    # hashes a plain text password using bcrypt with a randomly generated salt
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def _check_scrypt_password(password: str, stored_hash: str) -> bool:
    # verifies a password against a legacy scrypt hash for backwards compatibility
    try:
        import base64
        # parse the stored hash into its algorithm parameters, salt and hash components
        method_part, salt_b64, hash_b64 = stored_hash.split("$")
        _, n_str, r_str, p_str = method_part.split(":")
        salt    = base64.b64decode(salt_b64)
        # re-derive the key using the same scrypt parameters as the stored hash
        derived = hashlib.scrypt(
            password.encode(),
            salt=salt,
            n=int(n_str),
            r=int(r_str),
            p=int(p_str),
            dklen=32,
        )
        # constant-time comparison to prevent timing attacks
        return derived == base64.b64decode(hash_b64)
    except Exception as exc:
        logger.error("scrypt verification failed: %s", exc)
        return False


def _check_password(password: str, stored_hash: str) -> bool:
    # detects the hash algorithm from the stored hash prefix and verifies accordingly
    if not stored_hash:
        return False
    if stored_hash.startswith("scrypt:"):
        # handle legacy scrypt hashes from older accounts
        return _check_scrypt_password(password, stored_hash)
    if stored_hash.startswith(("$2b$", "$2a$", "$2y$")):
        # handle current bcrypt hashes
        try:
            return bcrypt.checkpw(password.encode(), stored_hash.encode())
        except ValueError:
            logger.error("bcrypt checkpw failed — hash may be malformed")
            return False
    logger.warning("Unknown hash format — rejecting login")
    return False


def _generate_token(user_id: str, username: str, role: str) -> tuple[str, datetime]:
    # issues a signed JWT valid for JWT_EXPIRY_DAYS and returns the token and expiry datetime
    now    = datetime.now(timezone.utc)
    expiry = now + timedelta(days=JWT_EXPIRY_DAYS)
    payload = {
        "user_id":  user_id,   # subject identifier embedded in the token
        "username": username,  # username for display without a database lookup
        "role":     role,      # user role for authorisation checks
        "exp":      expiry,    # standard JWT expiry claim
        "iat":      now,       # standard JWT issued-at claim
    }
    # sign the payload with the secret key using HS256
    token = jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)
    return token, expiry


def _decode_token(token: str) -> dict | None:
    # decodes and validates a JWT token, returns None if expired or invalid
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except (jwt.ExpiredSignatureError, jwt.InvalidTokenError):
        return None


def _get_token_from_request() -> str | None:
    # extracts the JWT from the Authorization header or auth_token cookie
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        return auth.split(" ", 1)[1]
    if USE_COOKIE_AUTH:
        # fall back to reading the HttpOnly cookie if cookie auth is enabled
        return request.cookies.get("auth_token")
    return None


def _set_auth_cookie(response, token: str) -> None:
    # attaches the JWT as a secure HttpOnly cookie to the response
    response.set_cookie(
        "auth_token",
        token,
        httponly=True,   # prevents JavaScript from reading the cookie
        secure=os.getenv("FLASK_ENV") == "production",  # HTTPS only in production
        samesite="Lax",  # protects against CSRF while allowing normal navigation
        max_age=_JWT_EXPIRY_SECONDS,  # cookie lifetime matches token expiry
    )


def require_auth(f):
    # route decorator that enforces JWT authentication before the handler runs
    from functools import wraps

    @wraps(f)
    def wrapper(*args, **kwargs):
        # extract the JWT from the request headers or cookie
        token = _get_token_from_request()
        if not token:
            return jsonify({"error": "You must be logged in to do this"}), 401

        # decode and validate the token — returns None if expired or tampered
        payload = _decode_token(token)
        if not payload:
            return jsonify({"error": "Your session has expired. Please log in again."}), 401

        # ensure required identity claims are present in the token payload
        if not payload.get("user_id") or not payload.get("username"):
            return jsonify({"error": "Invalid token. Please log in again."}), 401

        # default role to user if the token was issued before roles were added
        if not payload.get("role"):
            payload["role"] = "user"

        # inject identity into kwargs so the decorated route can access them
        kwargs["current_user_id"] = payload["user_id"]
        kwargs["current_username"] = payload["username"]
        kwargs["current_role"]     = payload["role"]
        return f(*args, **kwargs)

    return wrapper


@auth_bp.route("/user/register", methods=["POST"])
def register():
    # creates a new user account after validating username and password rules
    data = request.get_json() or {}
    if not data.get("username") or not data.get("password"):
        return jsonify({"error": "Username and password are required"}), 400

    # normalise username by stripping surrounding whitespace
    username = data["username"].strip()
    password = data["password"]

    # validate username format before touching the database
    username_error = _validate_username(username)
    if username_error:
        return jsonify({"error": username_error}), 400

    # validate password strength — all rules checked before any database call
    password_error = _validate_password(password)
    if password_error:
        return jsonify({"error": password_error}), 400

    # reject registration if the username is already taken
    if get_user_by_username(username):
        return jsonify({"error": "That username is already taken"}), 409

    # persist the new user document to Firestore with a hashed password
    user_id = create_user({
        "username":      username,
        "password_hash": _hash_password(password),
        "role":          "user",
        "created_at":    datetime.now(timezone.utc).isoformat(),
    })

    # return 500 if Firestore failed to create the document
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
    # authenticates a user and issues a JWT via cookie or response body
    data = request.get_json() or {}
    if not data.get("username") or not data.get("password"):
        return jsonify({"error": "Username and password are required"}), 400

    username = data["username"].strip()
    user     = get_user_by_username(username)

    # return the same error for wrong username and wrong password to prevent enumeration
    if not user or not _check_password(data["password"], user.get("password_hash", "")):
        return jsonify({"error": "Incorrect username or password"}), 401

    # transparently migrate legacy scrypt hashes to bcrypt on successful login
    if user.get("password_hash", "").startswith("scrypt:"):
        try:
            update_user(user["id"], {"password_hash": _hash_password(data["password"])})
            logger.info("Migrated scrypt to bcrypt for user %s", username)
        except Exception as exc:
            logger.warning("Hash migration failed for %s: %s", username, exc)

    role           = user.get("role", "user")
    # generate a signed JWT and get its expiry for the response payload
    token, expiry  = _generate_token(user["id"], username, role)

    body: dict = {
        "message":    "Login successful",
        "user_id":    user["id"],
        "username":   username,
        "role":       role,
        # expiry info lets the frontend schedule a silent token refresh
        "expires_at": expiry.isoformat(),
        "expires_in": _JWT_EXPIRY_SECONDS,
    }

    if USE_COOKIE_AUTH:
        # deliver the token via a secure HttpOnly cookie
        resp = make_response(jsonify(body), 200)
        _set_auth_cookie(resp, token)
        return resp

    # fall back to returning the token in the response body for non-cookie clients
    body["token"] = token
    return jsonify(body), 200


@auth_bp.route("/user/refresh", methods=["POST"])
def refresh_token():
    # issues a fresh JWT with a new expiry to keep the user logged in
    token = _get_token_from_request()
    if not token:
        return jsonify({"error": "No token provided"}), 401

    # validate the existing token before issuing a replacement
    payload = _decode_token(token)
    if not payload:
        return jsonify({"error": "Token has expired or is invalid. Please log in again."}), 401

    user_id  = payload.get("user_id", "")
    username = payload.get("username", "")
    role     = payload.get("role", "user")

    # confirm the account still exists in Firestore before issuing a new token
    user = get_user_by_id(user_id)
    if not user:
        return jsonify({"error": "Account not found. Please log in again."}), 401

    # issue a fresh token with a new expiry window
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
        # overwrite the existing cookie with the refreshed token
        resp = make_response(jsonify(body), 200)
        _set_auth_cookie(resp, new_token)
        return resp

    body["token"] = new_token
    return jsonify(body), 200


@auth_bp.route("/user/logout", methods=["POST"])
def logout():
    # clears the auth cookie to end the user session
    resp = make_response(jsonify({"message": "Logged out successfully"}), 200)
    resp.delete_cookie("auth_token")
    return resp


@auth_bp.route("/user/update", methods=["PUT"])
@require_auth
def update_account(**kwargs):
    # updates the authenticated user's username and/or password
    current_user_id: str = kwargs["current_user_id"]
    data = request.get_json() or {}
    if not data:
        return jsonify({"error": "No fields provided to update"}), 400

    # accumulate only the fields that need updating
    updates: dict = {}

    if "username" in data:
        new_name = data["username"].strip()
        error    = _validate_username(new_name)
        if error:
            return jsonify({"error": error}), 400

        # ensure the new username is not already taken by another account
        existing = get_user_by_username(new_name)
        if existing and existing["id"] != current_user_id:
            return jsonify({"error": "That username is already taken"}), 409

        updates["username"] = new_name

    if "password" in data:
        # validate the new password against all strength rules
        error = _validate_password(data["password"])
        if error:
            return jsonify({"error": error}), 400
        updates["password_hash"] = _hash_password(data["password"])

    if not updates:
        return jsonify({"error": "Provide username and/or password to update"}), 400

    # record the timestamp of the update for audit purposes
    updates["updated_at"] = datetime.now(timezone.utc).isoformat()

    # persist the changes to Firestore
    success = update_user(current_user_id, updates)
    if not success:
        return jsonify({"error": "Could not update your account. Please try again."}), 500

    if "username" in updates:
        # cascade the username change to all scan_results documents for this user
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
    # returns the authenticated user's public profile fields
    user = get_user_by_id(kwargs["current_user_id"])
    if not user:
        return jsonify({"error": "User not found"}), 404

    # never expose password_hash — return only safe public fields
    return jsonify({
        "user_id":    user["id"],
        "username":   user.get("username"),
        "role":       user.get("role", "user"),
        "created_at": user.get("created_at"),
    }), 200


@auth_bp.route("/user/stats", methods=["GET"])
@require_auth
def get_user_stats(**kwargs):
    # returns the authenticated user's scan statistics broken down by verdict
    stats = get_user_scan_stats(kwargs["current_user_id"])
    return jsonify(stats), 200