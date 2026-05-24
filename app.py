from flask import Flask, jsonify, request
from flask_jwt_extended import (
    JWTManager,
    create_access_token,
    create_refresh_token,
    get_jwt_identity,
    get_jwt,
    jwt_required,
)

from datetime import timedelta, datetime, timezone
import uuid

app = Flask(__name__)

# =========================================================
# CONFIGURATION JWT
# =========================================================

app.config["JWT_SECRET_KEY"] = "CHANGE_THIS_SECRET_KEY"

# Expirations
app.config["JWT_ACCESS_TOKEN_EXPIRES"] = timedelta(minutes=5)
app.config["JWT_REFRESH_TOKEN_EXPIRES"] = timedelta(days=7)

jwt = JWTManager(app)

# =========================================================
# BASE USERS (demo)
# =========================================================

users = {
    "admin": "1234",
    "test": "password",
}

# =========================================================
# BLACKLISTS (demo/in-memory)
# =========================================================

blacklist_access = set()
blacklist_refresh = set()
blacklist_sessions = set()


@jwt.token_in_blocklist_loader
def check_if_token_revoked(jwt_header, jwt_payload):
    """Block token if:
    - its jti is in blacklist_access OR blacklist_refresh
    - its session_id is in blacklist_sessions
    """
    jti = jwt_payload.get("jti")
    sess_id = jwt_payload.get("session_id")
    token_type = jwt_payload.get("type")  # flask-jwt-extended sets type: 'access'/'refresh'

    if jti is None:
        return False

    if sess_id and sess_id in blacklist_sessions:
        return True

    if token_type == "refresh" and jti in blacklist_refresh:
        return True
    if token_type == "access" and jti in blacklist_access:
        return True

    return False


# =========================================================
# SESSION STORE (refresh rotation)
# =========================================================

# session_id -> {
#   "username": str,
#   "refresh_jti": str|None,
#   "revoked": bool,
#   "created_at": iso str
# }
valid_sessions = {}


def _get_authorization_bearer() -> str | None:
    header = request.headers.get("Authorization")
    if not header:
        return None
    parts = header.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    return parts[1].strip() or None


def _ensure_session_token_match_or_revoke(session_id: str, token_jti: str, *, username: str) -> tuple[bool, str]:
    sess = valid_sessions.get(session_id)
    if not sess:
        return False, "Unknown session"
    if sess.get("revoked"):
        return False, "Session revoked"
    if sess.get("username") != username:
        return False, "Session username mismatch"
    if sess.get("refresh_jti") != token_jti:
        # Refresh token reuse detected: revoke whole session.
        sess["revoked"] = True
        blacklist_sessions.add(session_id)
        return False, "Refresh token reuse detected (session revoked)"
    return True, "OK"


# =========================================================
# HOME
# =========================================================


@app.route("/", methods=["GET"])
def home():
    project_name = "Auth & Session Security Analyzer"
    api_version = "1.0"
    features = [
        "JWT Authentication",
        "Refresh Token Rotation",
        "Secure Logout",
        "Session Analysis",
        "MASVS Checklist",
    ]
    available_endpoints = [
        "/login",
        "/protected",
        "/refresh",
        "/logout",
        "/logout-refresh",
        "/analyze-auth",
        "/security-checklist",
        "/session-status",
    ]

    return jsonify(
        {
            "project": project_name,
            "status": "running",
            "version": api_version,
            "features": features,
            "available_endpoints": available_endpoints,
        }
    )


# =========================================================
# LOGIN
# =========================================================


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"msg": "Missing JSON"}), 400

    username = data.get("username")
    password = data.get("password")

    if not username or not password:
        return jsonify({"msg": "Missing username/password"}), 400

    if username not in users or users[username] != password:
        return jsonify({"msg": "Bad credentials"}), 401

    session_id = str(uuid.uuid4())

    access_token = create_access_token(
        identity=username,
        additional_claims={"session_id": session_id},
    )

    # Create refresh token.
    # NOTE: For rotation/reuse hardening, we bind the session to a specific refresh_jti on first /refresh.
    refresh_token = create_refresh_token(
        identity=username,
        additional_claims={"session_id": session_id},
    )

    valid_sessions[session_id] = {
        "username": username,
        "refresh_jti": None,
        "revoked": False,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }

    return jsonify({
        "access_token": access_token,
        "refresh_token": refresh_token,
        "session_id": session_id,
    })


# =========================================================
# PROTECTED ROUTE
# =========================================================


@app.route("/protected", methods=["GET"])
@jwt_required()
def protected():
    current_user = get_jwt_identity()
    jwt_data = get_jwt()

    return jsonify({
        "logged_in_as": current_user,
        "session_id": jwt_data.get("session_id"),
        "token_id": jwt_data.get("jti"),
        "message": "Protected route access granted",
    })


# =========================================================
# REFRESH TOKEN ROTATION
# =========================================================


@app.route("/refresh", methods=["POST"])
@jwt_required(refresh=True)
def refresh():
    username = get_jwt_identity()
    jwt_data = get_jwt()

    session_id = jwt_data.get("session_id")
    refresh_jti = jwt_data.get("jti")

    if not session_id or not refresh_jti:
        return jsonify({"msg": "Missing session_id or refresh token jti"}), 400

    sess = valid_sessions.get(session_id)
    if not sess:
        return jsonify({"msg": "Unknown session"}), 401
    if sess.get("revoked"):
        return jsonify({"msg": "Session revoked"}), 401
    if sess.get("username") != username:
        return jsonify({"msg": "Session username mismatch"}), 401

    # First refresh: bind refresh_jti to this session.
    if sess.get("refresh_jti") is None:
        sess["refresh_jti"] = refresh_jti
    else:
        ok, reason = _ensure_session_token_match_or_revoke(
            session_id, refresh_jti, username=username
        )
        if not ok:
            return jsonify({"msg": reason}), 401

    # Revoke current refresh token jti (hardening against reuse).
    blacklist_refresh.add(refresh_jti)

    # Rotate session_id
    new_session_id = str(uuid.uuid4())

    new_access_token = create_access_token(
        identity=username,
        additional_claims={"session_id": new_session_id},
    )

    new_refresh_token = create_refresh_token(
        identity=username,
        additional_claims={"session_id": new_session_id},
    )

    # New session entry.
    valid_sessions[new_session_id] = {
        "username": username,
        "refresh_jti": None,
        "revoked": False,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }

    # Revoke old session.
    sess["revoked"] = True
    blacklist_sessions.add(session_id)

    return jsonify({
        "access_token": new_access_token,
        "refresh_token": new_refresh_token,
        "message": "Refresh token rotated successfully",
        "new_session_id": new_session_id,
    })


# =========================================================
# LOGOUT (invalidate access + session)
# =========================================================


@app.route("/logout", methods=["POST"])
@jwt_required()
def logout():
    jwt_data = get_jwt()
    username = get_jwt_identity()

    session_id = jwt_data.get("session_id")
    jti = jwt_data.get("jti")
    token_type = jwt_data.get("type")

    if jti:
        if token_type == "refresh":
            blacklist_refresh.add(jti)
        else:
            blacklist_access.add(jti)

    # Invalidate session so future refresh fails.
    if session_id and session_id in valid_sessions:
        sess = valid_sessions[session_id]
        if sess.get("username") == username:
            sess["revoked"] = True
            blacklist_sessions.add(session_id)

    return jsonify({"message": "Logout successful. Session revoked."})


# =========================================================
# LOGOUT REFRESH (optional)
# =========================================================


@app.route("/logout-refresh", methods=["POST"])
@jwt_required(refresh=True)
def logout_refresh():
    jwt_data = get_jwt()
    username = get_jwt_identity()

    session_id = jwt_data.get("session_id")
    jti = jwt_data.get("jti")

    if jti:
        blacklist_refresh.add(jti)

    if session_id and session_id in valid_sessions:
        sess = valid_sessions[session_id]
        if sess.get("username") == username:
            sess["revoked"] = True
            blacklist_sessions.add(session_id)

    return jsonify({"message": "Logout-refresh successful. Refresh token and session revoked."})


# =========================================================
# SESSION STATUS
# =========================================================


@app.route("/session-status", methods=["GET"])
@jwt_required()
def session_status():
    jwt_data = get_jwt()
    sess_id = jwt_data.get("session_id")

    return jsonify({
        "user": get_jwt_identity(),
        "session_id": sess_id,
        "token_id": jwt_data.get("jti"),
        "token_type": jwt_data.get("type"),
        "revoked": bool(valid_sessions.get(sess_id, {}).get("revoked")) or (sess_id in blacklist_sessions),
    })


# =========================================================
# ANALYSIS ENDPOINTS
# =========================================================


@app.route("/analyze-auth", methods=["POST"])
def analyze_auth():
    data = request.get_json(silent=True) or {}
    token_type = data.get("token_type", "access")  # 'access' or 'refresh'

    if token_type not in ("access", "refresh"):
        return jsonify({"msg": "token_type must be 'access' or 'refresh'"}), 400

    bearer = _get_authorization_bearer()
    if not bearer:
        return jsonify({"msg": "Authorization: Bearer <token> required"}), 400

    try:
        from flask_jwt_extended import verify_jwt_in_request

        # Verify using flask-jwt-extended.
        request.headers.environ["HTTP_AUTHORIZATION"] = f"Bearer {bearer}"
        verify_jwt_in_request(optional=False, refresh=(token_type == "refresh"))

        jwt_data = get_jwt()
        identity = get_jwt_identity()

        session_id = jwt_data.get("session_id")
        jti = jwt_data.get("jti")

        sess = valid_sessions.get(session_id, {})

        status = {
            "ok": True,
            "identity": identity,
            "token_type": token_type,
            "session_id": session_id,
            "token_jti": jti,
            "claims": {
                "exp": jwt_data.get("exp"),
                "nbf": jwt_data.get("nbf"),
                "iat": jwt_data.get("iat"),
                "type": jwt_data.get("type"),
            },
            "session": {
                "exists": session_id in valid_sessions,
                "revoked": bool(sess.get("revoked")),
                "username_matches": sess.get("username") == identity,
            },
            "revocation_check": {
                "in_blacklist_sessions": session_id in blacklist_sessions if session_id else False,
                "in_blacklist_access": jti in blacklist_access if jti else False,
                "in_blacklist_refresh": jti in blacklist_refresh if jti else False,
            },
        }
        return jsonify(status)

    except Exception as e:
        return jsonify({
            "ok": False,
            "token_type": token_type,
            "error": str(e),
        }), 401


@app.route("/security-checklist", methods=["POST"])
def security_checklist():
    data = request.get_json(silent=True) or {}
    auth_type = data.get("auth_type", "jwt")

    if auth_type != "jwt":
        return jsonify({"msg": "Only auth_type='jwt' supported for now"}), 400

    checklist = [
        {
            "id": "jwt-access-exp",
            "title": "Accès tokens expire rapidement",
            "status": "OK",
            "details": f"JWT_ACCESS_TOKEN_EXPIRES={app.config['JWT_ACCESS_TOKEN_EXPIRES']}",
        },
        {
            "id": "jwt-refresh-rotation",
            "title": "Rotation refresh token activée",
            "status": "OK",
            "details": "/refresh invalide l'ancien refresh et révoque l'ancienne session.",
        },
        {
            "id": "jwt-logout-blacklist",
            "title": "Logout révoque session + token",
            "status": "OK",
            "details": "logout ajoute le jti dans la blacklist correspondante et révoque la session.",
        },
        {
            "id": "jwt-blacklist-loader",
            "title": "Blocklist loader configuré",
            "status": "OK",
            "details": "token_in_blocklist_loader vérifie jti (access/refresh) et session_id.",
        },
    ]

    return jsonify({
        "auth_type": auth_type,
        "checklist": checklist,
    })


# =========================================================
# TOKEN ERROR HANDLERS
# =========================================================


@jwt.revoked_token_loader
def revoked_token_callback(jwt_header, jwt_payload):
    return jsonify({"msg": "Token has been revoked"}), 401


@jwt.expired_token_loader
def expired_token_callback(jwt_header, jwt_payload):
    return jsonify({"msg": "Token expired"}), 401


@jwt.invalid_token_loader
def invalid_token_callback(error):
    return jsonify({"msg": "Invalid token"}), 401


@jwt.unauthorized_loader
def missing_token_callback(error):
    return jsonify({"msg": "Authorization token required"}), 401


if __name__ == "__main__":
    app.run(debug=True)

