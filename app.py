from datetime import datetime, timedelta, timezone
from functools import wraps

import jwt
from flask import Flask, jsonify, request, g

app = Flask(__name__)

JWT_SECRET = "super-secret-for-practice-only"
JWT_ALGORITHM = "HS256"
JWT_ISSUER = "flask-jwt-practice"
JWT_AUDIENCE = "flask-jwt-api"

EXPIRE_MINUTES = 15

USERS = {
    "alice": {
        "id": "user_1",
        "username": "alice",
        "password": "password123",
        "role": "user",
    },
    "bob": {
        "id": "user_2",
        "username": "bob",
        "password": "password123",
        "role": "admin",
    },
}


def create_access_token(user):
    now = datetime.now(timezone.utc)

    payload = {
        "sub": user["id"],
        "username": user["username"],
        "role": user["role"],
        "iat": now,
        "nbf": now,
        "exp": now + timedelta(minutes=EXPIRE_MINUTES),
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
    }

    return jwt.encode(
        payload,
        JWT_SECRET,
        algorithm=JWT_ALGORITHM,
    )


def get_bearer_token():
    auth_header = request.headers.get("Authorization", "")

    if not auth_header.startswith("Bearer "):
        return None

    return auth_header.removeprefix("Bearer ").strip()


def require_auth(route_function):
    @wraps(route_function)
    def wrapper(*args, **kwargs):
        token = get_bearer_token()

        if not token:
            return jsonify({"error": "Missing Authorization: Bearer <token> header"}), 401

        try:
            payload = jwt.decode(
                token,
                JWT_SECRET,
                algorithms=[JWT_ALGORITHM],
                issuer=JWT_ISSUER,
                audience=JWT_AUDIENCE,
            )

            g.current_user = payload

        except jwt.ExpiredSignatureError:
            return jsonify({"error": "Token expired"}), 401

        except jwt.InvalidTokenError as error:
            return jsonify({
                "error": "Invalid token",
                "details": str(error),
            }), 401

        return route_function(*args, **kwargs)

    return wrapper


def require_role(required_role):
    def decorator(route_function):
        @wraps(route_function)
        def wrapper(*args, **kwargs):
            user = getattr(g, "current_user", None)

            if not user:
                return jsonify({"error": "Authentication required"}), 401

            if user.get("role") != required_role:
                return jsonify({
                    "error": f"{required_role} role required",
                    "your_role": user.get("role"),
                }), 403

            return route_function(*args, **kwargs)

        return wrapper

    return decorator


@app.get("/")
def home():
    return jsonify({
        "message": "Flask JWT practice API is running",
        "routes": [
            "POST /login",
            "GET /profile",
            "GET /admin",
            "POST /debug/decode",
        ],
    })


@app.post("/login")
def login():
    data = request.get_json(silent=True) or {}

    username = data.get("username")
    password = data.get("password")

    user = USERS.get(username)

    if not user or user["password"] != password:
        return jsonify({"error": "Invalid username or password"}), 401

    token = create_access_token(user)

    return jsonify({
        "access_token": token,
        "token_type": "Bearer",
        "expires_in": EXPIRE_MINUTES * 60,
    })


@app.get("/profile")
@require_auth
def profile():
    return jsonify({
        "message": "You accessed a protected route",
        "user": g.current_user,
    })


@app.get("/admin")
@require_auth
@require_role("admin")
def admin():
    return jsonify({
        "message": "Welcome, admin",
        "user": g.current_user,
    })


@app.post("/debug/decode")
def debug_decode():
    data = request.get_json(silent=True) or {}
    token = data.get("token")

    if not token:
        return jsonify({"error": "Missing token"}), 400

    # Learning only: this does NOT verify the signature.
    decoded = jwt.decode(
        token,
        options={"verify_signature": False},
    )

    return jsonify(decoded)


if __name__ == "__main__":
    app.run(debug=True, port=5000)
