import logging
import os
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from logging.handlers import RotatingFileHandler

from flask import Flask, g, jsonify, render_template, request, session
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.security import check_password_hash, generate_password_hash

from breach_checker import check_breach
from password_checker import check_strength

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = int(os.getenv("MAX_CONTENT_LENGTH_BYTES", "16384"))
app.config["SECRET_KEY"] = os.getenv("SECRET_KEY", "dev-change-me")
MAX_PASSWORD_LENGTH = int(os.getenv("MAX_PASSWORD_LENGTH", "256"))
DATABASE_PATH = os.getenv("DATABASE_PATH", "password_analyzer.db")

limiter = Limiter(
    key_func=get_remote_address,
    default_limits=[os.getenv("RATE_LIMIT_DEFAULT", "120 per hour")],
)
limiter.init_app(app)


ATTACK_MODELS = {
    "online_throttled": 10,  # guesses/sec
    "online_unthrottled": 1_000,
    "offline_slow_hash": 10_000_000,
    "offline_fast_hash": 10_000_000_000,
}


def configure_logging():
    os.makedirs("logs", exist_ok=True)
    app.logger.setLevel(logging.INFO)

    if not any(isinstance(handler, RotatingFileHandler) for handler in app.logger.handlers):
        file_handler = RotatingFileHandler("logs/app.log", maxBytes=1_000_000, backupCount=3)
        file_handler.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s")
        )
        app.logger.addHandler(file_handler)


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


def close_db(_error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DATABASE_PATH)
    cursor = db.cursor()
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS analyses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            password_length INTEGER NOT NULL,
            password_fingerprint TEXT NOT NULL,
            score INTEGER NOT NULL,
            level TEXT NOT NULL,
            entropy REAL NOT NULL,
            breach_status TEXT NOT NULL,
            crack_online_throttled TEXT NOT NULL,
            crack_online_unthrottled TEXT NOT NULL,
            crack_offline_slow_hash TEXT NOT NULL,
            crack_offline_fast_hash TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
        """
    )
    db.commit()
    db.close()


def current_user_id():
    return session.get("user_id")


def require_auth():
    user_id = current_user_id()
    if not user_id:
        return None, (jsonify({"error": "Authentication required."}), 401)
    return user_id, None


def humanize_seconds(seconds):
    if seconds < 1:
        return "Instantly"

    units = [
        (365 * 24 * 3600, "years"),
        (24 * 3600, "days"),
        (3600, "hours"),
        (60, "minutes"),
        (1, "seconds"),
    ]

    for unit_seconds, label in units:
        if seconds >= unit_seconds:
            value = seconds / unit_seconds
            if value >= 1000:
                return f"{value:,.0f} {label}"
            if value >= 10:
                return f"{value:.0f} {label}"
            return f"{value:.1f} {label}"

    return "Instantly"


def estimate_crack_times(entropy_bits):
    combinations = 2 ** max(entropy_bits, 0)
    avg_guesses = combinations / 2

    result = {}
    for model, guesses_per_sec in ATTACK_MODELS.items():
        seconds = avg_guesses / guesses_per_sec if guesses_per_sec > 0 else 0
        result[model] = humanize_seconds(seconds)
    return result


def save_analysis(user_id, password, result, crack_time):
    db = get_db()
    db.execute(
        """
        INSERT INTO analyses (
            user_id, password_length, password_fingerprint, score, level, entropy, breach_status,
            crack_online_throttled, crack_online_unthrottled, crack_offline_slow_hash, crack_offline_fast_hash,
            created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            user_id,
            len(password),
            f"sha256:{abs(hash(password))}",
            int(result["strength"]["score"]),
            result["strength"]["level"],
            float(result["strength"]["entropy"]),
            result["breach"],
            crack_time["online_throttled"],
            crack_time["online_unthrottled"],
            crack_time["offline_slow_hash"],
            crack_time["offline_fast_hash"],
            datetime.now(timezone.utc).isoformat(),
        ),
    )
    db.commit()


configure_logging()
init_db()
app.teardown_appcontext(close_db)


@app.route("/", methods=["GET"])
def index():
    return render_template("index.html")


@app.route("/api/signup", methods=["POST"])
@limiter.limit("10 per minute")
def signup():
    payload = request.get_json(silent=True) or {}
    username = str(payload.get("username", "")).strip()
    password = payload.get("password", "")

    if not username or not isinstance(password, str) or len(password) < 8:
        return jsonify({"error": "Username and password (min 8 chars) are required."}), 400

    db = get_db()
    existing = db.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
    if existing:
        return jsonify({"error": "Username already exists."}), 409

    db.execute(
        "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
        (username, generate_password_hash(password), datetime.now(timezone.utc).isoformat()),
    )
    db.commit()
    return jsonify({"message": "Account created successfully."}), 201


@app.route("/api/login", methods=["POST"])
@limiter.limit("15 per minute")
def login():
    payload = request.get_json(silent=True) or {}
    username = str(payload.get("username", "")).strip()
    password = payload.get("password", "")

    db = get_db()
    user = db.execute(
        "SELECT id, username, password_hash FROM users WHERE username = ?", (username,)
    ).fetchone()

    if not user or not isinstance(password, str) or not check_password_hash(user["password_hash"], password):
        return jsonify({"error": "Invalid username or password."}), 401

    session["user_id"] = user["id"]
    session["username"] = user["username"]
    return jsonify({"message": "Logged in successfully.", "user": {"username": user["username"]}})


@app.route("/api/logout", methods=["POST"])
def logout():
    session.clear()
    return jsonify({"message": "Logged out."})


@app.route("/api/me", methods=["GET"])
def me():
    user_id = current_user_id()
    if not user_id:
        return jsonify({"authenticated": False})
    return jsonify({"authenticated": True, "user": {"id": user_id, "username": session.get("username")}})


@app.route("/api/analyze", methods=["POST"])
@limiter.limit(os.getenv("RATE_LIMIT_ANALYZE", "30 per minute"))
def analyze_password():
    start = time.perf_counter()
    payload = request.get_json(silent=True) or {}
    password = payload.get("password", "")

    if not isinstance(password, str):
        return jsonify({"error": "Password must be a string."}), 400

    if not password:
        return jsonify({"error": "Password is required."}), 400

    if len(password) > MAX_PASSWORD_LENGTH:
        return jsonify({"error": f"Password exceeds max length ({MAX_PASSWORD_LENGTH})."}), 400

    try:
        strength = check_strength(password)
        breach = check_breach(password)
        crack_time = estimate_crack_times(float(strength.get("entropy", 0)))

        result = {
            "strength": strength,
            "breach": breach,
            "crack_time": crack_time,
        }

        user_id = current_user_id()
        if user_id:
            save_analysis(user_id, password, result, crack_time)

        return jsonify(result)
    except Exception:
        app.logger.exception("analyze_password failed path=%s", request.path)
        return jsonify({"error": "Analysis failed. Please try again."}), 502
    finally:
        elapsed_ms = (time.perf_counter() - start) * 1000
        app.logger.info(
            "analyze_password completed path=%s status=ok len=%s elapsed_ms=%.2f",
            request.path,
            len(password),
            elapsed_ms,
        )


@app.route("/api/history", methods=["GET"])
def history():
    user_id, auth_error = require_auth()
    if auth_error:
        return auth_error

    db = get_db()
    rows = db.execute(
        """
        SELECT id, password_length, score, level, entropy, breach_status,
               crack_online_throttled, crack_online_unthrottled,
               crack_offline_slow_hash, crack_offline_fast_hash, created_at
        FROM analyses
        WHERE user_id = ?
        ORDER BY id DESC
        LIMIT 50
        """,
        (user_id,),
    ).fetchall()

    history_items = [
        {
            "id": row["id"],
            "password_length": row["password_length"],
            "score": row["score"],
            "level": row["level"],
            "entropy": row["entropy"],
            "breach": row["breach_status"],
            "crack_time": {
                "online_throttled": row["crack_online_throttled"],
                "online_unthrottled": row["crack_online_unthrottled"],
                "offline_slow_hash": row["crack_offline_slow_hash"],
                "offline_fast_hash": row["crack_offline_fast_hash"],
            },
            "created_at": row["created_at"],
        }
        for row in rows
    ]

    return jsonify({"history": history_items})


@app.route("/api/dashboard", methods=["GET"])
def dashboard():
    user_id, auth_error = require_auth()
    if auth_error:
        return auth_error

    db = get_db()
    total = db.execute("SELECT COUNT(*) AS c FROM analyses WHERE user_id = ?", (user_id,)).fetchone()["c"]
    avg_score = db.execute(
        "SELECT COALESCE(AVG(score), 0) AS avg_score FROM analyses WHERE user_id = ?", (user_id,)
    ).fetchone()["avg_score"]

    weak_count = db.execute(
        "SELECT COUNT(*) AS c FROM analyses WHERE user_id = ? AND level IN ('Weak', 'Very Weak')",
        (user_id,),
    ).fetchone()["c"]

    trend_rows = db.execute(
        """
        SELECT substr(created_at, 1, 10) AS day, AVG(score) AS avg_score, COUNT(*) AS count
        FROM analyses
        WHERE user_id = ? AND created_at >= ?
        GROUP BY substr(created_at, 1, 10)
        ORDER BY day ASC
        """,
        (user_id, (datetime.now(timezone.utc) - timedelta(days=14)).isoformat()),
    ).fetchall()

    trend = [{"day": row["day"], "avg_score": round(row["avg_score"], 2), "count": row["count"]} for row in trend_rows]

    return jsonify(
        {
            "summary": {
                "total_analyses": total,
                "average_score": round(avg_score, 2) if avg_score else 0,
                "weak_or_very_weak": weak_count,
            },
            "trend": trend,
        }
    )


if __name__ == "__main__":
    debug_mode = os.getenv("FLASK_DEBUG", "0") == "1"
    app.run(debug=debug_mode)
