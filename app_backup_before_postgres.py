import os
import json
import sqlite3
from datetime import datetime
from functools import wraps

from flask import (
    Flask, render_template, request,
    redirect, url_for, session, flash
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024
app.config["SECRET_KEY"] = os.environ.get("SCAMSHIELD_SECRET")

if not app.config["SECRET_KEY"]:
    raise RuntimeError("SCAMSHIELD_SECRET environment variable is missing!")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "scamshield.db")
UPLOAD_FOLDER = os.path.join(BASE_DIR, "static", "uploads")

ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "webp", "bmp"}
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

image_classifier = None


# =============== DATABASE ===============

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                email TEXT,
                password TEXT,
                password_hash TEXT
            )
        """)

        columns = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(users)")
        }

        # Safely add missing columns to older databases.
        if "email" not in columns:
            conn.execute("ALTER TABLE users ADD COLUMN email TEXT")

        if "password" not in columns:
            conn.execute("ALTER TABLE users ADD COLUMN password TEXT")

        if "password_hash" not in columns:
            conn.execute("ALTER TABLE users ADD COLUMN password_hash TEXT")
            
        # Subscription system columns
                # Subscription system columns
        if "subscription_plan" not in columns:
            conn.execute("""
                ALTER TABLE users
                ADD COLUMN subscription_plan TEXT DEFAULT 'free'
            """)

        if "message_plan" not in columns:
            conn.execute("""
                ALTER TABLE users
                ADD COLUMN message_plan TEXT NOT NULL DEFAULT 'free'
            """)

        if "image_plan" not in columns:
            conn.execute("""
                ALTER TABLE users
                ADD COLUMN image_plan TEXT NOT NULL DEFAULT 'free'
            """)
        # Preserve passwords from older database versions.
        conn.execute("""
            UPDATE users
            SET password = password_hash
            WHERE (password IS NULL OR password = '')
              AND password_hash IS NOT NULL
        """)

        conn.execute("""
            UPDATE users
            SET password_hash = password
            WHERE (password_hash IS NULL OR password_hash = '')
              AND password IS NOT NULL
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                scan_type TEXT NOT NULL,
                input_text TEXT,
                result TEXT,
                risk_score INTEGER DEFAULT 0,
                details TEXT,
                created_at TEXT NOT NULL
            )
        """)

        history_columns = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(scan_history)")
        }

        required = {
            "scan_type": "TEXT",
            "input_text": "TEXT",
            "result": "TEXT",
            "risk_score": "INTEGER DEFAULT 0",
            "details": "TEXT",
            "created_at": "TEXT"
        }

        for column, definition in required.items():
            if column not in history_columns:
                conn.execute(
                    f"ALTER TABLE scan_history ADD COLUMN "
                    f"{column} {definition}"
                )


# =============== LOGIN REQUIRED ===============

def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            flash("Please login first.", "error")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapper


# =============== PASSWORD HELPERS ===============

def get_password_column(columns):
    if "password" in columns:
        return "password"
    if "password_hash" in columns:
        return "password_hash"
    return None


def verify_password(stored_password, entered_password):
    if not stored_password:
        return False, False

    try:
        if check_password_hash(stored_password, entered_password):
            return True, False
    except (ValueError, TypeError):
        pass

    # Compatibility for old plain-text passwords.
    if stored_password == entered_password:
        return True, True

    return False, False


# =============== MESSAGE SCANNER ===============

def scan_message(message):
    text = message.lower()

    risk_words = {
        "urgent": 15,
        "congratulations": 10,
        "won": 10,
        "prize": 10,
        "click this link": 20,
        "verify your account": 20,
        "bank account will be blocked": 25,
        "send otp": 30,
        "share otp": 30,
        "password": 15,
        "upi pin": 30,
        "claim your reward": 15,
        "lottery": 15,
        "limited time": 10,
        "transfer money": 20,
        "account suspended": 20,
        "kyc": 10
    }

    found = [word for word in risk_words if word in text]
    score = min(100, sum(risk_words[word] for word in found))

    if score >= 60:
        result = "High Risk"
    elif score >= 25:
        result = "Suspicious"
    else:
        result = "Low Risk"

    return score, result, found


# =============== SAVE HISTORY ===============

# =============== SUBSCRIPTION LIMITS ===============

def get_daily_scan_count(user_id, scan_type):
    today = datetime.now().strftime("%Y-%m-%d")

    with get_db() as conn:
        row = conn.execute("""
            SELECT COUNT(*) AS total
            FROM scan_history
            WHERE user_id = ?
              AND scan_type = ?
              AND created_at LIKE ?
        """, (user_id, scan_type, today + "%")).fetchone()

    return row["total"] or 0



def can_scan(user_id, scan_type):
    with get_db() as conn:
        user = conn.execute("""
            SELECT message_plan, image_plan
            FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()

    if not user:
        return False

    if scan_type == "message":
        if user["message_plan"] == "premium":
            return True
        limit = 5

    elif scan_type == "image":
        if user["image_plan"] == "premium":
            return True
        limit = 3

    else:
        return False

    used = get_daily_scan_count(user_id, scan_type)
    return used < limit

def save_scan(
    user_id, scan_type, input_text,
    result, risk_score, details=None
):
    with get_db() as conn:
        conn.execute("""
            INSERT INTO scan_history
            (user_id, scan_type, input_text, result,
             risk_score, details, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            user_id,
            scan_type,
            input_text,
            result,
            int(risk_score),
            json.dumps(details or {}, ensure_ascii=False),
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ))


# =============== STATISTICS ===============

def get_statistics(user_id):
    with get_db() as conn:
        row = conn.execute("""
            SELECT
                COUNT(*) AS total_scans,
                SUM(CASE WHEN scan_type = 'message'
                    THEN 1 ELSE 0 END) AS message_scans,
                SUM(CASE WHEN scan_type = 'image'
                    THEN 1 ELSE 0 END) AS image_scans,
                SUM(CASE WHEN scan_type = 'message'
                    AND risk_score >= 60
                    THEN 1 ELSE 0 END) AS high_risk_alerts
            FROM scan_history
            WHERE user_id = ?
        """, (user_id,)).fetchone()

    return {
        "total_scans": row["total_scans"] or 0,
        "message_scans": row["message_scans"] or 0,
        "image_scans": row["image_scans"] or 0,
        "high_risk_alerts": row["high_risk_alerts"] or 0
    }


# =============== IMAGE DETECTOR ===============

def get_image_classifier():
    global image_classifier

    if image_classifier is None:
        from transformers import pipeline
        image_classifier = pipeline(
            "image-classification",
            model="umm-maybe/AI-image-detector"
        )

    return image_classifier


def allowed_file(filename):
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower()
        in ALLOWED_EXTENSIONS
    )


# =============== DASHBOARD ===============
# =============== PUBLIC HOME PAGE ===============

@app.route("/home")
def home():
    return render_template("home.html")

@app.route("/", methods=["GET", "POST"])
@login_required
def index():
    stats = get_statistics(session["user_id"])

    result = None
    score = None
    details = []
    image_label = None
    image_confidence = None
    image_filename = None
    scan_type = None

    
    if request.method == "POST":
        action = request.form.get("action", "message")

        if action in ("message", "image"):
            if not can_scan(session["user_id"], action):
                flash(
                    "Daily scan limit reached. Please upgrade your plan.",
                    "error"
                )
                return redirect(url_for("subscription"))

        if action == "message":
            message = request.form.get("message", "").strip()

            if not message:
                flash("Please enter a message.", "error")
            else:
                score, result, details = scan_message(message)
                scan_type = "message"

                save_scan(
                    session["user_id"],
                    "message",
                    message,
                    result,
                    score,
                    {"warning_signs": details}
                )
                stats = get_statistics(session["user_id"])

        elif action == "image":
            image = request.files.get("image")

            if not image or not image.filename:
                flash("Please choose an image.", "error")
            elif not allowed_file(image.filename):
                flash(
                    "Use PNG, JPG, JPEG, WEBP or BMP.",
                    "error"
                )
            else:
                image_path = None

                try:
                    from PIL import Image

                    safe_name = secure_filename(image.filename)
                    timestamp = datetime.now().strftime(
                        "%Y%m%d%H%M%S%f"
                    )
                    image_filename = f"{timestamp}_{safe_name}"
                    image_path = os.path.join(
                        UPLOAD_FOLDER, image_filename
                    )
                    image.save(image_path)

                    with Image.open(image_path) as img:
                        img.verify()

                    predictions = get_image_classifier()(image_path)

                    if not predictions:
                        raise RuntimeError(
                            "No prediction returned."
                        )

                    top = max(
                        predictions,
                        key=lambda item: item["score"]
                    )
                    image_label = str(top["label"])
                    image_confidence = round(
                        float(top["score"]) * 100, 2
                    )

                    label = image_label.lower()
                    is_ai = (
                        "artificial" in label
                        or "fake" in label
                        or "ai" in label
                        or "generated" in label
                    )

                    result = (
                        "Likely AI-Generated"
                        if is_ai else "Likely Real"
                    )
                    score = (
                        round(image_confidence) if is_ai else 0
                    )
                    scan_type = "image"

                    save_scan(
                        session["user_id"],
                        "image",
                        safe_name,
                        result,
                        score,
                        {
                            "model_label": image_label,
                            "confidence_percent": image_confidence
                        }
                    )
                    stats = get_statistics(session["user_id"])

                except Exception as exc:
                    flash(f"Image scan failed: {exc}", "error")

                    if image_path and os.path.exists(image_path):
                        try:
                            os.remove(image_path)
                        except OSError:
                            pass

                    image_filename = None

    return render_template(
        "index.html",
        stats=stats,
        result=result,
        score=score,
        details=details,
        image_label=image_label,
        image_confidence=image_confidence,
        image_filename=image_filename,
        scan_type=scan_type,
        username=session.get("username")
    )


# =============== REGISTER ===============

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not username or not email or not password:
            flash(
                "Enter username, email and password.",
                "error"
            )
            return render_template("register.html")

        if len(password) < 6:
            flash(
                "Password must be at least 6 characters.",
                "error"
            )
            return render_template("register.html")

        hashed_password = generate_password_hash(password)

        try:
            with get_db() as conn:
                columns = {
                    row["name"]
                    for row in conn.execute(
                        "PRAGMA table_info(users)"
                    )
                }

                # Check existing username.
                existing_username = conn.execute(
                    "SELECT id FROM users WHERE LOWER(username) = LOWER(?)",
                    (username,)
                ).fetchone()

                if existing_username:
                    flash(
                        "Username already exists. Please login "
                        "or choose another username.",
                        "error"
                    )
                    return render_template("register.html")

                # Check existing email when email column exists.
                if "email" in columns:
                    existing_email = conn.execute(
                        """SELECT id FROM users
                           WHERE LOWER(email) = LOWER(?)""",
                        (email,)
                    ).fetchone()

                    if existing_email:
                        flash(
                            "Email already exists. Please login.",
                            "error"
                        )
                        return render_template("register.html")

                # Build insert based on current database columns.
                insert_columns = ["username"]
                values = [username]

                if "email" in columns:
                    insert_columns.append("email")
                    values.append(email)

                if "password" in columns:
                    insert_columns.append("password")
                    values.append(hashed_password)

                if "password_hash" in columns:
                    insert_columns.append("password_hash")
                    values.append(hashed_password)

                placeholders = ", ".join(["?"] * len(values))
                column_sql = ", ".join(insert_columns)

                conn.execute(
                    f"INSERT INTO users ({column_sql}) "
                    f"VALUES ({placeholders})",
                    values
                )

            flash(
                "Registration successful. Please login.",
                "success"
            )
            return redirect(url_for("login"))

        except sqlite3.IntegrityError:
            flash(
                "Username or email already exists. Please login.",
                "error"
            )

    return render_template("register.html")


# =============== LOGIN ===============

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        login_value = request.form.get("username", "").strip()
        entered_password = request.form.get("password", "")

        if not login_value or not entered_password:
            flash(
                "Enter username/email and password.",
                "error"
            )
            return render_template("login.html")

        with get_db() as conn:
            columns = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(users)")
            }

            if "email" in columns:
                user = conn.execute("""
                    SELECT * FROM users
                    WHERE LOWER(username) = LOWER(?)
                       OR LOWER(email) = LOWER(?)
                    ORDER BY id DESC
                    LIMIT 1
                """, (login_value, login_value)).fetchone()
            else:
                user = conn.execute("""
                    SELECT * FROM users
                    WHERE LOWER(username) = LOWER(?)
                    ORDER BY id DESC
                    LIMIT 1
                """, (login_value,)).fetchone()

            if user is None:
                flash(
                    "Account not found. Please register.",
                    "error"
                )
                return render_template("login.html")

            user_columns = user.keys()
            password_column = get_password_column(user_columns)

            # If both password fields exist, try both.
            stored_passwords = []

            if "password" in user_columns and user["password"]:
                stored_passwords.append(user["password"])

            if (
                "password_hash" in user_columns
                and user["password_hash"]
            ):
                stored_passwords.append(user["password_hash"])

            if not stored_passwords:
                flash(
                    "Password not found for this account. "
                    "Please register a new account.",
                    "error"
                )
                return render_template("login.html")

            password_ok = False
            needs_upgrade = False

            for stored in stored_passwords:
                valid, upgrade = verify_password(
                    stored, entered_password
                )
                if valid:
                    password_ok = True
                    needs_upgrade = upgrade
                    break

            if password_ok and needs_upgrade:
                hashed = generate_password_hash(entered_password)

                if "password" in user_columns:
                    conn.execute(
                        "UPDATE users SET password = ? WHERE id = ?",
                        (hashed, user["id"])
                    )

                if "password_hash" in user_columns:
                    conn.execute(
                        "UPDATE users SET password_hash = ? WHERE id = ?",
                        (hashed, user["id"])
                    )

        if password_ok:
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            return redirect(url_for("index"))

        flash(
            "Incorrect password. Please try again.",
            "error"
        )

    return render_template("login.html")


# =============== SUBSCRIPTION PAGE ===============

@app.route("/subscription")
@login_required
def subscription():
    with get_db() as conn:
        user = conn.execute("""
            SELECT message_plan, image_plan
            FROM users
            WHERE id = ?
        """, (session["user_id"],)).fetchone()

    message_plan = user["message_plan"] if user else "free"
    image_plan = user["image_plan"] if user else "free"

    message_used = get_daily_scan_count(
        session["user_id"], "message"
    )
    image_used = get_daily_scan_count(
        session["user_id"], "image"
    )

    return render_template(
        "subscription.html",
        message_plan=message_plan,
        image_plan=image_plan,
        message_used=message_used,
        image_used=image_used
    )



@app.route("/upgrade/message", methods=["POST"])
@login_required
def upgrade_message():
    session["pending_demo_plan"] = "message"
    return redirect(url_for("demo_payment"))


@app.route("/upgrade/image", methods=["POST"])
@login_required
def upgrade_image():
    session["pending_demo_plan"] = "image"
    return redirect(url_for("demo_payment"))


# =============== DEMO PAYMENT PAGE ===============

@app.route("/demo-payment")
@login_required
def demo_payment():
    plan = session.get("pending_demo_plan")

    if plan not in ("message", "image"):
        flash("Please select a subscription plan first.", "error")
        return redirect(url_for("subscription"))

    if plan == "message":
        plan_name = "Message Premium"
        amount = 10
    else:
        plan_name = "Image Premium"
        amount = 20

    return render_template(
        "demo_payment.html",
        plan_name=plan_name,
        amount=amount
    )


@app.route("/demo-payment/process", methods=["POST"])
@login_required
def process_demo_payment():
    plan = session.get("pending_demo_plan")
    payment_result = request.form.get("payment_result")

    if plan not in ("message", "image"):
        flash("Please select a subscription plan first.", "error")
        return redirect(url_for("subscription"))

    if payment_result == "success":
        with get_db() as conn:
            if plan == "message":
                conn.execute("""
                    UPDATE users
                    SET message_plan = 'premium'
                    WHERE id = ?
                """, (session["user_id"],))
            else:
                conn.execute("""
                    UPDATE users
                    SET image_plan = 'premium'
                    WHERE id = ?
                """, (session["user_id"],))

        flash("Demo payment successful! Premium activated.", "success")

    elif payment_result == "failed":
        flash("Demo payment failed. Premium was not activated.", "error")

    else:
        flash("Invalid demo payment result.", "error")

    session.pop("pending_demo_plan", None)
    return redirect(url_for("subscription"))

# =============== LOGOUT ===============

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# =============== HISTORY ===============

@app.route("/history")
@login_required
def history():
    with get_db() as conn:
        scans = conn.execute("""
            SELECT * FROM scan_history
            WHERE user_id = ?
            ORDER BY id DESC
        """, (session["user_id"],)).fetchall()

    return render_template("history.html", scans=scans)


@app.route("/history/clear", methods=["POST"])
@login_required
def clear_history():
    with get_db() as conn:
        conn.execute(
            "DELETE FROM scan_history WHERE user_id = ?",
            (session["user_id"],)
        )

    flash("Scan history cleared.", "success")
    return redirect(url_for("history"))
    # =============== RUN APP ===============
init_db()

if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000, debug=True)