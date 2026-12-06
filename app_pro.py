import cv2
import os
import json
import sqlite3
import ipaddress
import re
import phonenumbers
import secrets
import hashlib
import smtplib
import ssl
from email.message import EmailMessage
from phonenumbers import geocoder, carrier, number_type
from urllib.parse import urlsplit
from urllib.parse import parse_qs
from contextlib import contextmanager
from datetime import datetime, timedelta
from functools import wraps
from pypdf import PdfReader

from flask import (
    Flask, render_template, request,
    redirect, url_for, session, flash
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from authlib.integrations.flask_client import OAuth

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024
app.config["SECRET_KEY"] = os.environ.get("SCAMSHIELD_SECRET")

if not app.config["SECRET_KEY"]:
    raise RuntimeError("SCAMSHIELD_SECRET environment variable is missing!")
oauth = OAuth(app)
google = oauth.register(
    name="google",
    client_id=os.environ.get("GOOGLE_CLIENT_ID"),
    client_secret=os.environ.get("GOOGLE_CLIENT_SECRET"),
    server_metadata_url=(
        "https://accounts.google.com/.well-known/openid-configuration"
    ),
    client_kwargs={
        "scope": "openid email profile"
    }
)

microsoft = oauth.register(
    name="microsoft",
    client_id=os.environ.get("MICROSOFT_CLIENT_ID"),
    client_secret=os.environ.get("MICROSOFT_CLIENT_SECRET"),
    server_metadata_url=(
        "https://login.microsoftonline.com/common/v2.0/"
        ".well-known/openid-configuration"
    ),
    client_kwargs={
        "scope": "openid email profile"
    }
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE_PATH = os.path.join(BASE_DIR, "scamshield_pro.db")
UPLOAD_FOLDER = os.path.join(BASE_DIR, "static", "uploads")

ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "webp", "bmp"}
def allowed_pdf_file(filename):
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() == "pdf"
    )
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

image_classifier = None


# =============== DATABASE ===============

@contextmanager
def get_db():
    """Open a separate SQLite database and always close the connection."""
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def get_table_columns(conn, table_name):
    # Only fixed internal table names are passed here.
    allowed_tables = {"users", "scan_history"}
    if table_name not in allowed_tables:
        raise ValueError("Invalid table name")
    rows = conn.execute(f"PRAGMA table_info({table_name})").fetchall()
    return {row["name"] for row in rows}


def init_db():
    """Create the Pro project's own tables without touching the original DB."""
    with get_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                email TEXT,
                password TEXT,
                password_hash TEXT,
                subscription_plan TEXT DEFAULT 'free',
                message_plan TEXT NOT NULL DEFAULT 'free',
                image_plan TEXT NOT NULL DEFAULT 'free',
                role TEXT NOT NULL DEFAULT 'user'
            )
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
        # PASSWORD RESET TOKENS
        conn.execute("""
            CREATE TABLE IF NOT EXISTS password_reset_tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                expires_at TEXT NOT NULL,
                used INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
        """)
        user_columns = get_table_columns(conn, "users")
        user_definitions = {
            "username": "TEXT",
            "email": "TEXT",
            "password": "TEXT",
            "password_hash": "TEXT",
            "subscription_plan": "TEXT DEFAULT 'free'",
            "message_plan": "TEXT NOT NULL DEFAULT 'free'",
            "image_plan": "TEXT NOT NULL DEFAULT 'free'",
            "role": "TEXT NOT NULL DEFAULT 'user'",
            "email_plan": "TEXT NOT NULL DEFAULT 'free'",
            "message_expires_at": "TEXT",
            "image_expires_at": "TEXT",
            "url_plan": "TEXT NOT NULL DEFAULT 'free'",
            "email_expires_at": "TEXT",
            "qr_plan": "TEXT NOT NULL DEFAULT 'free'",
            "phone_plan": "TEXT NOT NULL DEFAULT 'free'",
            "pdf_plan": "TEXT NOT NULL DEFAULT 'free'",
            "otp_plan": "TEXT NOT NULL DEFAULT 'free'",
            "all_access_expires_at": "TEXT",
            "url_expires_at": "TEXT",
            "qr_expires_at": "TEXT",
            "phone_expires_at": "TEXT",
            "pdf_expires_at": "TEXT",
            "otp_expires_at": "TEXT",
        }
        
        for column, definition in user_definitions.items():
            if column not in user_columns:
                conn.execute(
                    f"ALTER TABLE users ADD COLUMN {column} {definition}"
                )

        history_columns = get_table_columns(conn, "scan_history")
        history_definitions = {
            "user_id": "INTEGER",
            "scan_type": "TEXT",
            "input_text": "TEXT",
            "result": "TEXT",
            "risk_score": "INTEGER DEFAULT 0",
            "details": "TEXT",
            "created_at": "TEXT",
        }
        for column, definition in history_definitions.items():
            if column not in history_columns:
                conn.execute(
                    f"ALTER TABLE scan_history ADD COLUMN {column} {definition}"
                )

        # Keep compatibility with earlier password-column versions.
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
        # GOOGLE AND MICROSOFT OAUTH ACCOUNTS
        conn.execute("""
            CREATE TABLE IF NOT EXISTS oauth_accounts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                provider TEXT NOT NULL,
                provider_user_id TEXT NOT NULL,
                email TEXT,
                created_at TEXT NOT NULL,
                UNIQUE(provider, provider_user_id),
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
        """)

# =============== LOGIN REQUIRED ===============

def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            flash("Please login first.", "error")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapper

def admin_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            flash("Please login first.", "error")
            return redirect(url_for("login"))

        with get_db() as conn:
            user = conn.execute(
                "SELECT role FROM users WHERE id = ?",
                (session["user_id"],)
            ).fetchone()

        if not user or user["role"] != "admin":
            flash("Admin access only.", "error")
            return redirect(url_for("index"))

        if not session.get("admin_password_verified"):
            return redirect(url_for("admin_password"))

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

# =============== PASSWORD RESET EMAIL ===============

def send_password_reset_email(to_email, reset_url):

    sender_email = os.environ.get("SCAMSHIELD_EMAIL_ADDRESS")
    app_password = os.environ.get("SCAMSHIELD_EMAIL_APP_PASSWORD")

    if not sender_email or not app_password:
        raise RuntimeError("Email configuration is missing.")

    message = EmailMessage()
    message["Subject"] = "AI ScamShield - Password Reset"
    message["From"] = sender_email
    message["To"] = to_email

    message.set_content(f"""
Hello,

We received a request to reset your AI ScamShield password.

Click the link below to create a new password:

{reset_url}

This link is valid for 30 minutes and can only be used once.

If you did not request this reset, please ignore this email.

AI ScamShield Security Team
""")

    context = ssl.create_default_context()

    with smtplib.SMTP_SSL(
        "smtp.gmail.com",
        465,
        context=context
    ) as server:

        server.login(sender_email, app_password)
        server.send_message(message)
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
        result = "Safe"

    return score, result, found
# =============== PDF SCAM ANALYZER ===============

def analyze_pdf(pdf_file):

    try:
        reader = PdfReader(pdf_file, strict=False)

        if reader.is_encrypted:
            return 0, "Unable to Analyze", [
                "Password-protected PDF cannot be analyzed."
            ]

        if len(reader.pages) > 30:
            return 0, "Unable to Analyze", [
                "PDF exceeds the maximum limit of 30 pages."
            ]

        extracted_text = ""

        for page in reader.pages:
            extracted_text += page.extract_text() or ""

            if len(extracted_text) > 50000:
                extracted_text = extracted_text[:50000]
                break

        if not extracted_text.strip():
            return 0, "Unable to Analyze", [
                "No readable text found in this PDF.",
                "Scanned image-based PDFs may require OCR."
            ]

        # Scam keyword analysis
        score, result, found = scan_message(extracted_text)

        details = [
            f"Extracted text length: {len(extracted_text)} characters.",
            f"Pages analyzed: {len(reader.pages)}",
            f"Suspicious words detected: {len(found)}"
        ]

        if found:
            details.extend([
                f"Suspicious keyword: {word}"
                for word in found
            ])
        else:
            details.append("No known suspicious keywords detected.")

        # URL detection
        import re

        urls = re.findall(
            r'https?://[^\s<>"\']+',
            extracted_text,
            re.IGNORECASE
        )

        urls = list(set(urls))

        details.append(f"URLs detected: {len(urls)}")

        if urls:

            details.append("URLs found in PDF:")

            for url in urls[:10]:

                details.append(f"URL: {url}")

                suspicious_url_words = [
                    "login",
                    "verify",
                    "secure",
                    "update",
                    "free",
                    "claim",
                    "reward"
                ]

                if any(word in url.lower() for word in suspicious_url_words):

                    details.append(
                        f"Warning: URL contains suspicious terms: {url}"
                    )

                    score = min(100, score + 15)

        else:
            details.append("No HTTP or HTTPS URLs detected.")

        # Final risk result
        if score >= 60:
            result = "High Risk"
        elif score >= 25:
            result = "Suspicious"
        else:
            result = "Safe"

        details.append(
            "URL detection checks visible HTTP/HTTPS links only. "
            "It does not verify website reputation or guarantee safety."
        )

        details.append(
            "This analysis is not a guarantee of PDF safety."
        )

        return score, result, details

    except Exception as e:
        print("PDF Analysis Error:", str(e))

        return 0, "Unable to Analyze", [
            "PDF could not be read. Please upload a valid PDF."
        ]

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
    plan_columns = {
        "message": ("message_plan", "message_expires_at", 5),
        "image": ("image_plan", "image_expires_at", 3),
        "email": ("email_plan", "email_expires_at", 5),
        "url": ("url_plan", "url_expires_at", 5),
        "qr": ("qr_plan", "qr_expires_at", 5),
        "phone": ("phone_plan", "phone_expires_at", 5),
        "pdf": ("pdf_plan", "pdf_expires_at", 5),
        "otp": ("otp_plan", "otp_expires_at", 5)
    }

    if scan_type not in plan_columns:
        return False

    plan_col, expiry_col, limit = plan_columns[scan_type]

    with get_db() as conn:
        user = conn.execute("""
            SELECT subscription_plan, all_access_expires_at,
                   message_plan, image_plan, email_plan,
                   url_plan, qr_plan, phone_plan, pdf_plan, otp_plan,
                   message_expires_at, image_expires_at,
                   email_expires_at, url_expires_at,
                   qr_expires_at, phone_expires_at,
                   pdf_expires_at, otp_expires_at
            FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()

    if not user:
        return False

    now = datetime.now()

    # Check All Access subscription
    if user["subscription_plan"] == "all_access":
        expiry = user["all_access_expires_at"]

        if expiry:
            if datetime.fromisoformat(expiry) > now:
                return True

    # Check individual feature subscription
    if user[plan_col] == "premium":
        expiry = user[expiry_col]

        if not expiry:
            return True

        if datetime.fromisoformat(expiry) > now:
            return True

    # Free plan daily limit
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

                SUM(CASE WHEN scan_type = 'message' THEN 1 ELSE 0 END) AS message_scans,
                SUM(CASE WHEN scan_type = 'image' THEN 1 ELSE 0 END) AS image_scans,
                SUM(CASE WHEN scan_type = 'url' THEN 1 ELSE 0 END) AS url_scans,
                SUM(CASE WHEN scan_type = 'email' THEN 1 ELSE 0 END) AS email_scans,
                SUM(CASE WHEN scan_type = 'qr' THEN 1 ELSE 0 END) AS qr_scans,
                SUM(CASE WHEN scan_type = 'phone' THEN 1 ELSE 0 END) AS phone_scans,
                SUM(CASE WHEN scan_type = 'pdf' THEN 1 ELSE 0 END) AS pdf_scans,
                SUM(CASE WHEN scan_type = 'otp' THEN 1 ELSE 0 END) AS otp_scans,

                SUM(CASE
                    WHEN scan_type = 'message' AND risk_score >= 60
                    THEN 1 ELSE 0
                END) AS high_risk_alerts

            FROM scan_history
            WHERE user_id = ?
        """, (user_id,)).fetchone()

    return {
        "total_scans": row["total_scans"] or 0,
        "message_scans": row["message_scans"] or 0,
        "image_scans": row["image_scans"] or 0,
        "url_scans": row["url_scans"] or 0,
        "email_scans": row["email_scans"] or 0,
        "qr_scans": row["qr_scans"] or 0,
        "phone_scans": row["phone_scans"] or 0,
        "pdf_scans": row["pdf_scans"] or 0,
        "otp_scans": row["otp_scans"] or 0,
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
# =============== URL SCAM DETECTOR ===============

def scan_url(url):
    risk_score = 0
    warning_signs = []

    url = url.strip()

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname

        if not hostname:
            return 0, "Invalid URL", ["URL is not valid."]

        hostname = hostname.lower()

        # Check HTTPS
        if parsed.scheme == "http":
            risk_score += 15
            warning_signs.append("Website does not use HTTPS.")

        # Check IP address
        try:
            ipaddress.ip_address(hostname)
            risk_score += 30
            warning_signs.append(
                "URL uses an IP address instead of a domain name."
            )
        except ValueError:
            pass

        # Suspicious URL keywords
        suspicious_words = [
            "login", "verify", "update", "bank",
            "password", "secure", "account",
            "free", "winner", "claim", "urgent"
        ]

        found_words = [
            word for word in suspicious_words
            if word in url.lower()
        ]

        if found_words:
            risk_score += min(len(found_words) * 10, 30)
            warning_signs.append(
                "Suspicious keywords found: "
                + ", ".join(found_words)
            )

        # URL shorteners
        shorteners = [
            "bit.ly", "tinyurl.com", "t.co",
            "is.gd", "cutt.ly", "shorturl.at"
        ]

        if hostname in shorteners:
            risk_score += 25
            warning_signs.append(
                "URL uses a shortened link."
            )

        # Punycode domain
        if "xn--" in hostname:
            risk_score += 25
            warning_signs.append(
                "Domain contains encoded characters."
            )

        # @ symbol in URL
        if "@" in parsed.netloc:
            risk_score += 25
            warning_signs.append(
                "URL contains an unusual @ symbol."
            )

        risk_score = min(risk_score, 100)

        if risk_score >= 60:
            result = "High Risk - Suspicious URL"
        elif risk_score >= 30:
            result = "Medium Risk - Be Careful"
        else:
            result = "Low Risk - No Major Warning Signs"

        if not warning_signs:
            warning_signs.append(
                "No major suspicious patterns detected."
            )

        return risk_score, result, warning_signs

    except Exception:
        return 0, "Invalid URL", ["Unable to analyze this URL."]

@app.route("/url-scanner", methods=["GET", "POST"])
@login_required
def url_scanner():
    result = None
    score = None
    details = []
    scanned_url = ""

    if request.method == "POST":

        # Check URL Scanner Subscription / Daily Limit
        if not can_scan(session["user_id"], "url"):
            flash(
                "Daily URL scan limit reached. Please upgrade your plan.",
                "error"
            )
            return redirect(url_for("subscription"))

        scanned_url = request.form.get("url", "").strip()

        if not scanned_url:
            flash("Please enter a URL.", "error")

        elif len(scanned_url) > 2048:
            flash("URL is too long.", "error")

        else:
            score, result, details = scan_url(scanned_url)

            # Save URL Scan History
            save_scan(
                session["user_id"],
                "url",
                scanned_url,
                result,
                score,
                {"warning_signs": details}
            )

    return render_template(
        "url_scanner.html",
        result=result,
        score=score,
        details=details,
        scanned_url=scanned_url
    )

# =============== QR CODE SCANNER ===============

@app.route("/qr-scanner", methods=["GET", "POST"])
@login_required
def qr_scanner():

    result = None
    score = None
    details = []
    qr_data = ""

    upi_info = None
    phone_info = None

    if request.method == "POST":
        if not can_scan(session["user_id"], "qr"):
          flash("Daily QR scan limit reached. Please upgrade your plan.", "error")
          return redirect(url_for("subscription"))

        qr_image = request.files.get("qr_image")

        if not qr_image or not qr_image.filename:
            flash("Please upload a QR Code image.", "error")

        elif not allowed_file(qr_image.filename):
            flash("Use PNG, JPG, JPEG, WEBP or BMP.", "error")

        else:
            try:
                import numpy as np
                from PIL import Image

                image = Image.open(qr_image.stream)
                image.verify()

                qr_image.stream.seek(0)
                image_bytes = qr_image.read()

                image_array = np.frombuffer(
                    image_bytes,
                    dtype=np.uint8
                )

                decoded_image = cv2.imdecode(
                    image_array,
                    cv2.IMREAD_COLOR
                )

                if decoded_image is None:
                    flash("Invalid QR image.", "error")

                else:
                    detector = cv2.QRCodeDetector()

                    qr_data, points, _ = detector.detectAndDecode(
                        decoded_image
                    )

                    qr_data = qr_data.strip()

                    if not qr_data:
                        flash("No readable QR Code detected.", "error")

                    else:

                        # UPI PAYMENT QR DETECTION
                        upi_info = analyze_upi_qr(qr_data)
                        phone_info = analyze_phone_qr(qr_data)

                        if upi_info:

                            result = upi_info["result"]
                            score = upi_info["score"]
                            details = upi_info["details"]

                            details.append(
                                "Verify receiver details independently before making any payment."
                             )
                        elif phone_info:

                            result = phone_info["result"]
                            score = phone_info["score"]
                            details = phone_info["details"]

                        else:

                            # WEBSITE URL DETECTION
                            urls = re.findall(
                                r'https?://[^\s<>"\']+|www\.[^\s<>"\']+',
                                qr_data,
                                flags=re.IGNORECASE
                            )

                            urls = [
                                u.rstrip(".,;:!?)")
                                for u in urls
                            ]

                            if urls:

                                analyses = [
                                    scan_url(u) for u in urls
                                ]

                                best = max(
                                    analyses,
                                    key=lambda item: item[0]
                                )

                                score, _, _ = best

                                details = [
                                    f"Detected URL: {u}"
                                    for u in urls
                                ]

                                for url_score, _, warnings in analyses:
                                    details.extend(warnings)

                                details = list(dict.fromkeys(details))

                                if score >= 60:
                                    result = "High Risk - Suspicious QR Code"
                                elif score >= 30:
                                    result = "Suspicious QR Code"
                                else:
                                    result = "Low Risk - No Major Warning Signs"

                            else:

                                score = 0
                                result = "Text Only - No URL Detected"

                                details = [
                                    "QR Code successfully decoded.",
                                    "No web URL or UPI payment request was detected.",
                                    "Other QR content has not been independently verified."
                                ]

                        save_scan(
                            session["user_id"],
                            "qr",
                            qr_data[:2000],
                            result,
                            score,
                            {
                                "warning_signs": details
                            }
                        )

            except Exception as e:
                print("QR Scanner Error:", str(e))

                flash(
                    "QR scanning failed. Please upload a valid QR image.",
                    "error"
                )

    return render_template(
        "qr_scanner.html",
        result=result,
        score=score,
        details=details,
        qr_data=qr_data,
        upi_info=upi_info,
        phone_info=phone_info
    )
def analyze_phone_qr(qr_data):

    phone = ""

    if qr_data.lower().startswith("tel:"):
        phone = urlsplit(qr_data).path.strip()

    else:
        return None

    phone = phone.split("?")[0].strip()

    if not re.fullmatch(r"\+?[0-9]{7,15}", phone):
        return {
            "phone": phone,
            "country": "Unknown",
            "result": "Invalid Phone Number Format",
            "score": 40,
            "details": ["Phone number format is invalid."]
        }

    if phone.startswith("+91"):
        country = "India"
    elif phone.startswith("+1"):
        country = "USA / Canada"
    elif phone.startswith("+"):
        country = "International - Country Not Identified"
    else:
        country = "Country Code Not Provided"

    return {
        "phone": phone,
        "country": country,
        "result": "Phone Number QR Detected",
        "score": 0,
        "details": [
            "Phone number successfully extracted.",
            f"Country information: {country}",
            "Number ownership and trustworthiness have not been verified."
        ]
    }

# =============== PHONE RISK CHECKER ===============

@app.route("/phone-risk-checker", methods=["GET", "POST"])
@login_required
def phone_risk_checker():

    result = None
    details = []
    phone_number = ""
    country = ""
    number_type_name = ""
    carrier_name = ""

    if request.method == "POST":

        # Check Phone Scanner Subscription / Daily Limit
        if not can_scan(session["user_id"], "phone"):
            flash(
                "Daily Phone check limit reached. Please upgrade your plan.",
                "error"
            )
            return redirect(url_for("subscription"))

        phone_number = request.form.get("phone_number", "").strip()

        try:
            parsed_number = phonenumbers.parse(
                phone_number,
                "IN"
            )

            if not phonenumbers.is_possible_number(parsed_number):
                result = "Invalid Phone Number"
                details.append(
                    "The phone number length or format is invalid."
                )

            elif not phonenumbers.is_valid_number(parsed_number):
                result = "Invalid Phone Number"
                details.append(
                    "This number is not valid according to numbering rules."
                )

            else:
                country = geocoder.description_for_number(
                    parsed_number,
                    "en"
                )

                number_type_name = str(
                    number_type(parsed_number)
                )

                carrier_name = carrier.name_for_number(
                    parsed_number,
                    "en"
                )

                result = "Valid Phone Number Format"

                details = [
                    "Phone number format is valid.",
                    f"Country / Region: {country or 'Not available'}",
                    f"Number type: {number_type_name}",
                    f"Carrier information: {carrier_name or 'Not available'}",
                    "Spam reputation and number ownership have not been verified."
                ]

        except phonenumbers.NumberParseException:
            result = "Invalid Phone Number"
            details.append(
                "Enter a valid phone number with country code."
            )

        # Save Phone Scan History
        if result is not None:
            save_scan(
                session["user_id"],
                "phone",
                phone_number,
                result,
                0,
                {"details": details}
            )

    return render_template(
        "phone_scanner.html",
        result=result,
        details=details,
        phone_number=phone_number,
        country=country,
        number_type_name=number_type_name,
        carrier_name=carrier_name
    )

    
# =============== PDF SCAM SCANNER ===============

@app.route("/pdf-scanner", methods=["GET", "POST"])
@login_required
def pdf_scanner():

    result = None
    score = None
    details = []
    pdf_filename = ""

    if request.method == "POST":

        # Check PDF Scanner Subscription / Daily Limit
        if not can_scan(session["user_id"], "pdf"):
            flash(
                "Daily PDF scan limit reached. Please upgrade your plan.",
                "error"
            )
            return redirect(url_for("subscription"))

        pdf_file = request.files.get("pdf_file")

        if not pdf_file or not pdf_file.filename:
            flash("Please upload a PDF file.", "error")

        elif not allowed_pdf_file(pdf_file.filename):
            flash("Only PDF files are allowed.", "error")

        else:
            pdf_filename = pdf_file.filename

            pdf_file.stream.seek(0)

            score, result, details = analyze_pdf(
                pdf_file.stream
            )

            if result != "Unable to Analyze":
                save_scan(
                    session["user_id"],
                    "pdf",
                    pdf_filename,
                    result,
                    score,
                    {"warning_signs": details}
                )

    return render_template(
        "pdf_scanner.html",
        result=result,
        score=score,
        details=details,
        pdf_filename=pdf_filename
    )

# =============== MESSAGE SCANNER ===============

@app.route("/message-scanner", methods=["GET", "POST"])
@login_required
def message_scanner():

    result = None
    score = None
    details = []
    scanned_message = ""

    if request.method == "POST":

        if not can_scan(session["user_id"], "message"):
            flash(
                "Daily scan limit reached. Please upgrade your plan.",
                "error"
            )
            return redirect(url_for("subscription"))

        scanned_message = request.form.get("message", "").strip()

        if not scanned_message:
            flash("Please enter a message.", "error")

        else:
            score, result, details = scan_message(scanned_message)

            save_scan(
                session["user_id"],
                "message",
                scanned_message,
                result,
                score,
                {"warning_signs": details}
            )

    return render_template(
        "message_scanner.html",
        result=result,
        score=score,
        details=details,
        scanned_message=scanned_message
    )
# =============== EMAIL SCAM ANALYZER ===============

def scan_email(email_text):
    text = email_text.lower()

    risk_words = {
        "urgent": 15,
        "verify your account": 20,
        "account suspended": 25,
        "password expired": 20,
        "click here": 15,
        "claim your reward": 20,
        "won a prize": 20,
        "bank account": 10,
        "share otp": 30,
        "send otp": 30,
        "payment failed": 15,
        "unusual activity": 20,
        "update your details": 20,
        "limited time": 10,
        "gift card": 15,
        "confidential": 10
    }

    found = [
        word for word in risk_words
        if word in text
    ]

    score = min(
        100,
        sum(risk_words[word] for word in found)
    )

    if score >= 60:
        result = "High Risk"
    elif score >= 25:
        result = "Suspicious"
    else:
        result = "Low Risk"

    if not found:
        found.append("No major suspicious keywords detected.")

    return score, result, found
def analyze_upi_qr(qr_data):

    details = []
    score = 0

    if not qr_data.lower().startswith("upi://pay?"):
        return None

    parsed = urlsplit(qr_data)
    params = parse_qs(parsed.query)

    upi_id = params.get("pa", [""])[0].strip()
    receiver_name = params.get("pn", [""])[0].strip()
    amount = params.get("am", [""])[0].strip()
    currency = params.get("cu", [""])[0].strip()

    if not upi_id or not re.fullmatch(
        r"[A-Za-z0-9._-]{2,256}@[A-Za-z0-9.-]{2,64}",
        upi_id
    ):
        score += 30
        details.append("Missing or invalid UPI ID format.")
    else:
        details.append(f"UPI ID: {upi_id}")

    if receiver_name:
        details.append(f"Receiver Name: {receiver_name}")
    else:
        details.append("Receiver name is not provided.")

    if amount:
        try:
            value = float(amount)
            if value <= 0:
                raise ValueError
            details.append(f"Payment Amount: ₹{value:.2f}")
        except ValueError:
            score += 25
            details.append("Invalid payment amount.")
    else:
        details.append("No fixed payment amount is specified.")

    if currency:
        details.append(f"Currency: {currency}")
        if currency.upper() != "INR":
            score += 20
            details.append("Unexpected currency for an Indian UPI payment.")
    else:
        details.append("Currency information is missing.")

    score = min(score, 100)

    if score >= 50:
        result = "High Risk - UPI Details Need Review"
    elif score >= 25:
        result = "Suspicious - Verify Payment Details"
    else:
        result = "UPI QR Detected - No Format Warning"

    details.append(
        "UPI format checks cannot verify the real identity or trustworthiness of the receiver."
    )

    return {
        "upi_id": upi_id,
        "receiver_name": receiver_name,
        "amount": amount,
        "currency": currency,
        "score": score,
        "result": result,
        "details": details
    }
# =============== EMAIL SCANNER ROUTE ===============

@app.route("/email-scanner", methods=["GET", "POST"])
@login_required
def email_scanner():

    result = None
    score = None
    details = []
    scanned_email = ""

    if request.method == "POST":

        if not can_scan(session["user_id"], "email"):
            flash(
                "Daily email scan limit reached. Please upgrade your plan.",
                "error"
            )
            return redirect(url_for("subscription"))

        scanned_email = request.form.get(
            "email_text", ""
        ).strip()

        if not scanned_email:
            flash("Please enter email content.", "error")

        elif len(scanned_email) > 20000:
            flash("Email content is too long.", "error")

        else:
            score, result, details = scan_email(scanned_email)

            save_scan(
                session["user_id"],
                "email",
                scanned_email,
                result,
                score,
                {"warning_signs": details}
            )

    return render_template(
        "email_scanner.html",
        result=result,
        score=score,
        details=details,
        scanned_email=scanned_email
    )
# =============== IMAGE SCANNER ===============

@app.route("/image-scanner", methods=["GET", "POST"])
@login_required
def image_scanner():

    result = None
    image_label = None
    image_confidence = None

    if request.method == "POST":

        if not can_scan(session["user_id"], "image"):
            flash(
                "Daily scan limit reached. Please upgrade your plan.",
                "error"
            )
            return redirect(url_for("subscription"))

        image = request.files.get("image")

        if not image or not image.filename:
            flash("Please choose an image.", "error")

        elif not allowed_file(image.filename):
            flash("Use PNG, JPG, JPEG, WEBP or BMP.", "error")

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
                    raise RuntimeError("No prediction returned.")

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

            except Exception as exc:
                flash(f"Image scan failed: {exc}", "error")

                if image_path and os.path.exists(image_path):
                    try:
                        os.remove(image_path)
                    except OSError:
                        pass

    return render_template(
        "image_scanner.html",
        result=result,
        image_label=image_label,
        image_confidence=image_confidence
    )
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
# =============== ADMIN DASHBOARD ===============

@app.route("/admin")
@admin_required
def admin_dashboard():
    with get_db() as conn:
        users = conn.execute("""
            SELECT
                u.id,
                u.username,
                u.email,
                u.role,
                COUNT(
                    CASE WHEN LOWER(s.scan_type) = 'message'
                    THEN 1 END
                ) AS message_scans,
                COUNT(
                    CASE WHEN LOWER(s.scan_type) = 'image'
                    THEN 1 END
                ) AS image_scans
            FROM users u
            LEFT JOIN scan_history s ON s.user_id = u.id
            GROUP BY u.id, u.username, u.email, u.role
            ORDER BY u.id DESC
        """).fetchall()

        total_users = conn.execute(
            "SELECT COUNT(*) AS total FROM users"
        ).fetchone()["total"]

        total_scans = conn.execute(
            "SELECT COUNT(*) AS total FROM scan_history"
        ).fetchone()["total"]
        scan_history = conn.execute("""
            SELECT
                s.id,
                s.user_id,
                u.username,
                s.scan_type,
                s.input_text,
                s.result,
                s.risk_score,
                s.details,
                s.created_at
            FROM scan_history s
            LEFT JOIN users u ON u.id = s.user_id
            ORDER BY s.id DESC
            LIMIT 200
        """).fetchall()

        return render_template(
        "admin_dashboard.html",
        users=users,
        total_users=total_users,
        total_scans=total_scans,
        scan_history=scan_history
    )
    
@app.route("/admin-password", methods=["GET", "POST"])
def admin_password():
    if "user_id" not in session:
        flash("Please login first.", "error")
        return redirect(
            url_for("login", next=url_for("admin_password"))
        )

    if request.method == "POST":
        entered_password = request.form.get("admin_password", "")
        correct_password = os.environ.get("SCAMSHIELD_ADMIN_PASSWORD")

        if not correct_password:
            flash("Admin password is not configured.", "error")
            return redirect(url_for("home"))

        if entered_password and entered_password == correct_password:
            with get_db() as conn:
                user = conn.execute(
                    "SELECT role FROM users WHERE id = ?",
                    (session["user_id"],)
                ).fetchone()

            if not user or user["role"] != "admin":
                flash("Admin access only.", "error")
                return redirect(url_for("index"))

            session["admin_password_verified"] = True
            return redirect(url_for("admin_dashboard"))

        flash("Incorrect admin password.", "error")

    return render_template("admin_password.html")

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
                columns = get_table_columns(conn, "users")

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
# =============== OAUTH USER HELPER ===============

def get_or_create_oauth_user(provider, provider_user_id, email):

    if not email:
        raise ValueError("Email address not available.")

    email = email.strip().lower()

    with get_db() as conn:

        # Check whether this OAuth account already exists.
        existing = conn.execute("""
            SELECT user_id
            FROM oauth_accounts
            WHERE provider = ? AND provider_user_id = ?
        """, (provider, provider_user_id)).fetchone()

        if existing:
            return existing["user_id"]

        # Do not automatically link an existing local account.
        existing_email = conn.execute("""
            SELECT id FROM users
            WHERE LOWER(email) = LOWER(?)
            LIMIT 1
        """, (email,)).fetchone()

        if existing_email:
            raise ValueError(
                "This email already has an account. "
                "Please use your existing login."
            )

        # Generate a username from the email.
        base_username = re.sub(
            r"[^a-zA-Z0-9_]",
            "_",
            email.split("@")[0]
        )[:20] or "user"

        username = base_username
        counter = 1

        while conn.execute(
            "SELECT id FROM users WHERE LOWER(username) = LOWER(?)",
            (username,)
        ).fetchone():
            username = f"{base_username}_{counter}"
            counter += 1

        # Create a normal user account.
        cursor = conn.execute("""
            INSERT INTO users (username, email, role)
            VALUES (?, ?, 'user')
        """, (username, email))

        user_id = cursor.lastrowid

        # Save OAuth provider information.
        conn.execute("""
            INSERT INTO oauth_accounts
            (user_id, provider, provider_user_id, email, created_at)
            VALUES (?, ?, ?, ?, ?)
        """, (
            user_id,
            provider,
            provider_user_id,
            email,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ))

        return user_id
# =============== GOOGLE LOGIN ===============

@app.route("/auth/google")
def google_login():
    if not app.config.get("SECRET_KEY"):
        return redirect(url_for("login"))

    redirect_uri = url_for(
        "google_callback",
        _external=True
    )

    return google.authorize_redirect(redirect_uri)


@app.route("/auth/google/callback")
def google_callback():
    try:
        token = google.authorize_access_token()
        userinfo = token.get("userinfo") or google.userinfo()

        if not userinfo or not userinfo.get("sub"):
            flash("Google authentication failed.", "error")
            return redirect(url_for("login"))

        if userinfo.get("email_verified") is not True:
            flash("Please use a verified Google email.", "error")
            return redirect(url_for("login"))

        user_id = get_or_create_oauth_user(
            "google",
            userinfo["sub"],
            userinfo.get("email")
        )

        session.clear()

        with get_db() as conn:
            user = conn.execute(
                "SELECT id, username FROM users WHERE id = ?",
                (user_id,)
            ).fetchone()

        session["user_id"] = user["id"]
        session["username"] = user["username"]

        return redirect(url_for("index"))

    except Exception as exc:
        print("Google OAuth error:", exc)
        flash("Google login failed. Please try again.", "error")
        return redirect(url_for("login"))

# =============== MICROSOFT LOGIN ===============

@app.route("/auth/microsoft")
def microsoft_login():
    redirect_uri = url_for(
        "microsoft_callback",
        _external=True
    )

    return microsoft.authorize_redirect(redirect_uri)


@app.route("/auth/microsoft/callback")
def microsoft_callback():
    try:
        token = microsoft.authorize_access_token()
        userinfo = token.get("userinfo") or microsoft.userinfo()

        if not userinfo or not userinfo.get("sub"):
            flash("Microsoft authentication failed.", "error")
            return redirect(url_for("login"))

        email = (
            userinfo.get("email")
            or userinfo.get("preferred_username")
        )

        if not email or "@" not in email:
            flash(
                "Microsoft did not provide a valid email address.",
                "error"
            )
            return redirect(url_for("login"))

        user_id = get_or_create_oauth_user(
            "microsoft",
            userinfo["sub"],
            email
        )

        session.clear()

        with get_db() as conn:
            user = conn.execute(
                "SELECT id, username FROM users WHERE id = ?",
                (user_id,)
            ).fetchone()

        session["user_id"] = user["id"]
        session["username"] = user["username"]

        return redirect(url_for("index"))

    except Exception as exc:
        print("Microsoft OAuth error:", exc)
        flash("Microsoft login failed. Please try again.", "error")
        return redirect(url_for("login"))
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
            columns = get_table_columns(conn, "users")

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

            
            if not password_ok:
                flash("Invalid username/email or password.", "error")
                return render_template("login.html")

            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]

            with get_db() as conn:
                account = conn.execute(
                    "SELECT role FROM users WHERE id = ?",
                    (user["id"],)
                ).fetchone()

            if account and account["role"] == "admin":
                return redirect(url_for("admin_dashboard"))

            return redirect(url_for("index"))

    return render_template("login.html")

# =============== FORGOT PASSWORD ===============

@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()

        if not email:
            flash("Please enter your registered email.", "error")
            return render_template("forgot_password.html")

        message = (
            "If an account exists with this email, "
            "a password reset link has been sent."
        )

        user = None

        with get_db() as conn:
            user = conn.execute("""
                SELECT id, email
                FROM users
                WHERE LOWER(email) = LOWER(?)
                LIMIT 1
            """, (email,)).fetchone()

            print("ACCOUNT FOUND:", bool(user))
            print("Forgot password - account found:", bool(user))
            if user:
                token = secrets.token_urlsafe(32)

                token_hash = hashlib.sha256(
                    token.encode("utf-8")
                ).hexdigest()

                expires_at = (
                    datetime.now() + timedelta(minutes=30)
                ).strftime("%Y-%m-%d %H:%M:%S")

                # Invalidate old reset links.
                conn.execute("""
                    UPDATE password_reset_tokens
                    SET used = 1
                    WHERE user_id = ? AND used = 0
                """, (user["id"],))

                # Save the new reset token.
                conn.execute("""
                    INSERT INTO password_reset_tokens
                    (user_id, token_hash, expires_at, used, created_at)
                    VALUES (?, ?, ?, 0, ?)
                """, (
                    user["id"],
                    token_hash,
                    expires_at,
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                ))

        if user:
            reset_url = url_for(
                "reset_password",
                token=token,
                _external=True
            )

            try:
                send_password_reset_email(
                    user["email"],
                    reset_url
                )
            except Exception as exc:
                print("Password reset email error:", exc)

        flash(message, "success")
        return redirect(url_for("login"))

    return render_template("forgot_password.html")


# =============== RESET PASSWORD ===============

@app.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):

    token_hash = hashlib.sha256(
        token.encode("utf-8")
    ).hexdigest()

    if request.method == "POST":

        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if len(password) < 8:
            flash(
                "Password must be at least 8 characters.",
                "error"
            )
            return render_template(
                "reset_password.html",
                token=token
            )

        if password != confirm_password:
            flash("Passwords do not match.", "error")
            return render_template(
                "reset_password.html",
                token=token
            )

        with get_db() as conn:

            reset_record = conn.execute("""
                SELECT user_id, expires_at
                FROM password_reset_tokens
                WHERE token_hash = ? AND used = 0
            """, (token_hash,)).fetchone()

            if not reset_record:
                flash(
                    "This reset link is invalid or already used.",
                    "error"
                )
                return redirect(url_for("forgot_password"))

            expiry_time = datetime.strptime(
                reset_record["expires_at"],
                "%Y-%m-%d %H:%M:%S"
            )

            if datetime.now() > expiry_time:

                conn.execute("""
                    UPDATE password_reset_tokens
                    SET used = 1
                    WHERE token_hash = ?
                """, (token_hash,))

                flash(
                    "This reset link has expired. Request a new link.",
                    "error"
                )
                return redirect(url_for("forgot_password"))

            hashed_password = generate_password_hash(password)

            columns = get_table_columns(conn, "users")

            if "password" in columns:
                conn.execute("""
                    UPDATE users
                    SET password = ?
                    WHERE id = ?
                """, (
                    hashed_password,
                    reset_record["user_id"]
                ))

            if "password_hash" in columns:
                conn.execute("""
                    UPDATE users
                    SET password_hash = ?
                    WHERE id = ?
                """, (
                    hashed_password,
                    reset_record["user_id"]
                ))

            # Mark this reset link as used.
            conn.execute("""
                UPDATE password_reset_tokens
                SET used = 1
                WHERE token_hash = ?
            """, (token_hash,))

        flash(
            "Password reset successful. Please login with your new password.",
            "success"
        )
        return redirect(url_for("login"))

    # Check token before showing the reset form.
    with get_db() as conn:
        reset_record = conn.execute("""
            SELECT expires_at
            FROM password_reset_tokens
            WHERE token_hash = ? AND used = 0
        """, (token_hash,)).fetchone()

    if not reset_record:
        flash("This reset link is invalid or already used.", "error")
        return redirect(url_for("forgot_password"))

    expiry_time = datetime.strptime(
        reset_record["expires_at"],
        "%Y-%m-%d %H:%M:%S"
    )

    if datetime.now() > expiry_time:
        flash("This reset link has expired.", "error")
        return redirect(url_for("forgot_password"))

    return render_template(
        "reset_password.html",
        token=token
    )

# =============== SUBSCRIPTION PAGE ===============

@app.route("/subscription")
@login_required
def subscription():
    feature_names = [
        "message", "image", "url", "email",
        "qr", "phone", "pdf", "otp"
    ]

    with get_db() as conn:
        user = conn.execute("""
            SELECT subscription_plan, all_access_expires_at,
                   message_plan, image_plan, url_plan, email_plan,
                   qr_plan, phone_plan, pdf_plan, otp_plan,
                   message_expires_at, image_expires_at,
                   url_expires_at, email_expires_at,
                   qr_expires_at, phone_expires_at,
                   pdf_expires_at, otp_expires_at
            FROM users
            WHERE id = ?
        """, (session["user_id"],)).fetchone()

    if not user:
        flash("User account not found.", "error")
        return redirect(url_for("index"))

    plans = {
        name: user[f"{name}_plan"]
        for name in feature_names
    }

    usage = {
        name: get_daily_scan_count(session["user_id"], name)
        for name in feature_names
    }

    return render_template(
        "subscription.html",
        message_plan=plans["message"],
        image_plan=plans["image"],
        plans=plans,
        usage=usage,
        message_used=usage["message"],
        image_used=usage["image"],
        subscription_plan=user["subscription_plan"],
        all_access_expires_at=user["all_access_expires_at"]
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

FEATURE_PLANS = {
    "message": ("Message Scanner", "message_plan", "message_expires_at"),
    "image": ("Image Scanner", "image_plan", "image_expires_at"),
    "url": ("URL Scanner", "url_plan", "url_expires_at"),
    "email": ("Email Scanner", "email_plan", "email_expires_at"),
    "qr": ("QR Scanner", "qr_plan", "qr_expires_at"),
    "phone": ("Phone Checker", "phone_plan", "phone_expires_at"),
    "pdf": ("PDF Scanner", "pdf_plan", "pdf_expires_at"),
    "otp": ("OTP Scanner", "otp_plan", "otp_expires_at")
}


@app.route("/upgrade/<plan>", methods=["POST"])
@login_required
def upgrade_plan(plan):
    if plan not in FEATURE_PLANS and plan != "all_access":
        flash("Invalid subscription plan.", "error")
        return redirect(url_for("subscription"))

    session["pending_demo_plan"] = plan
    return redirect(url_for("demo_payment"))




@app.route("/demo-payment")
@login_required
def demo_payment():
    plan = session.get("pending_demo_plan")

    if plan not in FEATURE_PLANS and plan != "all_access":
        flash("Please select a subscription plan first.", "error")
        return redirect(url_for("subscription"))

    if plan == "all_access":
        plan_name = "All Access - 8 Features"
        amount = 699
    else:
        plan_name = FEATURE_PLANS[plan][0]
        amount = 99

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

    if plan not in FEATURE_PLANS and plan != "all_access":
        flash("Please select a subscription plan first.", "error")
        return redirect(url_for("subscription"))

    if payment_result == "success":

        expiry = datetime.fromtimestamp(
            datetime.now().timestamp() + 30 * 24 * 60 * 60
        ).isoformat(timespec="seconds")

        with get_db() as conn:
            if plan == "all_access":
                conn.execute("""
                    UPDATE users
                    SET subscription_plan = 'all_access',
                        all_access_expires_at = ?
                    WHERE id = ?
                """, (expiry, session["user_id"]))

            else:
                _, plan_col, expiry_col = FEATURE_PLANS[plan]

                conn.execute(f"""
                    UPDATE users
                    SET {plan_col} = 'premium',
                        {expiry_col} = ?
                    WHERE id = ?
                """, (expiry, session["user_id"]))

        flash("Demo payment successful! Plan activated for 30 days.", "success")

    elif payment_result == "failed":
        flash("Demo payment failed. Plan was not activated.", "error")

    else:
        flash("Invalid demo payment result.", "error")

    session.pop("pending_demo_plan", None)
    return redirect(url_for("subscription"))



# =============== ADVANCED OTP SCAM DETECTOR ===============

@app.route("/otp-scanner", methods=["GET", "POST"])
@login_required
def otp_scanner():

    result = None
    risk_score = 0
    warning_signs = []
    scam_type = "General OTP Message"
    explanations = []
    safety_advice = ""
    suspicious_links = []
    matched_categories = []

    if request.method == "POST":
        if not can_scan(session["user_id"], "otp"):
            flash(
                "Daily OTP scan limit reached. Please upgrade your plan.",
                "error"
            )
            return redirect(url_for("subscription"))

        message = request.form.get("message", "").strip()
        text = message.lower()

        if message:

            categories = {
                "Banking OTP Scam": [
                    "bank account", "bank otp", "bank verification",
                    "account blocked", "bank details"
                ],

                "Fake Bank Alert": [
                    "account will be blocked", "account blocked today",
                    "suspended account", "debit card blocked",
                    "bank account blocked"
                ],

                "UPI / Payment Fraud": [
                    "upi pin", "payment otp", "upi otp",
                    "transaction otp", "payment verification",
                    "receive money"
                ],

                "Fake KYC Scam": [
                    "kyc update", "kyc verification",
                    "incomplete kyc", "update your kyc",
                    "kyc will expire"
                ],

                "Fake Customer Support": [
                    "customer care", "bank representative",
                    "support executive", "customer support",
                    "remote access"
                ],

                "OTP Sharing Scam": [
                    "share otp", "send otp", "tell me your otp",
                    "provide otp", "forward otp", "share your otp"
                ],

                "OTP Expiry Pressure": [
                    "otp expire", "expires in", "valid for 5 minutes",
                    "valid for 10 minutes", "immediately", "urgent"
                ],

                "Fake Reward / Lottery Scam": [
                    "you won", "claim your prize", "lottery winner",
                    "cash reward", "free gift", "reward points"
                ],

                "Sender Impersonation": [
                    "official bank team", "bank officer",
                    "government officer", "official support team",
                    "we are from your bank"
                ]
            }

            keyword_scores = {
                "share otp": 30,
                "share your otp": 30,
                "send otp": 30,
                "tell me your otp": 30,
                "provide otp": 25,
                "forward otp": 30,
                "your otp": 10,
                "otp verification": 15,

                "account blocked": 20,
                "account will be blocked": 25,
                "bank account": 10,
                "bank otp": 15,
                "debit card blocked": 20,

                "upi pin": 30,
                "payment otp": 20,
                "transaction otp": 20,
                "receive money": 15,

                "kyc update": 20,
                "kyc verification": 20,
                "incomplete kyc": 20,
                "update your kyc": 20,

                "customer care": 10,
                "customer support": 10,
                "bank representative": 15,
                "remote access": 25,

                "otp expire": 15,
                "expires in": 10,
                "immediately": 10,
                "urgent": 10,

                "you won": 15,
                "claim your prize": 20,
                "lottery winner": 20,
                "cash reward": 15,
                "free gift": 10,

                "bank officer": 15,
                "official bank team": 15,
                "government officer": 15
            }

            # Keyword analysis

            for word, points in keyword_scores.items():
                if word in text and word not in warning_signs:
                    risk_score += points
                    warning_signs.append(word)

            # Scam category detection

            for category, keywords in categories.items():

                matched = [
                    word for word in keywords
                    if word in text
                ]

                if matched:
                    matched_categories.append(category)

            if matched_categories:
                scam_type = " + ".join(matched_categories)

            # Explanation generation

            explanation_map = {
                "share otp": "Someone is asking you to share your private OTP.",
                "share your otp": "A request to share your OTP is a serious security warning.",
                "send otp": "Sharing an OTP can allow another person to access your account.",
                "your otp": "OTP-related messages should be verified through the official service.",
                "account blocked": "Account-blocking threats can create panic and pressure.",
                "account will be blocked": "Threatening account suspension may be used to force quick action.",
                "bank account": "Bank-related claims should be verified through official banking channels.",
                "kyc update": "Fake KYC messages may attempt to collect sensitive banking information.",
                "kyc verification": "Unexpected KYC requests should be checked through the official bank app.",
                "incomplete kyc": "Scammers may use incomplete KYC warnings to create urgency.",
                "customer care": "Scammers may pretend to be customer support representatives.",
                "remote access": "Remote access requests can expose your device and personal accounts.",
                "upi pin": "A UPI PIN must never be shared with another person.",
                "payment otp": "Unexpected payment OTP requests need careful verification.",
                "receive money": "You do not need to enter your UPI PIN to receive money.",
                "urgent": "Urgent language may pressure you into acting without checking.",
                "immediately": "Pressure to act immediately is a common warning sign.",
                "otp expire": "Expiry warnings may pressure you into sharing an OTP.",
                "you won": "Unexpected prize claims may be used to trick people.",
                "claim your prize": "Fake prize claims may request OTPs or personal information.",
                "lottery winner": "Unexpected lottery messages should be treated cautiously.",
                "bank officer": "A person claiming to be a bank officer must not be trusted without verification.",
                "bank representative": "A claimed bank representative should never ask you to reveal your OTP."
            }

            for word in warning_signs:
                explanation = explanation_map.get(word)

                if explanation and explanation not in explanations:
                    explanations.append(explanation)

            # Suspicious URL detection

            import re

            url_pattern = r'(?:https?://|www\.)[^\s<>"\']+'

            suspicious_links = re.findall(
                url_pattern, message, re.IGNORECASE
            )

            if suspicious_links:
                risk_score += 20
                warning_signs.append("Contains a link")

                explanations.append(
                    "The message contains a link. Verify the destination independently before opening it."
                )

            # Final risk score

            risk_score = min(risk_score, 100)

            if risk_score >= 50:
                result = "High Risk"

                safety_advice = (
                    "Do not share OTPs, UPI PINs or passwords. "
                    "Do not follow instructions in this message. "
                    "Contact your bank using its official app or verified contact details."
                )

            elif risk_score >= 20:
                result = "Suspicious"

                safety_advice = (
                    "Do not respond or click suspicious links. "
                    "Verify the message through the official bank or service provider."
                )

            else:
                result = "Low Risk"

                safety_advice = (
                    "No listed warning patterns were detected. "
                    "This does not guarantee that the message is genuine. "
                    "Never share your OTP or PIN."
                )

            if not explanations:
                explanations.append(
                    "No specific warning pattern was identified by this scanner."
                )

            save_scan(
                session["user_id"],
                "otp",
                message,
                result,
                risk_score,
                details=", ".join(warning_signs)
            )

    return render_template(
        "otp_scanner.html",
        result=result,
        risk_score=risk_score,
        warning_signs=warning_signs,
        scam_type=scam_type,
        explanations=explanations,
        safety_advice=safety_advice,
        suspicious_links=suspicious_links,
        matched_categories=matched_categories
    )
    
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

# Initialize database for Render / Gunicorn
init_db()
with get_db() as conn:
    print("DATABASE PATH:", DATABASE_PATH)
    print("TOTAL USERS:", conn.execute(
        "SELECT COUNT(*) FROM users"
    ).fetchone()[0])

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
