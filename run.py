import os
import re
import base64
import sqlite3
import secrets
import string

from datetime import timedelta
from pathlib import Path
from functools import wraps

from flask import (
    Flask, render_template, request,
    redirect, url_for, session, flash,
    abort, g
)

from dotenv import load_dotenv
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from flask_wtf.csrf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

load_dotenv()

app = Flask(
    __name__,
    template_folder="app/templates",
    static_folder="app/static"
)

app.config.update(
    SECRET_KEY=os.environ["SECRET_KEY"],
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=15),
    MAX_CONTENT_LENGTH=16384
)

CSRFProtect(app)

limiter = Limiter(
    get_remote_address,
    app=app,
    storage_uri="memory://"
)

hasher = PasswordHasher()
dummy_hash = hasher.hash(secrets.token_hex(32))

key = base64.urlsafe_b64decode(os.environ["VAULT_KEY"])

if len(key) != 32:
    raise RuntimeError("Vault key must contain 32 bytes.")

cipher = AESGCM(key)

DATABASE = Path(__file__).parent / "vault.db"


# DATABASE

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(error):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = get_db()

    db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS credentials (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            website TEXT NOT NULL,
            account TEXT NOT NULL,
            encrypted_password TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );
    """)

    db.commit()


with app.app_context():
    init_db()


# ENCRYPTION

def encrypt_password(password, user_id):
    nonce = secrets.token_bytes(12)

    encrypted = cipher.encrypt(
        nonce,
        password.encode("utf-8"),
        str(user_id).encode()
    )

    return base64.urlsafe_b64encode(
        nonce + encrypted
    ).decode()


def decrypt_password(token, user_id):
    raw = base64.urlsafe_b64decode(token)

    return cipher.decrypt(
        raw[:12],
        raw[12:],
        str(user_id).encode()
    ).decode("utf-8")


# AUTHENTICATION

def login_required(function):
    @wraps(function)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))

        return function(*args, **kwargs)

    return decorated


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"

    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "object-src 'none'; "
        "frame-ancestors 'none'; "
        "form-action 'self'; "
        "base-uri 'none'"
    )

    return response


# HOMEPAGE

@app.route("/")
def home():
    if "user_id" in session:
        return redirect(url_for("vault"))

    return render_template("index.html")


# REGISTRATION

@app.route("/register", methods=["GET", "POST"])
@limiter.limit("10 per minute")
def register():
    if request.method == "POST":
        username = request.form.get(
            "username", ""
        ).strip().lower()

        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        if not re.fullmatch(r"[a-z0-9_]{3,50}", username):
            flash("Use 3-50 letters, numbers or underscores.")
            return render_template("register.html")

        if not 12 <= len(password) <= 128:
            flash("Password must contain 12-128 characters.")
            return render_template("register.html")

        if password != confirm:
            flash("Passwords do not match.")
            return render_template("register.html")

        db = get_db()

        try:
            db.execute(
                """INSERT INTO users
                (username, password_hash)
                VALUES (?, ?)""",
                (username, hasher.hash(password))
            )
            db.commit()

        except sqlite3.IntegrityError:
            db.rollback()
            flash("Username is unavailable.")
            return render_template("register.html")

        flash("Account created. Please log in.")
        return redirect(url_for("login"))

    return render_template("register.html")


# LOGIN

@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute")
def login():
    if request.method == "POST":
        username = request.form.get(
            "username", ""
        ).strip().lower()

        password = request.form.get("password", "")

        if len(username) > 50 or len(password) > 128:
            flash("Invalid username or password.")
            return render_template("login.html")

        db = get_db()

        user = db.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)
        ).fetchone()

        try:
            valid = hasher.verify(
                user["password_hash"] if user else dummy_hash,
                password
            )
        except VerificationError:
            valid = False

        if user and valid:
            session.clear()
            session.permanent = True
            session["user_id"] = user["id"]
            session["username"] = user["username"]

            return redirect(url_for("vault"))

        flash("Invalid username or password.")

    return render_template("login.html")


@app.post("/logout")
@login_required
def logout():
    session.clear()
    return redirect(url_for("home"))


# VAULT DASHBOARD

@app.route("/vault")
@login_required
def vault():
    db = get_db()

    credentials = db.execute(
        """SELECT id, website, account
        FROM credentials
        WHERE user_id = ?
        ORDER BY website""",
        (session["user_id"],)
    ).fetchall()

    return render_template(
        "vault.html",
        credentials=credentials
    )


# INPUT VALIDATION

def valid_credential(website, account, password):
    return (
        1 <= len(website) <= 200
        and 1 <= len(account) <= 200
        and 1 <= len(password) <= 512
    )


# ADD CREDENTIAL

@app.route("/add", methods=["GET", "POST"])
@login_required
def add():
    if request.method == "POST":
        website = request.form.get("website", "").strip()
        account = request.form.get("account", "").strip()
        password = request.form.get("password", "")

        if not valid_credential(website, account, password):
            flash("Invalid credential details.")
            return render_template(
                "credential.html", item=None
            )

        user_id = session["user_id"]
        db = get_db()

        db.execute(
            """INSERT INTO credentials
            (user_id, website, account, encrypted_password)
            VALUES (?, ?, ?, ?)""",
            (
                user_id,
                website,
                account,
                encrypt_password(password, user_id)
            )
        )

        db.commit()
        flash("Credential saved securely.")

        return redirect(url_for("vault"))

    return render_template("credential.html", item=None)


# OWNERSHIP CHECK

def get_credential(credential_id):
    item = get_db().execute(
        """SELECT * FROM credentials
        WHERE id = ? AND user_id = ?""",
        (credential_id, session["user_id"])
    ).fetchone()

    if item is None:
        abort(404)

    return item


# REVEAL PASSWORD

@app.post("/reveal/<int:credential_id>")
@login_required
def reveal(credential_id):
    item = get_credential(credential_id)

    try:
        password = decrypt_password(
            item["encrypted_password"],
            session["user_id"]
        )
    except (InvalidTag, ValueError):
        abort(500)

    return render_template(
        "reveal.html",
        item=item,
        password=password
    )


# EDIT CREDENTIAL

@app.route("/edit/<int:credential_id>",
           methods=["GET", "POST"])
@login_required
def edit(credential_id):
    item = get_credential(credential_id)

    if request.method == "POST":
        website = request.form.get("website", "").strip()
        account = request.form.get("account", "").strip()
        password = request.form.get("password", "")

        if not valid_credential(
            website, account, password or "unchanged"
        ):
            flash("Invalid credential details.")
            return render_template(
                "credential.html", item=item
            )

        encrypted = item["encrypted_password"]

        if password:
            encrypted = encrypt_password(
                password, session["user_id"]
            )

        db = get_db()

        db.execute(
            """UPDATE credentials
            SET website = ?, account = ?,
                encrypted_password = ?
            WHERE id = ? AND user_id = ?""",
            (
                website,
                account,
                encrypted,
                credential_id,
                session["user_id"]
            )
        )

        db.commit()
        flash("Credential updated.")

        return redirect(url_for("vault"))

    return render_template("credential.html", item=item)


# DELETE CREDENTIAL

@app.post("/delete/<int:credential_id>")
@login_required
def delete(credential_id):
    get_credential(credential_id)

    db = get_db()

    db.execute(
        """DELETE FROM credentials
        WHERE id = ? AND user_id = ?""",
        (credential_id, session["user_id"])
    )

    db.commit()
    flash("Credential deleted.")

    return redirect(url_for("vault"))


# PASSWORD GENERATOR

@app.route("/generate", methods=["GET", "POST"])
@login_required
def generate():
    password = None

    if request.method == "POST":
        alphabet = (
            string.ascii_letters
            + string.digits
            + "!@#$%^&*"
        )

        password = "".join(
            secrets.choice(alphabet)
            for _ in range(24)
        )

    return render_template(
        "generate.html",
        password=password
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)