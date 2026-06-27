#!/usr/bin/env python3
"""
SecureLogin — Flask Web App
Features: Argon2 hashing, SQL injection protection,
          session management, 2FA (TOTP), audit logs
"""

import os
import io
import base64
import pyotp
import qrcode
from flask import (Flask, render_template, redirect, url_for,
                   request, flash, session, jsonify, abort)
from flask_login import (LoginManager, login_user, logout_user,
                         login_required, current_user)
from flask_wtf.csrf import CSRFProtect
from datetime import datetime

from config  import Config
from models  import db, User, AuditLog
from auth    import (hash_password, verify_password, needs_rehash,
                     validate_username, validate_email, validate_password,
                     sanitize_input, is_rate_limited,
                     check_lockout, register_failed_login,
                     reset_failed_logins, log_event)

# ── APP SETUP ────────────────────────────────────────────

app = Flask(__name__, instance_relative_config=True)
app.config.from_object(Config)

db.init_app(app)
csrf = CSRFProtect(app)

login_manager = LoginManager(app)
login_manager.login_view      = "login"
login_manager.login_message   = "Please log in to access this page."
login_manager.session_protection = "strong"

@login_manager.user_loader
def load_user(uid):
    return User.query.get(int(uid))

# ── INIT DB ──────────────────────────────────────────────

with app.app_context():
    db.create_all()

# ── ROUTES ───────────────────────────────────────────────

@app.route("/")
def home():
    return redirect(url_for("dashboard") if current_user.is_authenticated
                    else url_for("login"))

# ── REGISTER ─────────────────────────────────────────────

@app.route("/register", methods=["GET","POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        raw_user  = sanitize_input(request.form.get("username",""))
        raw_email = sanitize_input(request.form.get("email",""))
        raw_pass  = request.form.get("password","")
        raw_pass2 = request.form.get("confirm_password","")

        username, err = validate_username(raw_user)
        if err: flash(err, "error"); return render_template("register.html")

        email, err = validate_email(raw_email)
        if err: flash(err, "error"); return render_template("register.html")

        ok, err = validate_password(raw_pass)
        if not ok: flash(err, "error"); return render_template("register.html")

        if raw_pass != raw_pass2:
            flash("Passwords do not match.", "error")
            return render_template("register.html")

        if User.query.filter_by(username=username).first():
            flash("Username already taken.", "error")
            return render_template("register.html")

        if User.query.filter_by(email=email).first():
            flash("Email already registered.", "error")
            return render_template("register.html")

        user = User(
            username      = username,
            email         = email,
            password_hash = hash_password(raw_pass)
        )
        db.session.add(user)
        db.session.commit()
        log_event("REGISTER", user.id, f"New user: {username}")
        flash("Account created! Please log in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")

# ── LOGIN ─────────────────────────────────────────────────

@app.route("/login", methods=["GET","POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        ip = request.remote_addr

        # Rate limiting
        if is_rate_limited(ip, limit=5, window=60):
            log_event("RATE_LIMITED", details=f"IP: {ip}")
            flash("Too many attempts. Wait 1 minute.", "error")
            return render_template("login.html")

        raw_user = sanitize_input(request.form.get("username",""))
        raw_pass = request.form.get("password","")

        if not raw_user or not raw_pass:
            flash("All fields are required.", "error")
            return render_template("login.html")

        # Use same message for user-not-found & wrong-password (prevent enumeration)
        FAIL_MSG = "Invalid username or password."

        user = User.query.filter_by(username=raw_user).first()
        if not user:
            log_event("LOGIN_FAIL", details=f"Unknown user: {raw_user}")
            flash(FAIL_MSG, "error")
            return render_template("login.html")

        # Lockout check
        locked, msg = check_lockout(user)
        if locked:
            log_event("LOGIN_LOCKED", user.id)
            flash(msg, "error")
            return render_template("login.html")

        # Password verification
        if not verify_password(user.password_hash, raw_pass):
            register_failed_login(user)
            log_event("LOGIN_FAIL", user.id, "Wrong password")
            remaining = max(0, 5 - user.failed_logins)
            flash(f"{FAIL_MSG} {remaining} attempt(s) left.", "error")
            return render_template("login.html")

        # Rehash if needed
        if needs_rehash(user.password_hash):
            user.password_hash = hash_password(raw_pass)
            db.session.commit()

        # 2FA required?
        if user.two_fa_enabled:
            session["2fa_user_id"] = user.id
            return redirect(url_for("verify_2fa"))

        reset_failed_logins(user)
        login_user(user, remember=False)
        log_event("LOGIN_OK", user.id)
        flash(f"Welcome back, {user.username}!", "success")
        return redirect(url_for("dashboard"))

    return render_template("login.html")

# ── 2FA VERIFY ───────────────────────────────────────────

@app.route("/verify-2fa", methods=["GET","POST"])
def verify_2fa():
    uid = session.get("2fa_user_id")
    if not uid:
        return redirect(url_for("login"))

    user = User.query.get(uid)
    if not user:
        return redirect(url_for("login"))

    if request.method == "POST":
        token = sanitize_input(request.form.get("token","")).replace(" ","")
        if user.verify_totp(token):
            session.pop("2fa_user_id", None)
            reset_failed_logins(user)
            login_user(user, remember=False)
            log_event("2FA_OK", user.id)
            flash(f"Welcome back, {user.username}!", "success")
            return redirect(url_for("dashboard"))
        else:
            log_event("2FA_FAIL", user.id)
            flash("Invalid 2FA code. Try again.", "error")

    return render_template("verify_2fa.html")

# ── DASHBOARD ─────────────────────────────────────────────

@app.route("/dashboard")
@login_required
def dashboard():
    logs = AuditLog.query.filter_by(user_id=current_user.id)\
                   .order_by(AuditLog.timestamp.desc()).limit(10).all()
    return render_template("dashboard.html", logs=logs)

# ── SETUP 2FA ─────────────────────────────────────────────

@app.route("/setup-2fa", methods=["GET","POST"])
@login_required
def setup_2fa():
    if request.method == "POST":
        token = sanitize_input(request.form.get("token","")).replace(" ","")
        secret = session.get("pending_totp_secret")
        if not secret:
            flash("Session expired. Try again.", "error")
            return redirect(url_for("setup_2fa"))

        temp_user = User(); temp_user.totp_secret = secret
        if temp_user.verify_totp(token):
            current_user.totp_secret    = secret
            current_user.two_fa_enabled = True
            db.session.commit()
            session.pop("pending_totp_secret", None)
            log_event("2FA_ENABLED", current_user.id)
            flash("Two-Factor Authentication enabled!", "success")
            return redirect(url_for("dashboard"))
        else:
            flash("Invalid code. Scan the QR code again.", "error")

    # Generate new secret
    secret = pyotp.random_base32()
    session["pending_totp_secret"] = secret

    # Build QR code
    uri = pyotp.totp.TOTP(secret).provisioning_uri(
        name=current_user.email, issuer_name="SecureLoginApp"
    )
    img = qrcode.make(uri)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    qr_b64 = base64.b64encode(buf.getvalue()).decode()

    return render_template("setup_2fa.html", qr_b64=qr_b64, secret=secret)

# ── DISABLE 2FA ──────────────────────────────────────────

@app.route("/disable-2fa", methods=["POST"])
@login_required
def disable_2fa():
    current_user.two_fa_enabled = False
    current_user.totp_secret    = None
    db.session.commit()
    log_event("2FA_DISABLED", current_user.id)
    flash("Two-Factor Authentication disabled.", "info")
    return redirect(url_for("dashboard"))

# ── LOGOUT ───────────────────────────────────────────────

@app.route("/logout")
@login_required
def logout():
    log_event("LOGOUT", current_user.id)
    logout_user()
    session.clear()
    flash("Logged out successfully.", "info")
    return redirect(url_for("login"))

# ── CHANGE PASSWORD ──────────────────────────────────────

@app.route("/change-password", methods=["GET","POST"])
@login_required
def change_password():
    if request.method == "POST":
        old_pass  = request.form.get("old_password","")
        new_pass  = request.form.get("new_password","")
        new_pass2 = request.form.get("confirm_password","")

        if not verify_password(current_user.password_hash, old_pass):
            flash("Current password is incorrect.", "error")
            return render_template("change_password.html")

        ok, err = validate_password(new_pass)
        if not ok:
            flash(err, "error")
            return render_template("change_password.html")

        if new_pass != new_pass2:
            flash("New passwords do not match.", "error")
            return render_template("change_password.html")

        current_user.password_hash = hash_password(new_pass)
        db.session.commit()
        log_event("PASSWORD_CHANGED", current_user.id)
        flash("Password changed successfully!", "success")
        return redirect(url_for("dashboard"))

    return render_template("change_password.html")

# ── API: AUDIT LOG ────────────────────────────────────────

@app.route("/api/logs")
@login_required
def api_logs():
    logs = AuditLog.query.filter_by(user_id=current_user.id)\
                   .order_by(AuditLog.timestamp.desc()).limit(20).all()
    return jsonify([{
        "event"    : l.event,
        "ip"       : l.ip_address,
        "timestamp": l.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
        "details"  : l.details
    } for l in logs])

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
