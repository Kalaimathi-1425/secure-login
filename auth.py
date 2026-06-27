import re
import html
import bleach
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError
from datetime import datetime, timedelta
from flask import request
from models import db, AuditLog

ph = PasswordHasher(
    time_cost=2,
    memory_cost=65536,
    parallelism=2,
    hash_len=32,
    salt_len=16
)

# ── PASSWORD HASHING ──────────────────────────────────────

def hash_password(password: str) -> str:
    return ph.hash(password)

def verify_password(hash_: str, password: str) -> bool:
    try:
        return ph.verify(hash_, password)
    except (VerifyMismatchError, VerificationError):
        return False

def needs_rehash(hash_: str) -> bool:
    return ph.check_needs_rehash(hash_)

# ── INPUT VALIDATION ─────────────────────────────────────

def validate_username(username: str):
    username = username.strip()
    if not username:
        return None, "Username is required."
    if len(username) < 3 or len(username) > 30:
        return None, "Username must be 3–30 characters."
    if not re.match(r'^[a-zA-Z0-9_.-]+$', username):
        return None, "Username may only contain letters, digits, _ . -"
    return username, None

def validate_email(email: str):
    email = email.strip().lower()
    if not email:
        return None, "Email is required."
    pattern = r'^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$'
    if not re.match(pattern, email):
        return None, "Invalid email address."
    if len(email) > 120:
        return None, "Email too long."
    return email, None

def validate_password(password: str):
    if len(password) < 8:
        return False, "Password must be at least 8 characters."
    if not re.search(r'[A-Z]', password):
        return False, "Password must contain an uppercase letter."
    if not re.search(r'[a-z]', password):
        return False, "Password must contain a lowercase letter."
    if not re.search(r'\d', password):
        return False, "Password must contain a digit."
    if not re.search(r'[!@#$%^&*(),.?\":{}|<>]', password):
        return False, "Password must contain a special character."
    return True, None

def sanitize_input(text: str) -> str:
    """Strip HTML and dangerous characters."""
    text = bleach.clean(text, tags=[], strip=True)
    return html.escape(text.strip())

# ── RATE LIMITING (in-memory) ─────────────────────────────

_attempts = {}   # { ip: [timestamp, ...] }

def is_rate_limited(ip: str, limit: int = 5, window: int = 60) -> bool:
    now = datetime.utcnow()
    cutoff = now - timedelta(seconds=window)
    _attempts.setdefault(ip, [])
    _attempts[ip] = [t for t in _attempts[ip] if t > cutoff]
    if len(_attempts[ip]) >= limit:
        return True
    _attempts[ip].append(now)
    return False

# ── ACCOUNT LOCKOUT ───────────────────────────────────────

MAX_FAILS   = 5
LOCKOUT_MIN = 15

def check_lockout(user):
    if user.locked_until and user.locked_until > datetime.utcnow():
        remaining = int((user.locked_until - datetime.utcnow()).seconds / 60)
        return True, f"Account locked. Try again in {remaining} min."
    return False, None

def register_failed_login(user):
    user.failed_logins += 1
    if user.failed_logins >= MAX_FAILS:
        user.locked_until = datetime.utcnow() + timedelta(minutes=LOCKOUT_MIN)
    db.session.commit()

def reset_failed_logins(user):
    user.failed_logins = 0
    user.locked_until  = None
    user.last_login    = datetime.utcnow()
    db.session.commit()

# ── AUDIT LOGGING ─────────────────────────────────────────

def log_event(event: str, user_id=None, details: str = ""):
    entry = AuditLog(
        user_id    = user_id,
        event      = event,
        ip_address = request.remote_addr,
        user_agent = request.headers.get("User-Agent","")[:200],
        details    = details[:300]
    )
    db.session.add(entry)
    db.session.commit()
