import os
import secrets

class Config:
    SECRET_KEY          = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL") or \
                              "sqlite:///securelogin.db"
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Session
    SESSION_COOKIE_HTTPONLY  = True
    SESSION_COOKIE_SAMESITE  = "Lax"
    PERMANENT_SESSION_LIFETIME = 1800   # 30 min

    # 2FA
    TOTP_ISSUER = "SecureLoginApp"

    # Rate limiting (requests per minute)
    LOGIN_RATE_LIMIT = 5
