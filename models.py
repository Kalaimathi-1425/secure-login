from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin
from datetime import datetime
import pyotp

db = SQLAlchemy()

class User(UserMixin, db.Model):
    __tablename__ = "users"

    id            = db.Column(db.Integer,  primary_key=True)
    username      = db.Column(db.String(80),  unique=True, nullable=False)
    email         = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    created_at    = db.Column(db.DateTime,  default=datetime.utcnow)
    last_login    = db.Column(db.DateTime,  nullable=True)
    is_active     = db.Column(db.Boolean,   default=True)
    failed_logins = db.Column(db.Integer,   default=0)
    locked_until  = db.Column(db.DateTime,  nullable=True)

    # 2FA
    totp_secret   = db.Column(db.String(32), nullable=True)
    two_fa_enabled= db.Column(db.Boolean,   default=False)

    # Audit log relationship
    logs          = db.relationship("AuditLog", backref="user", lazy=True)

    def get_totp_uri(self):
        return pyotp.totp.TOTP(self.totp_secret).provisioning_uri(
            name=self.email, issuer_name="SecureLoginApp"
        )

    def verify_totp(self, token):
        totp = pyotp.TOTP(self.totp_secret)
        return totp.verify(token, valid_window=1)

    def __repr__(self):
        return f"<User {self.username}>"


class AuditLog(db.Model):
    __tablename__ = "audit_logs"

    id         = db.Column(db.Integer,  primary_key=True)
    user_id    = db.Column(db.Integer,  db.ForeignKey("users.id"), nullable=True)
    event      = db.Column(db.String(50),  nullable=False)
    ip_address = db.Column(db.String(45),  nullable=True)
    user_agent = db.Column(db.String(200), nullable=True)
    timestamp  = db.Column(db.DateTime,    default=datetime.utcnow)
    details    = db.Column(db.String(300), nullable=True)

    def __repr__(self):
        return f"<AuditLog {self.event} at {self.timestamp}>"
