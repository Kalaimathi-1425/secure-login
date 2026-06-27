# 🔐 SecureLogin — Secure Web Login System

A hardened Flask login system with Argon2 hashing, 2FA, session management & audit logs.

## Security Features
- 🔑 Argon2id password hashing
- 🛡 Two-Factor Authentication (TOTP)
- 🚫 SQL injection protection (SQLAlchemy ORM)
- ⚡ Rate limiting + account lockout
- 🍪 CSRF protection (Flask-WTF)
- 📋 Full audit log

## Setup & Run

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python3 app.py
```
Open: http://localhost:5000
