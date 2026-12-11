import base64
import hashlib
import io
from datetime import datetime, timedelta, timezone
from functools import wraps
from flask import flash, redirect, url_for
from flask_login import current_user
import bcrypt
import pyotp
import qrcode
from cryptography.fernet import Fernet


def get_fernet_cipher(secret_key):
    digest = hashlib.sha256(secret_key.encode("utf-8")).digest()
    fernet_key = base64.urlsafe_b64encode(digest)
    return Fernet(fernet_key)


def encrypt_sensitive_text(plain_text, secret_key):
    if not plain_text:
        return None
    cipher = get_fernet_cipher(secret_key)
    return cipher.encrypt(plain_text.encode("utf-8")).decode("utf-8")


def decrypt_sensitive_text(encrypted_text, secret_key):
    if not encrypted_text:
        return None
    cipher = get_fernet_cipher(secret_key)
    return cipher.decrypt(encrypted_text.encode("utf-8")).decode("utf-8")


def hash_password(password):
    salt = bcrypt.gensalt(rounds=12)
    hashed = bcrypt.hashpw(password.encode("utf-8"), salt)
    return hashed.decode("utf-8")


def verify_password(password, password_hash):
    if not password or not password_hash:
        return False
    return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))


def generate_mfa_secret():
    return pyotp.random_base32()


def verify_mfa_code(mfa_secret, token_code):
    if not mfa_secret or not token_code:
        return False
    totp = pyotp.TOTP(mfa_secret)
    return totp.verify(token_code.strip(), valid_window=1)


def generate_mfa_qr_base64(username, mfa_secret, issuer_name="SecureSupport"):
    totp = pyotp.TOTP(mfa_secret)
    provisioning_uri = totp.provisioning_uri(name=username, issuer_name=issuer_name)
    qr = qrcode.make(provisioning_uri)
    buffer = io.BytesIO()
    qr.save(buffer, format="PNG")
    return base64.b64encode(buffer.getvalue()).decode("utf-8")


def is_account_locked(user):
    if user.locked_until is None:
        return False
    now_utc = datetime.now(timezone.utc)
    locked_time = user.locked_until
    if locked_time.tzinfo is None:
        locked_time = locked_time.replace(tzinfo=timezone.utc)
    if now_utc < locked_time:
        return True
    user.failed_attempts = 0
    user.locked_until = None
    return False


def register_failed_login(user, max_attempts=5, lock_minutes=10):
    user.failed_attempts = (user.failed_attempts or 0) + 1
    if user.failed_attempts >= max_attempts:
        user.locked_until = datetime.now(timezone.utc) + timedelta(minutes=lock_minutes)


def reset_login_attempts(user):
    user.failed_attempts = 0
    user.locked_until = None


def roles_required(*allowed_roles):
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if not current_user.is_authenticated:
                flash("يجب تسجيل الدخول أولاً", "warning")
                return redirect(url_for("login"))
            if current_user.role not in allowed_roles:
                flash("ليس لديك صلاحية للوصول إلى هذه الصفحة", "danger")
                return redirect(url_for("dashboard"))
            return f(*args, **kwargs)
        return decorated_function
    return decorator
