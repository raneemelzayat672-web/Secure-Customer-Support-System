import secrets
import time
from collections import defaultdict, deque
from functools import wraps
from flask import abort, request, session
from markupsafe import escape


class RateLimiter:
    def __init__(self, max_requests=60, window_seconds=60):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._buckets = defaultdict(deque)

    def is_allowed(self, key):
        now = time.monotonic()
        q = self._buckets[key]
        while q and (now - q[0]) > self.window_seconds:
            q.popleft()
        if len(q) >= self.max_requests:
            return False
        q.append(now)
        return True


api_rate_limiter = RateLimiter(max_requests=60, window_seconds=60)


def generate_csrf_token():
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def validate_csrf_token(token):
    expected = session.get("_csrf_token")
    if not expected or not token:
        return False
    return secrets.compare_digest(str(expected), str(token))


def csrf_protect(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            token = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
            if not validate_csrf_token(token):
                abort(403)
        return f(*args, **kwargs)
    return decorated_function


def rate_limit_endpoint(max_requests=60, window_seconds=60):
    limiter = RateLimiter(max_requests=max_requests, window_seconds=window_seconds)

    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            client_ip = request.remote_addr or "unknown"
            bucket_key = f"{request.endpoint}:{client_ip}"
            if not limiter.is_allowed(bucket_key):
                abort(429)
            return f(*args, **kwargs)
        return decorated_function
    return decorator


def safe_text(value):
    if value is None:
        return ""
    return str(escape(value))


def apply_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "frame-ancestors 'none';"
    )
    return response