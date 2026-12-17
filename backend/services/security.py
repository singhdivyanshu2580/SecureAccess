"""
Security utilities: password validation, input validation, CSRF protection,
in-memory auth rate limiting, and RBAC enforcement decorators.
"""

import hmac
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from functools import wraps
from flask import current_app, jsonify, request, session
from flask_login import current_user

from extensions import db
from services.logging_service import record_security_log

USERNAME_REGEX = re.compile(r'^[A-Za-z0-9_.-]{3,50}$')
EMAIL_REGEX = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')
SPECIAL_CHAR_REGEX = re.compile(r'[!@#$%^&*(),.?":{}|<>_\-+=\[\]\\\/~`]')


def get_client_ip():
    """Return the client IP address for logging and rate limiting."""
    return request.remote_addr or '127.0.0.1'


def validate_username(username):
    """Validate username format."""
    if not username or not isinstance(username, str):
        return False, 'Username is required.'
    cleaned = username.strip()
    if not USERNAME_REGEX.match(cleaned):
        return False, 'Username must be 3-50 characters using letters, numbers, underscores, dots, or hyphens.'
    return True, None


def validate_email(email):
    """Validate email address format."""
    if not email or not isinstance(email, str):
        return False, 'Email address is required.'
    cleaned = email.strip()
    if len(cleaned) > 120 or not EMAIL_REGEX.match(cleaned):
        return False, 'Please provide a valid email address.'
    return True, None


def validate_password_strength(password):
    """Enforce strong password requirements."""
    if not password or not isinstance(password, str):
        return False, 'Password is required.'
    if len(password) < 8:
        return False, 'Password must be at least 8 characters long.'
    if not re.search(r'[A-Z]', password):
        return False, 'Password must include at least one uppercase letter.'
    if not re.search(r'[a-z]', password):
        return False, 'Password must include at least one lowercase letter.'
    if not re.search(r'\d', password):
        return False, 'Password must include at least one numeric digit.'
    if not SPECIAL_CHAR_REGEX.search(password):
        return False, 'Password must include at least one special character.'
    return True, None


def get_or_create_csrf_token():
    """Retrieve or generate a session-bound CSRF token."""
    token = session.get('csrf_token')
    if not token:
        token = secrets.token_urlsafe(32)
        session['csrf_token'] = token
    return token


def verify_csrf_token():
    """Validate X-CSRF-Token header against the session CSRF token."""
    if not current_app.config.get('WTF_CSRF_ENABLED', True):
        return True
    expected = session.get('csrf_token')
    provided = request.headers.get('X-CSRF-Token', '')
    if not expected or not provided:
        return False
    return hmac.compare_digest(expected, provided)


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding window rate limiter for auth endpoints."""

    def __init__(self):
        self._lock = threading.Lock()
        self._buckets = defaultdict(deque)

    def is_allowed(self, key, max_attempts, window_seconds):
        now = time.time()
        cutoff = now - window_seconds
        with self._lock:
            bucket = self._buckets[key]
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= max_attempts:
                return False
            bucket.append(now)
            return True

    def reset(self):
        with self._lock:
            self._buckets.clear()


auth_rate_limiter = SlidingWindowRateLimiter()


def roles_required(*allowed_roles):
    """
    Decorator enforcing Role-Based Access Control (RBAC) on protected endpoints.
    Logs unauthorized access attempts and invokes rule-based threat detection.
    """
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if not current_user.is_authenticated:
                return jsonify({'error': 'Authentication required.'}), 401

            if current_user.role not in allowed_roles:
                ip_address = get_client_ip()
                endpoint = f"{request.method} {request.path}"
                record_security_log(
                    user_id=current_user.user_id,
                    attempted_username=current_user.username,
                    event_type='Unauthorized access attempt',
                    ip_address=ip_address,
                    description=(
                        f"User '{current_user.username}' (role: {current_user.role}) "
                        f"attempted unauthorized access to {endpoint}."
                    ),
                    status='Blocked',
                    severity='Medium',
                )
                # Import inside function to avoid circular import
                from services.threat_detection import evaluate_unauthorized_access
                evaluate_unauthorized_access(current_user, ip_address, endpoint)
                db.session.commit()
                return jsonify({'error': 'Access denied. Insufficient permissions.'}), 403

            return fn(*args, **kwargs)
        return wrapper
    return decorator
