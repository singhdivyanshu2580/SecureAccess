"""
Authentication and personal profile API endpoints.
Supports registration, session-based login/logout, CSRF token issuance,
password strength validation, rate limiting, and personal login history.
"""

import secrets
from flask import Blueprint, current_app, jsonify, request, session
from flask_login import current_user, login_required, login_user, logout_user
from sqlalchemy import or_
from werkzeug.security import check_password_hash, generate_password_hash

from extensions import db
from models import SecurityLog, User, utc_now
from services.logging_service import record_security_log
from services.security import (
    auth_rate_limiter,
    get_client_ip,
    get_or_create_csrf_token,
    validate_email,
    validate_password_strength,
    validate_username,
)
from services.threat_detection import (
    evaluate_disabled_account_login,
    evaluate_failed_login,
    evaluate_suspicious_successful_login,
)

auth_bp = Blueprint('auth', __name__, url_prefix='/api/auth')


@auth_bp.route('/csrf-token', methods=['GET'])
def csrf_token():
    """Issue or return the current session's CSRF token."""
    return jsonify({'csrf_token': get_or_create_csrf_token()}), 200


@auth_bp.route('/me', methods=['GET'])
def get_current_session():
    """Return authentication status, current user profile, and CSRF token."""
    token = get_or_create_csrf_token()
    if not current_user.is_authenticated:
        return jsonify({'authenticated': False, 'user': None, 'csrf_token': token}), 200
    return jsonify({'authenticated': True, 'user': current_user.to_dict(), 'csrf_token': token}), 200


@auth_bp.route('/register', methods=['POST'])
def register():
    """Register a new user account. Always assigns the 'user' role by default."""
    ip_address = get_client_ip()
    max_attempts = current_app.config.get('AUTH_RATE_LIMIT_MAX_ATTEMPTS', 20)
    window_seconds = current_app.config.get('AUTH_RATE_LIMIT_WINDOW_SECONDS', 60)
    if not auth_rate_limiter.is_allowed(f'register:{ip_address}', max_attempts, window_seconds):
        return jsonify({'error': 'Too many registration attempts. Please try again shortly.'}), 429

    data = request.get_json(silent=True) or {}
    username = (data.get('username') or '').strip()
    email = (data.get('email') or '').strip().lower()
    password = data.get('password') or ''

    ok_user, err_user = validate_username(username)
    if not ok_user:
        return jsonify({'error': err_user}), 400

    ok_email, err_email = validate_email(email)
    if not ok_email:
        return jsonify({'error': err_email}), 400

    ok_pw, err_pw = validate_password_strength(password)
    if not ok_pw:
        return jsonify({'error': err_pw}), 400

    existing = User.query.filter(or_(User.username == username, User.email == email)).first()
    if existing:
        return jsonify({'error': 'An account with that username or email already exists.'}), 409

    # Never accept client-supplied role during public self-registration
    new_user = User(
        username=username,
        email=email,
        password_hash=generate_password_hash(password),
        role='user',
        account_status='active',
    )
    db.session.add(new_user)
    db.session.flush()

    record_security_log(
        user_id=new_user.user_id,
        attempted_username=new_user.username,
        event_type='User registration',
        ip_address=ip_address,
        description=f"New user account '{new_user.username}' registered with default role 'user'.",
        status='Success',
        severity='Low',
    )
    db.session.commit()

    return jsonify({
        'message': 'Registration successful. You can now log in.',
        'user': new_user.to_dict(),
    }), 201


@auth_bp.route('/login', methods=['POST'])
def login():
    """Authenticate a user via username or email and password."""
    ip_address = get_client_ip()
    max_attempts = current_app.config.get('AUTH_RATE_LIMIT_MAX_ATTEMPTS', 20)
    window_seconds = current_app.config.get('AUTH_RATE_LIMIT_WINDOW_SECONDS', 60)
    if not auth_rate_limiter.is_allowed(f'login:{ip_address}', max_attempts, window_seconds):
        return jsonify({'error': 'Too many login requests. Please wait a moment and try again.'}), 429

    data = request.get_json(silent=True) or {}
    identifier = (data.get('identifier') or data.get('username') or data.get('email') or '').strip()
    password = data.get('password') or ''

    if not identifier or not password:
        return jsonify({'error': 'Username/email and password are required.'}), 400

    user = User.query.filter(
        or_(User.username == identifier, User.email == identifier.lower())
    ).first()

    # Automatically lift temporary restriction if lockout period has elapsed
    if user and user.account_status == 'restricted':
        if user.restricted_until and user.restricted_until <= utc_now():
            user.account_status = 'active'
            user.restricted_until = None
            db.session.flush()

    if user and user.account_status == 'disabled':
        record_security_log(
            user_id=user.user_id,
            attempted_username=identifier,
            event_type='Disabled account login attempt',
            ip_address=ip_address,
            description=f"Authentication denied for disabled account '{user.username}' from IP {ip_address}.",
            status='Blocked',
            severity='Medium',
        )
        evaluate_disabled_account_login(user, ip_address)
        db.session.commit()
        return jsonify({'error': 'Authentication denied. Your account is currently unavailable.'}), 403

    if user and user.is_currently_restricted():
        record_security_log(
            user_id=user.user_id,
            attempted_username=identifier,
            event_type='Failed login',
            ip_address=ip_address,
            description=f"Login blocked because account '{user.username}' is temporarily restricted.",
            status='Blocked',
            severity='Medium',
        )
        db.session.commit()
        return jsonify({
            'error': 'Account temporarily restricted due to multiple failed login attempts. Try again later or contact an administrator.'
        }), 403

    if not user or not check_password_hash(user.password_hash, password):
        record_security_log(
            user_id=user.user_id if user else None,
            attempted_username=identifier,
            event_type='Failed login',
            ip_address=ip_address,
            description=f"Failed login attempt for identifier '{identifier}' from IP {ip_address}.",
            status='Failure',
            severity='Medium',
        )
        evaluate_failed_login(user, identifier, ip_address)
        db.session.commit()
        # Generic error prevents username enumeration
        return jsonify({'error': 'Invalid username/email or password.'}), 401

    # Successful authentication
    user.last_login = utc_now()
    record_security_log(
        user_id=user.user_id,
        attempted_username=user.username,
        event_type='Successful login',
        ip_address=ip_address,
        description=f"User '{user.username}' authenticated successfully from IP {ip_address}.",
        status='Success',
        severity='Low',
    )
    evaluate_suspicious_successful_login(user, ip_address)
    db.session.commit()

    session.permanent = True
    login_user(user, remember=False)
    new_csrf = secrets.token_urlsafe(32)
    session['csrf_token'] = new_csrf

    return jsonify({
        'message': 'Login successful.',
        'user': user.to_dict(),
        'csrf_token': new_csrf,
    }), 200


@auth_bp.route('/logout', methods=['POST'])
@login_required
def logout():
    """Terminate the current authenticated session and log the event."""
    ip_address = get_client_ip()
    record_security_log(
        user_id=current_user.user_id,
        attempted_username=current_user.username,
        event_type='Logout',
        ip_address=ip_address,
        description=f"User '{current_user.username}' logged out securely.",
        status='Success',
        severity='Low',
        commit=True,
    )
    logout_user()
    session.clear()
    new_csrf = get_or_create_csrf_token()
    return jsonify({'message': 'Logged out successfully.', 'csrf_token': new_csrf}), 200


@auth_bp.route('/profile', methods=['PUT'])
@login_required
def update_profile():
    """Allow the authenticated user to update their personal username or email."""
    data = request.get_json(silent=True) or {}
    new_username = (data.get('username') or current_user.username).strip()
    new_email = (data.get('email') or current_user.email).strip().lower()

    ok_user, err_user = validate_username(new_username)
    if not ok_user:
        return jsonify({'error': err_user}), 400

    ok_email, err_email = validate_email(new_email)
    if not ok_email:
        return jsonify({'error': err_email}), 400

    conflict = User.query.filter(
        User.user_id != current_user.user_id,
        or_(User.username == new_username, User.email == new_email),
    ).first()
    if conflict:
        return jsonify({'error': 'Username or email is already in use by another account.'}), 409

    current_user.username = new_username
    current_user.email = new_email
    db.session.commit()

    return jsonify({'message': 'Profile updated successfully.', 'user': current_user.to_dict()}), 200


@auth_bp.route('/change-password', methods=['PUT'])
@login_required
def change_password():
    """Allow the authenticated user to change their password after verifying current password."""
    data = request.get_json(silent=True) or {}
    current_password = data.get('current_password') or ''
    new_password = data.get('new_password') or ''

    if not check_password_hash(current_user.password_hash, current_password):
        return jsonify({'error': 'Current password is incorrect.'}), 400

    if current_password == new_password:
        return jsonify({'error': 'New password must be different from your current password.'}), 400

    ok_pw, err_pw = validate_password_strength(new_password)
    if not ok_pw:
        return jsonify({'error': err_pw}), 400

    current_user.password_hash = generate_password_hash(new_password)
    record_security_log(
        user_id=current_user.user_id,
        attempted_username=current_user.username,
        event_type='Password change',
        ip_address=get_client_ip(),
        description=f"User '{current_user.username}' changed their account password.",
        status='Success',
        severity='Low',
    )
    db.session.commit()

    return jsonify({'message': 'Password updated successfully.'}), 200


@auth_bp.route('/login-history', methods=['GET'])
@login_required
def personal_login_history():
    """Return personal login and account security history for the current user."""
    logs = (
        SecurityLog.query.filter_by(user_id=current_user.user_id)
        .order_by(SecurityLog.timestamp.desc())
        .limit(50)
        .all()
    )
    return jsonify({'logs': [log.to_dict() for log in logs]}), 200
