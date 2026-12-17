"""
User Management API endpoints (Administrator RBAC enforced).
Supports listing, filtering, adding, editing, role assignment,
account activation/deactivation, lifting temporary restrictions, and password resets.
"""

from flask import Blueprint, jsonify, request
from flask_login import current_user
from sqlalchemy import or_
from werkzeug.security import generate_password_hash

from extensions import db
from models import User
from services.logging_service import record_audit_log, record_security_log
from services.security import (
    get_client_ip,
    roles_required,
    validate_email,
    validate_password_strength,
    validate_username,
)
from services.threat_detection import evaluate_privilege_modification

user_bp = Blueprint('users', __name__, url_prefix='/api/users')

VALID_ROLES = ('admin', 'analyst', 'user')
VALID_STATUSES = ('active', 'disabled', 'restricted')


@user_bp.route('/analysts', methods=['GET'])
@roles_required('admin', 'analyst')
def list_assignable_analysts():
    """Return active admin/analyst accounts for incident assignment dropdowns."""
    staff = (
        User.query.filter(User.role.in_(['admin', 'analyst']), User.account_status == 'active')
        .order_by(User.username.asc())
        .all()
    )
    return jsonify({
        'analysts': [
            {'user_id': u.user_id, 'username': u.username, 'role': u.role}
            for u in staff
        ]
    }), 200


@user_bp.route('', methods=['GET'])
@roles_required('admin')
def list_users():
    """List users with optional search, role, and account status filters."""
    search = (request.args.get('search') or '').strip()
    role = (request.args.get('role') or '').strip()
    status = (request.args.get('status') or '').strip()

    query = User.query
    if search:
        pattern = f"%{search}%"
        query = query.filter(or_(User.username.ilike(pattern), User.email.ilike(pattern)))
    if role in VALID_ROLES:
        query = query.filter(User.role == role)
    if status in VALID_STATUSES:
        query = query.filter(User.account_status == status)

    users = query.order_by(User.created_at.desc()).all()
    return jsonify({'users': [u.to_dict() for u in users]}), 200


@user_bp.route('', methods=['POST'])
@roles_required('admin')
def create_user():
    """Create a new user account as an Administrator."""
    data = request.get_json(silent=True) or {}
    username = (data.get('username') or '').strip()
    email = (data.get('email') or '').strip().lower()
    password = data.get('password') or ''
    role = (data.get('role') or 'user').strip().lower()
    account_status = (data.get('account_status') or 'active').strip().lower()

    ok_user, err_user = validate_username(username)
    if not ok_user:
        return jsonify({'error': err_user}), 400
    ok_email, err_email = validate_email(email)
    if not ok_email:
        return jsonify({'error': err_email}), 400
    ok_pw, err_pw = validate_password_strength(password)
    if not ok_pw:
        return jsonify({'error': err_pw}), 400
    if role not in VALID_ROLES:
        return jsonify({'error': 'Invalid role specified.'}), 400
    if account_status not in ('active', 'disabled'):
        return jsonify({'error': 'Initial account status must be active or disabled.'}), 400

    existing = User.query.filter(or_(User.username == username, User.email == email)).first()
    if existing:
        return jsonify({'error': 'Username or email is already registered.'}), 409

    new_user = User(
        username=username,
        email=email,
        password_hash=generate_password_hash(password),
        role=role,
        account_status=account_status,
    )
    db.session.add(new_user)
    db.session.flush()

    ip_address = get_client_ip()
    record_security_log(
        user_id=new_user.user_id,
        attempted_username=new_user.username,
        event_type='User registration',
        ip_address=ip_address,
        description=f"Administrator '{current_user.username}' created account '{new_user.username}' with role '{role}'.",
        status='Success',
        severity='Low',
    )
    record_audit_log(
        user_id=current_user.user_id,
        action='CREATE_USER',
        target=f"user:{new_user.username} (#{new_user.user_id})",
        previous_value=None,
        updated_value=f"role={role}, status={account_status}",
        description=f"Created user '{new_user.username}' with role '{role}' and status '{account_status}'.",
    )
    db.session.commit()

    return jsonify({'message': 'User created successfully.', 'user': new_user.to_dict()}), 201


@user_bp.route('/<int:user_id>', methods=['PUT'])
@roles_required('admin')
def update_user(user_id):
    """Update user details (username, email, role)."""
    target_user = db.session.get(User, user_id)
    if not target_user:
        return jsonify({'error': 'User not found.'}), 404

    data = request.get_json(silent=True) or {}
    new_username = (data.get('username') or target_user.username).strip()
    new_email = (data.get('email') or target_user.email).strip().lower()
    new_role = (data.get('role') or target_user.role).strip().lower()

    ok_user, err_user = validate_username(new_username)
    if not ok_user:
        return jsonify({'error': err_user}), 400
    ok_email, err_email = validate_email(new_email)
    if not ok_email:
        return jsonify({'error': err_email}), 400
    if new_role not in VALID_ROLES:
        return jsonify({'error': 'Invalid role specified.'}), 400

    if target_user.user_id == current_user.user_id and new_role != 'admin':
        return jsonify({'error': 'You cannot remove your own administrator role.'}), 400

    conflict = User.query.filter(
        User.user_id != user_id,
        or_(User.username == new_username, User.email == new_email),
    ).first()
    if conflict:
        return jsonify({'error': 'Username or email is already used by another account.'}), 409

    old_snapshot = f"username={target_user.username}, email={target_user.email}, role={target_user.role}"
    prev_role = target_user.role

    target_user.username = new_username
    target_user.email = new_email
    target_user.role = new_role

    record_audit_log(
        user_id=current_user.user_id,
        action='UPDATE_USER',
        target=f"user:{target_user.username} (#{target_user.user_id})",
        previous_value=old_snapshot,
        updated_value=f"username={new_username}, email={new_email}, role={new_role}",
        description=f"Updated account details for '{target_user.username}'.",
    )

    if prev_role != new_role:
        ip_address = get_client_ip()
        record_security_log(
            user_id=target_user.user_id,
            attempted_username=target_user.username,
            event_type='User role modification',
            ip_address=ip_address,
            description=(
                f"Administrator '{current_user.username}' changed role for "
                f"'{target_user.username}' from '{prev_role}' to '{new_role}'."
            ),
            status='Warning',
            severity='Medium',
        )
        evaluate_privilege_modification(current_user, target_user, prev_role, new_role, ip_address)

    db.session.commit()
    return jsonify({'message': 'User updated successfully.', 'user': target_user.to_dict()}), 200


@user_bp.route('/<int:user_id>/role', methods=['PATCH'])
@roles_required('admin')
def change_user_role(user_id):
    """Assign or modify a user's RBAC role."""
    target_user = db.session.get(User, user_id)
    if not target_user:
        return jsonify({'error': 'User not found.'}), 404

    data = request.get_json(silent=True) or {}
    new_role = (data.get('role') or '').strip().lower()
    if new_role not in VALID_ROLES:
        return jsonify({'error': 'Role must be admin, analyst, or user.'}), 400

    if target_user.user_id == current_user.user_id and new_role != 'admin':
        return jsonify({'error': 'Administrators cannot demote their own active account.'}), 400

    prev_role = target_user.role
    if prev_role == new_role:
        return jsonify({'message': 'User already has this role.', 'user': target_user.to_dict()}), 200

    target_user.role = new_role
    ip_address = get_client_ip()

    record_security_log(
        user_id=target_user.user_id,
        attempted_username=target_user.username,
        event_type='User role modification',
        ip_address=ip_address,
        description=(
            f"Administrator '{current_user.username}' modified role of '{target_user.username}' "
            f"from '{prev_role}' to '{new_role}'."
        ),
        status='Warning',
        severity='Medium',
    )
    record_audit_log(
        user_id=current_user.user_id,
        action='ROLE_CHANGE',
        target=f"user:{target_user.username} (#{target_user.user_id})",
        previous_value=prev_role,
        updated_value=new_role,
        description=f"Changed role of '{target_user.username}' from '{prev_role}' to '{new_role}'.",
    )
    evaluate_privilege_modification(current_user, target_user, prev_role, new_role, ip_address)
    db.session.commit()

    return jsonify({'message': 'Role updated successfully.', 'user': target_user.to_dict()}), 200


@user_bp.route('/<int:user_id>/status', methods=['PATCH'])
@roles_required('admin')
def change_user_status(user_id):
    """Activate or deactivate (disable) a user account."""
    target_user = db.session.get(User, user_id)
    if not target_user:
        return jsonify({'error': 'User not found.'}), 404

    data = request.get_json(silent=True) or {}
    new_status = (data.get('account_status') or '').strip().lower()
    if new_status not in ('active', 'disabled'):
        return jsonify({'error': 'Account status must be active or disabled.'}), 400

    if target_user.user_id == current_user.user_id and new_status == 'disabled':
        return jsonify({'error': 'You cannot disable your own administrator account.'}), 400

    prev_status = target_user.account_status
    target_user.account_status = new_status
    if new_status == 'active':
        target_user.restricted_until = None

    event_type = 'Account activation' if new_status == 'active' else 'Account deactivation'
    audit_action = 'ACTIVATE_ACCOUNT' if new_status == 'active' else 'DISABLE_ACCOUNT'
    ip_address = get_client_ip()

    record_security_log(
        user_id=target_user.user_id,
        attempted_username=target_user.username,
        event_type=event_type,
        ip_address=ip_address,
        description=f"Administrator '{current_user.username}' set account '{target_user.username}' status to '{new_status}'.",
        status='Success' if new_status == 'active' else 'Warning',
        severity='Low' if new_status == 'active' else 'Medium',
    )
    record_audit_log(
        user_id=current_user.user_id,
        action=audit_action,
        target=f"user:{target_user.username} (#{target_user.user_id})",
        previous_value=prev_status,
        updated_value=new_status,
        description=f"Updated account status of '{target_user.username}' from '{prev_status}' to '{new_status}'.",
    )
    db.session.commit()

    return jsonify({'message': f"Account {new_status} successfully.", 'user': target_user.to_dict()}), 200


@user_bp.route('/<int:user_id>/unrestrict', methods=['PATCH'])
@roles_required('admin')
def unrestrict_user(user_id):
    """Remove temporary login restriction on a restricted account."""
    target_user = db.session.get(User, user_id)
    if not target_user:
        return jsonify({'error': 'User not found.'}), 404

    prev_status = target_user.account_status
    target_user.account_status = 'active'
    target_user.restricted_until = None

    record_security_log(
        user_id=target_user.user_id,
        attempted_username=target_user.username,
        event_type='Account activation',
        ip_address=get_client_ip(),
        description=f"Administrator '{current_user.username}' lifted temporary restriction for '{target_user.username}'.",
        status='Success',
        severity='Low',
    )
    record_audit_log(
        user_id=current_user.user_id,
        action='REMOVE_RESTRICTION',
        target=f"user:{target_user.username} (#{target_user.user_id})",
        previous_value=prev_status,
        updated_value='active',
        description=f"Removed temporary account restriction for '{target_user.username}'.",
    )
    db.session.commit()

    return jsonify({'message': 'Temporary restriction removed.', 'user': target_user.to_dict()}), 200


@user_bp.route('/<int:user_id>/reset-password', methods=['POST'])
@roles_required('admin')
def admin_reset_password(user_id):
    """Allow an administrator to initiate a password reset for a user."""
    target_user = db.session.get(User, user_id)
    if not target_user:
        return jsonify({'error': 'User not found.'}), 404

    data = request.get_json(silent=True) or {}
    new_password = data.get('new_password') or ''
    ok_pw, err_pw = validate_password_strength(new_password)
    if not ok_pw:
        return jsonify({'error': err_pw}), 400

    target_user.password_hash = generate_password_hash(new_password)
    record_security_log(
        user_id=target_user.user_id,
        attempted_username=target_user.username,
        event_type='Password change',
        ip_address=get_client_ip(),
        description=f"Administrator '{current_user.username}' reset password for '{target_user.username}'.",
        status='Warning',
        severity='Medium',
    )
    record_audit_log(
        user_id=current_user.user_id,
        action='ADMIN_PASSWORD_RESET',
        target=f"user:{target_user.username} (#{target_user.user_id})",
        previous_value=None,
        updated_value='password_reset',
        description=f"Administrator initiated password reset for '{target_user.username}'.",
    )
    db.session.commit()

    return jsonify({'message': f"Password reset successfully for '{target_user.username}'."}), 200
