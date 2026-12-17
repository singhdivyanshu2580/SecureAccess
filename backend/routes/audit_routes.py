"""
Audit Log retrieval API endpoints (Administrator and Security Analyst - Read-Only).
Audit logs cannot be created, modified, or deleted via external API calls.
"""

from datetime import datetime, timedelta
from flask import Blueprint, jsonify, request
from sqlalchemy import or_

from extensions import db
from models import AuditLog, User
from services.security import roles_required

audit_bp = Blueprint('audit_logs', __name__, url_prefix='/api/audit-logs')


@audit_bp.route('', methods=['GET'])
@roles_required('admin', 'analyst')
def list_audit_logs():
    """Retrieve paginated, read-only audit trail entries."""
    search = (request.args.get('search') or '').strip()
    action = (request.args.get('action') or '').strip()
    start_date = (request.args.get('start_date') or '').strip()
    end_date = (request.args.get('end_date') or '').strip()
    page = max(1, int(request.args.get('page', 1)))
    per_page = min(100, max(1, int(request.args.get('per_page', 25))))

    query = AuditLog.query.outerjoin(User, AuditLog.user_id == User.user_id)
    if search:
        pattern = f"%{search}%"
        query = query.filter(
            or_(
                AuditLog.target.ilike(pattern),
                AuditLog.description.ilike(pattern),
                AuditLog.action.ilike(pattern),
                User.username.ilike(pattern),
            )
        )
    if action:
        query = query.filter(AuditLog.action == action)

    try:
        if start_date:
            query = query.filter(AuditLog.timestamp >= datetime.fromisoformat(start_date))
        if end_date:
            end_dt = datetime.fromisoformat(end_date) + timedelta(days=1) - timedelta(seconds=1)
            query = query.filter(AuditLog.timestamp <= end_dt)
    except ValueError:
        return jsonify({'error': 'Invalid date format. Use YYYY-MM-DD.'}), 400

    pagination = query.order_by(AuditLog.timestamp.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    actions = [
        row[0]
        for row in db.session.query(AuditLog.action).distinct().order_by(AuditLog.action).all()
    ]

    return jsonify({
        'audit_logs': [a.to_dict() for a in pagination.items],
        'total': pagination.total,
        'page': pagination.page,
        'pages': pagination.pages,
        'actions': actions,
    }), 200
