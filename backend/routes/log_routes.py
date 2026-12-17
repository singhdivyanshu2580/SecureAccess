"""
Security Log Monitoring API endpoints (Administrator and Security Analyst).
Supports search, multi-criteria filtering, pagination, and CSV export.
"""

import csv
import io
from datetime import datetime, timedelta
from flask import Blueprint, Response, jsonify, request
from sqlalchemy import or_

from extensions import db
from models import SecurityLog
from services.security import roles_required

log_bp = Blueprint('logs', __name__, url_prefix='/api/logs')


def _apply_log_filters(query):
    """Apply search, event_type, severity, status, and date range filters."""
    search = (request.args.get('search') or '').strip()
    event_type = (request.args.get('event_type') or '').strip()
    severity = (request.args.get('severity') or '').strip()
    status = (request.args.get('status') or '').strip()
    start_date = (request.args.get('start_date') or '').strip()
    end_date = (request.args.get('end_date') or '').strip()

    if search:
        pattern = f"%{search}%"
        query = query.filter(
            or_(
                SecurityLog.attempted_username.ilike(pattern),
                SecurityLog.ip_address.ilike(pattern),
                SecurityLog.description.ilike(pattern),
            )
        )
    if event_type:
        query = query.filter(SecurityLog.event_type == event_type)
    if severity in ('Low', 'Medium', 'High', 'Critical'):
        query = query.filter(SecurityLog.severity == severity)
    if status in ('Success', 'Failure', 'Blocked', 'Warning'):
        query = query.filter(SecurityLog.status == status)
    if start_date:
        start_dt = datetime.fromisoformat(start_date)
        query = query.filter(SecurityLog.timestamp >= start_dt)
    if end_date:
        end_dt = datetime.fromisoformat(end_date) + timedelta(days=1) - timedelta(seconds=1)
        query = query.filter(SecurityLog.timestamp <= end_dt)

    return query


def _safe_csv_cell(value):
    """Guard against spreadsheet formula injection when exporting CSV."""
    text = str(value if value is not None else '')
    if text and text[0] in ('=', '+', '-', '@'):
        return "'" + text
    return text


@log_bp.route('', methods=['GET'])
@roles_required('admin', 'analyst')
def list_security_logs():
    """Return paginated, filtered security logs."""
    page = max(1, int(request.args.get('page', 1)))
    per_page = min(100, max(1, int(request.args.get('per_page', 25))))

    try:
        query = _apply_log_filters(SecurityLog.query)
    except ValueError:
        return jsonify({'error': 'Invalid date filter format. Use YYYY-MM-DD.'}), 400

    pagination = query.order_by(SecurityLog.timestamp.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )

    event_types = [
        row[0]
        for row in db.session.query(SecurityLog.event_type).distinct().order_by(SecurityLog.event_type).all()
    ]

    return jsonify({
        'logs': [log.to_dict() for log in pagination.items],
        'total': pagination.total,
        'page': pagination.page,
        'pages': pagination.pages,
        'per_page': pagination.per_page,
        'event_types': event_types,
    }), 200


@log_bp.route('/export', methods=['GET'])
@roles_required('admin', 'analyst')
def export_security_logs():
    """Export filtered security logs as a downloadable CSV file."""
    try:
        query = _apply_log_filters(SecurityLog.query)
    except ValueError:
        return jsonify({'error': 'Invalid date filter format. Use YYYY-MM-DD.'}), 400

    logs = query.order_by(SecurityLog.timestamp.desc()).limit(5000).all()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        'Log ID',
        'User ID',
        'Username',
        'Attempted Username',
        'Event Type',
        'IP Address',
        'Status',
        'Severity',
        'Description',
        'Timestamp (UTC)',
    ])
    for log in logs:
        writer.writerow([
            log.log_id,
            log.user_id or '',
            _safe_csv_cell(log.user.username if log.user else ''),
            _safe_csv_cell(log.attempted_username),
            _safe_csv_cell(log.event_type),
            _safe_csv_cell(log.ip_address),
            log.status,
            log.severity,
            _safe_csv_cell(log.description),
            log.timestamp.isoformat() + 'Z' if log.timestamp else '',
        ])

    csv_data = output.getvalue()
    return Response(
        csv_data,
        mimetype='text/csv',
        headers={'Content-Disposition': 'attachment; filename=secureaccess_security_logs.csv'},
    )
