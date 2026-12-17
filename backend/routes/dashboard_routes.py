"""
Dashboard statistics, chart data, and header alert notification endpoints.
"""

from collections import defaultdict
from datetime import datetime, timedelta
from flask import Blueprint, jsonify, request
from sqlalchemy import or_

from models import Alert, Incident, IncidentUpdate, SecurityLog, User, utc_now
from services.security import roles_required

dashboard_bp = Blueprint('dashboard', __name__, url_prefix='/api/dashboard')


def _parse_date_range(range_param, start_str, end_str):
    """Compute (start_dt, end_dt, bucket_by_hour) from query parameters."""
    now = utc_now()
    if start_str or end_str:
        start_dt = datetime.fromisoformat(start_str) if start_str else None
        end_dt = (datetime.fromisoformat(end_str) + timedelta(days=1) - timedelta(seconds=1)) if end_str else now
        span_hours = ((end_dt - start_dt).total_seconds() / 3600) if start_dt else 24 * 30
        return start_dt, end_dt, span_hours <= 48

    mapping = {
        '24h': (now - timedelta(hours=24), now, True),
        '7d': (now - timedelta(days=7), now, False),
        '30d': (now - timedelta(days=30), now, False),
        'all': (None, now, False),
    }
    return mapping.get(range_param, mapping['7d'])


@dashboard_bp.route('/notifications', methods=['GET'])
@roles_required('admin', 'analyst')
def get_notifications():
    """Return count and preview of newly generated unread ('New') threat alerts."""
    new_count = Alert.query.filter_by(status='New').count()
    latest_new = (
        Alert.query.filter_by(status='New')
        .order_by(Alert.created_at.desc())
        .limit(5)
        .all()
    )
    return jsonify({
        'new_alerts_count': new_count,
        'alerts': [a.to_dict() for a in latest_new],
    }), 200


@dashboard_bp.route('/stats', methods=['GET'])
@roles_required('admin', 'analyst')
def get_dashboard_stats():
    """Aggregate real database statistics and chart series for the SOC dashboard."""
    range_param = request.args.get('range', '7d')
    start_str = request.args.get('start_date')
    end_str = request.args.get('end_date')

    try:
        start_dt, end_dt, bucket_by_hour = _parse_date_range(range_param, start_str, end_str)
    except ValueError:
        return jsonify({'error': 'Invalid date format. Use YYYY-MM-DD.'}), 400

    # User summary counts (current state)
    total_users = User.query.count()
    active_users = User.query.filter_by(account_status='active').count()
    disabled_or_restricted = User.query.filter(
        User.account_status.in_(['disabled', 'restricted'])
    ).count()

    # Security logs within selected date range
    log_query = SecurityLog.query
    alert_query = Alert.query
    incident_query = Incident.query

    if start_dt:
        log_query = log_query.filter(SecurityLog.timestamp >= start_dt)
        alert_query = alert_query.filter(Alert.created_at >= start_dt)
        incident_query = incident_query.filter(Incident.created_at >= start_dt)
    if end_dt:
        log_query = log_query.filter(SecurityLog.timestamp <= end_dt)
        alert_query = alert_query.filter(Alert.created_at <= end_dt)
        incident_query = incident_query.filter(Incident.created_at <= end_dt)

    logs = log_query.order_by(SecurityLog.timestamp.asc()).all()
    alerts = alert_query.order_by(Alert.created_at.desc()).all()
    incidents = incident_query.all()

    successful_logins = sum(1 for l in logs if l.event_type == 'Successful login')
    failed_logins = sum(
        1 for l in logs if l.event_type in ('Failed login', 'Disabled account login attempt')
    )
    total_alerts = len(alerts)
    open_incidents = sum(1 for i in incidents if i.status in ('Open', 'Under Investigation', 'In Progress'))
    resolved_incidents = sum(1 for i in incidents if i.status in ('Resolved', 'Closed'))

    # Time-series aggregation for Login Comparison (Bar) & Security Event Trends (Line)
    login_buckets = defaultdict(lambda: {'successful': 0, 'failed': 0})
    trend_buckets = defaultdict(lambda: {'total_events': 0, 'high_severity': 0})

    fmt = '%m-%d %H:00' if bucket_by_hour else '%Y-%m-%d'
    for log in logs:
        label = log.timestamp.strftime(fmt)
        trend_buckets[label]['total_events'] += 1
        if log.severity in ('High', 'Critical'):
            trend_buckets[label]['high_severity'] += 1
        if log.event_type == 'Successful login':
            login_buckets[label]['successful'] += 1
        elif log.event_type in ('Failed login', 'Disabled account login attempt'):
            login_buckets[label]['failed'] += 1

    sorted_labels = sorted(set(login_buckets.keys()) | set(trend_buckets.keys()))
    login_comparison = [
        {
            'label': label,
            'successful': login_buckets[label]['successful'],
            'failed': login_buckets[label]['failed'],
        }
        for label in sorted_labels
    ]
    event_trends = [
        {
            'label': label,
            'total_events': trend_buckets[label]['total_events'],
            'high_severity': trend_buckets[label]['high_severity'],
        }
        for label in sorted_labels
    ]

    # Threat severity distribution (Doughnut)
    severity_counts = {'Low': 0, 'Medium': 0, 'High': 0, 'Critical': 0}
    for alert in alerts:
        if alert.severity in severity_counts:
            severity_counts[alert.severity] += 1
    severity_distribution = [{'name': k, 'value': v} for k, v in severity_counts.items()]

    # Incident status distribution (Pie)
    status_counts = {
        'Open': 0,
        'Under Investigation': 0,
        'In Progress': 0,
        'Resolved': 0,
        'Closed': 0,
    }
    for inc in incidents:
        if inc.status in status_counts:
            status_counts[inc.status] += 1
    incident_status_distribution = [{'name': k, 'value': v} for k, v in status_counts.items()]

    # Recent activity feeds
    recent_alerts = [a.to_dict() for a in alerts[:6]]
    latest_logins = [
        l.to_dict()
        for l in SecurityLog.query.filter(
            or_(
                SecurityLog.event_type == 'Successful login',
                SecurityLog.event_type == 'Failed login',
                SecurityLog.event_type == 'Disabled account login attempt',
                SecurityLog.event_type == 'Account restriction',
            )
        )
        .order_by(SecurityLog.timestamp.desc())
        .limit(8)
        .all()
    ]
    recent_updates_rows = (
        IncidentUpdate.query.order_by(IncidentUpdate.timestamp.desc()).limit(6).all()
    )
    recent_incident_updates = []
    for upd in recent_updates_rows:
        item = upd.to_dict()
        item['incident_title'] = upd.incident.title if upd.incident else f"Incident #{upd.incident_id}"
        recent_incident_updates.append(item)

    return jsonify({
        'summary': {
            'total_users': total_users,
            'active_users': active_users,
            'disabled_or_restricted_users': disabled_or_restricted,
            'successful_logins': successful_logins,
            'failed_logins': failed_logins,
            'total_alerts': total_alerts,
            'open_incidents': open_incidents,
            'resolved_incidents': resolved_incidents,
            'new_alerts_count': Alert.query.filter_by(status='New').count(),
        },
        'charts': {
            'login_comparison': login_comparison,
            'event_trends': event_trends,
            'severity_distribution': severity_distribution,
            'incident_status_distribution': incident_status_distribution,
        },
        'feeds': {
            'recent_alerts': recent_alerts,
            'latest_logins': latest_logins,
            'recent_incident_updates': recent_incident_updates,
        },
    }), 200
