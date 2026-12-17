"""
Threat Alert Management API endpoints (Administrator and Security Analyst).
Supports viewing alerts, inspecting correlated security logs, updating alert statuses,
adding investigation notes, and escalating alerts into incidents.
"""

from datetime import timedelta
from flask import Blueprint, jsonify, request
from flask_login import current_user
from sqlalchemy import or_

from extensions import db
from models import Alert, Incident, IncidentUpdate, SecurityLog
from services.logging_service import record_audit_log
from services.security import roles_required

alert_bp = Blueprint('alerts', __name__, url_prefix='/api/alerts')

VALID_ALERT_STATUSES = ('New', 'Acknowledged', 'Under Investigation', 'False Positive', 'Resolved')
VALID_SEVERITIES = ('Low', 'Medium', 'High', 'Critical')


@alert_bp.route('', methods=['GET'])
@roles_required('admin', 'analyst')
def list_alerts():
    """List threat alerts with optional search, severity, and status filters."""
    search = (request.args.get('search') or '').strip()
    severity = (request.args.get('severity') or '').strip()
    status = (request.args.get('status') or '').strip()
    threat_type = (request.args.get('threat_type') or '').strip()

    query = Alert.query
    if search:
        pattern = f"%{search}%"
        query = query.filter(
            or_(
                Alert.threat_type.ilike(pattern),
                Alert.description.ilike(pattern),
                Alert.ip_address.ilike(pattern),
            )
        )
    if severity in VALID_SEVERITIES:
        query = query.filter(Alert.severity == severity)
    if status in VALID_ALERT_STATUSES:
        query = query.filter(Alert.status == status)
    if threat_type:
        query = query.filter(Alert.threat_type == threat_type)

    alerts = query.order_by(Alert.created_at.desc()).all()
    return jsonify({'alerts': [a.to_dict() for a in alerts]}), 200


@alert_bp.route('/<int:alert_id>', methods=['GET'])
@roles_required('admin', 'analyst')
def get_alert_detail(alert_id):
    """Retrieve complete alert details along with related security logs and linked incidents."""
    alert = db.session.get(Alert, alert_id)
    if not alert:
        return jsonify({'error': 'Alert not found.'}), 404

    window_start = alert.created_at - timedelta(hours=2)
    window_end = alert.created_at + timedelta(hours=1)
    log_query = SecurityLog.query.filter(
        SecurityLog.timestamp >= window_start,
        SecurityLog.timestamp <= window_end,
    )
    if alert.user_id is not None:
        log_query = log_query.filter(
            or_(SecurityLog.user_id == alert.user_id, SecurityLog.ip_address == alert.ip_address)
        )
    else:
        log_query = log_query.filter(SecurityLog.ip_address == alert.ip_address)

    related_logs = log_query.order_by(SecurityLog.timestamp.desc()).limit(25).all()
    linked_incidents = Incident.query.filter_by(alert_id=alert.alert_id).order_by(Incident.created_at.desc()).all()

    return jsonify({
        'alert': alert.to_dict(),
        'related_logs': [l.to_dict() for l in related_logs],
        'linked_incidents': [i.to_dict() for i in linked_incidents],
    }), 200


@alert_bp.route('/<int:alert_id>/status', methods=['PATCH'])
@roles_required('admin', 'analyst')
def update_alert_status(alert_id):
    """Update alert status (Acknowledge, Investigate, False Positive, Resolve) and notes."""
    alert = db.session.get(Alert, alert_id)
    if not alert:
        return jsonify({'error': 'Alert not found.'}), 404

    data = request.get_json(silent=True) or {}
    new_status = (data.get('status') or alert.status).strip()
    notes = data.get('investigation_notes')

    if new_status not in VALID_ALERT_STATUSES:
        return jsonify({'error': 'Invalid alert status.'}), 400

    prev_status = alert.status
    alert.status = new_status
    if notes is not None:
        alert.investigation_notes = notes.strip()

    record_audit_log(
        user_id=current_user.user_id,
        action='ALERT_STATUS_UPDATE',
        target=f"alert:#{alert.alert_id} ({alert.threat_type})",
        previous_value=prev_status,
        updated_value=new_status,
        description=(
            f"Updated alert #{alert.alert_id} status from '{prev_status}' to '{new_status}'."
            + (f" Notes recorded." if notes else '')
        ),
    )
    db.session.commit()

    return jsonify({'message': 'Alert updated successfully.', 'alert': alert.to_dict()}), 200


@alert_bp.route('/<int:alert_id>/escalate', methods=['POST'])
@roles_required('admin', 'analyst')
def escalate_alert_to_incident(alert_id):
    """Escalate a threat alert into a tracked security incident."""
    alert = db.session.get(Alert, alert_id)
    if not alert:
        return jsonify({'error': 'Alert not found.'}), 404

    data = request.get_json(silent=True) or {}
    title = (data.get('title') or f"Escalated: {alert.threat_type} (Alert #{alert.alert_id})").strip()
    description = (data.get('description') or alert.description).strip()
    severity = (data.get('severity') or alert.severity).strip()
    assigned_to = data.get('assigned_to')

    if severity not in VALID_SEVERITIES:
        return jsonify({'error': 'Invalid severity level.'}), 400

    incident = Incident(
        alert_id=alert.alert_id,
        title=title[:200],
        threat_category=alert.threat_type,
        description=description,
        affected_user_id=alert.user_id,
        severity=severity,
        assigned_to=assigned_to if assigned_to else current_user.user_id,
        status='Open',
    )
    db.session.add(incident)
    db.session.flush()

    initial_update = IncidentUpdate(
        incident_id=incident.incident_id,
        analyst_id=current_user.user_id,
        notes=f"Incident escalated from Threat Alert #{alert.alert_id} ({alert.threat_type}).",
        previous_status=None,
        updated_status='Open',
    )
    db.session.add(initial_update)

    prev_alert_status = alert.status
    if alert.status in ('New', 'Acknowledged'):
        alert.status = 'Under Investigation'

    record_audit_log(
        user_id=current_user.user_id,
        action='ESCALATE_ALERT',
        target=f"incident:#{incident.incident_id} from alert:#{alert.alert_id}",
        previous_value=prev_alert_status,
        updated_value=f"incident_status=Open, alert_status={alert.status}",
        description=f"Escalated alert #{alert.alert_id} ('{alert.threat_type}') into incident #{incident.incident_id}.",
    )
    db.session.commit()

    return jsonify({
        'message': 'Alert escalated into security incident.',
        'incident': incident.to_dict(include_updates=True),
        'alert': alert.to_dict(),
    }), 201
