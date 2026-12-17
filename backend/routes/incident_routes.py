"""
Incident Management API endpoints (Administrator and Security Analyst).
Supports creating incidents, full lifecycle transitions, analyst assignment,
chronological investigation notes, containment actions, and report export.
"""

from flask import Blueprint, Response, jsonify, request
from flask_login import current_user
from sqlalchemy import or_

from extensions import db
from models import Alert, Incident, IncidentUpdate, SecurityLog, User, utc_now
from services.logging_service import record_audit_log, record_security_log
from services.security import get_client_ip, roles_required
from services.threat_detection import evaluate_unauthorized_access

incident_bp = Blueprint('incidents', __name__, url_prefix='/api/incidents')

VALID_INCIDENT_STATUSES = ('Open', 'Under Investigation', 'In Progress', 'Resolved', 'Closed')
VALID_SEVERITIES = ('Low', 'Medium', 'High', 'Critical')


@incident_bp.route('', methods=['GET'])
@roles_required('admin', 'analyst')
def list_incidents():
    """List incidents with optional search, status, and severity filters."""
    search = (request.args.get('search') or '').strip()
    status = (request.args.get('status') or '').strip()
    severity = (request.args.get('severity') or '').strip()

    query = Incident.query
    if search:
        pattern = f"%{search}%"
        query = query.filter(
            or_(
                Incident.title.ilike(pattern),
                Incident.threat_category.ilike(pattern),
                Incident.description.ilike(pattern),
            )
        )
    if status in VALID_INCIDENT_STATUSES:
        query = query.filter(Incident.status == status)
    if severity in VALID_SEVERITIES:
        query = query.filter(Incident.severity == severity)

    incidents = query.order_by(Incident.created_at.desc()).all()
    return jsonify({'incidents': [i.to_dict() for i in incidents]}), 200


@incident_bp.route('', methods=['POST'])
@roles_required('admin', 'analyst')
def create_incident():
    """Create a new security incident manually or linked to an alert."""
    data = request.get_json(silent=True) or {}
    title = (data.get('title') or '').strip()
    threat_category = (data.get('threat_category') or 'Suspicious Activity').strip()
    description = (data.get('description') or '').strip()
    severity = (data.get('severity') or 'Medium').strip()
    alert_id = data.get('alert_id')
    affected_user_id = data.get('affected_user_id')
    assigned_to = data.get('assigned_to')

    if not title or not description:
        return jsonify({'error': 'Incident title and description are required.'}), 400
    if severity not in VALID_SEVERITIES:
        return jsonify({'error': 'Invalid severity level.'}), 400

    if alert_id:
        alert = db.session.get(Alert, alert_id)
        if not alert:
            return jsonify({'error': 'Referenced alert not found.'}), 404
        if not affected_user_id:
            affected_user_id = alert.user_id

    if assigned_to:
        assignee = db.session.get(User, assigned_to)
        if not assignee or assignee.role not in ('admin', 'analyst'):
            return jsonify({'error': 'Assigned analyst must be an active administrator or security analyst.'}), 400

    incident = Incident(
        alert_id=alert_id,
        title=title[:200],
        threat_category=threat_category[:100],
        description=description,
        affected_user_id=affected_user_id,
        severity=severity,
        assigned_to=assigned_to or current_user.user_id,
        status='Open',
    )
    db.session.add(incident)
    db.session.flush()

    db.session.add(IncidentUpdate(
        incident_id=incident.incident_id,
        analyst_id=current_user.user_id,
        notes=f"Incident created by {current_user.username}.",
        previous_status=None,
        updated_status='Open',
    ))
    record_audit_log(
        user_id=current_user.user_id,
        action='CREATE_INCIDENT',
        target=f"incident:#{incident.incident_id}",
        previous_value=None,
        updated_value=f"status=Open, severity={severity}",
        description=f"Created incident '{incident.title}' (#{incident.incident_id}).",
    )
    db.session.commit()

    return jsonify({'message': 'Incident created successfully.', 'incident': incident.to_dict(include_updates=True)}), 201


@incident_bp.route('/<int:incident_id>', methods=['GET'])
@roles_required('admin', 'analyst')
def get_incident_detail(incident_id):
    """Fetch complete incident details, chronological updates, and related security logs."""
    incident = db.session.get(Incident, incident_id)
    if not incident:
        return jsonify({'error': 'Incident not found.'}), 404

    related_logs = []
    target_user_id = incident.affected_user_id or (incident.alert.user_id if incident.alert else None)
    target_ip = incident.alert.ip_address if incident.alert else None

    if target_user_id or target_ip:
        log_q = SecurityLog.query
        if target_user_id and target_ip:
            log_q = log_q.filter(or_(SecurityLog.user_id == target_user_id, SecurityLog.ip_address == target_ip))
        elif target_user_id:
            log_q = log_q.filter(SecurityLog.user_id == target_user_id)
        else:
            log_q = log_q.filter(SecurityLog.ip_address == target_ip)
        related_logs = [l.to_dict() for l in log_q.order_by(SecurityLog.timestamp.desc()).limit(20).all()]

    return jsonify({
        'incident': incident.to_dict(include_updates=True),
        'related_logs': related_logs,
    }), 200


@incident_bp.route('/<int:incident_id>', methods=['PUT', 'PATCH'])
@roles_required('admin', 'analyst')
def update_incident(incident_id):
    """Update incident status, severity, assignee, response actions, or resolution."""
    incident = db.session.get(Incident, incident_id)
    if not incident:
        return jsonify({'error': 'Incident not found.'}), 404

    data = request.get_json(silent=True) or {}
    new_status = (data.get('status') or incident.status).strip()
    new_severity = (data.get('severity') or incident.severity).strip()
    assigned_to = data.get('assigned_to', incident.assigned_to)
    response_actions = data.get('response_actions', incident.response_actions)
    resolution = data.get('resolution', incident.resolution)
    note_text = (data.get('notes') or '').strip()

    if new_status not in VALID_INCIDENT_STATUSES:
        return jsonify({'error': 'Invalid incident status.'}), 400
    if new_severity not in VALID_SEVERITIES:
        return jsonify({'error': 'Invalid severity level.'}), 400

    if assigned_to:
        assignee = db.session.get(User, assigned_to)
        if not assignee or assignee.role not in ('admin', 'analyst'):
            return jsonify({'error': 'Assigned analyst must be an administrator or security analyst.'}), 400

    prev_status = incident.status
    prev_severity = incident.severity

    incident.status = new_status
    incident.severity = new_severity
    incident.assigned_to = assigned_to
    incident.response_actions = response_actions
    incident.resolution = resolution

    if new_status in ('Resolved', 'Closed') and incident.resolved_at is None:
        incident.resolved_at = utc_now()
    elif new_status in ('Open', 'Under Investigation', 'In Progress'):
        incident.resolved_at = None

    # Record chronological timeline entry if status changed or notes provided
    summary_parts = []
    if prev_status != new_status:
        summary_parts.append(f"Status changed from '{prev_status}' to '{new_status}'.")
    if prev_severity != new_severity:
        summary_parts.append(f"Severity updated from '{prev_severity}' to '{new_severity}'.")
    if note_text:
        summary_parts.append(note_text)
    if not summary_parts:
        summary_parts.append('Incident details updated.')

    db.session.add(IncidentUpdate(
        incident_id=incident.incident_id,
        analyst_id=current_user.user_id,
        notes=' '.join(summary_parts),
        previous_status=prev_status,
        updated_status=new_status,
    ))

    # Sync linked alert when incident is resolved or closed
    if incident.alert and new_status in ('Resolved', 'Closed') and incident.alert.status != 'False Positive':
        incident.alert.status = 'Resolved'

    audit_action = 'RESOLVE_INCIDENT' if new_status in ('Resolved', 'Closed') and prev_status != new_status else 'UPDATE_INCIDENT'
    record_audit_log(
        user_id=current_user.user_id,
        action=audit_action,
        target=f"incident:#{incident.incident_id}",
        previous_value=f"status={prev_status}, severity={prev_severity}",
        updated_value=f"status={new_status}, severity={new_severity}",
        description=f"Updated incident #{incident.incident_id}: {' '.join(summary_parts)}",
    )
    db.session.commit()

    return jsonify({
        'message': 'Incident updated successfully.',
        'incident': incident.to_dict(include_updates=True),
    }), 200


@incident_bp.route('/<int:incident_id>/notes', methods=['POST'])
@roles_required('admin', 'analyst')
def add_incident_note(incident_id):
    """Append an investigation note to an incident's chronological timeline."""
    incident = db.session.get(Incident, incident_id)
    if not incident:
        return jsonify({'error': 'Incident not found.'}), 404

    data = request.get_json(silent=True) or {}
    notes = (data.get('notes') or '').strip()
    if not notes:
        return jsonify({'error': 'Investigation note text is required.'}), 400

    update = IncidentUpdate(
        incident_id=incident.incident_id,
        analyst_id=current_user.user_id,
        notes=notes,
        previous_status=incident.status,
        updated_status=incident.status,
    )
    db.session.add(update)
    record_audit_log(
        user_id=current_user.user_id,
        action='INCIDENT_INVESTIGATION_NOTE',
        target=f"incident:#{incident.incident_id}",
        previous_value=None,
        updated_value=notes[:250],
        description=f"Added investigation note to incident #{incident.incident_id}.",
    )
    db.session.commit()

    return jsonify({
        'message': 'Investigation note added.',
        'incident': incident.to_dict(include_updates=True),
    }), 201


@incident_bp.route('/<int:incident_id>/disable-account', methods=['POST'])
@roles_required('admin', 'analyst')
def containment_disable_account(incident_id):
    """
    Administrative containment action: disable the affected user account from an incident.
    Strictly enforces Administrator permission even though Analysts can view incidents.
    """
    ip_address = get_client_ip()
    if current_user.role != 'admin':
        record_security_log(
            user_id=current_user.user_id,
            attempted_username=current_user.username,
            event_type='Unauthorized access attempt',
            ip_address=ip_address,
            description=(
                f"User '{current_user.username}' (role: {current_user.role}) attempted administrative "
                f"containment action POST /api/incidents/{incident_id}/disable-account."
            ),
            status='Blocked',
            severity='Medium',
        )
        evaluate_unauthorized_access(current_user, ip_address, f"POST /api/incidents/{incident_id}/disable-account")
        db.session.commit()
        return jsonify({'error': 'Only Administrators can perform account deactivation containment actions.'}), 403

    incident = db.session.get(Incident, incident_id)
    if not incident:
        return jsonify({'error': 'Incident not found.'}), 404
    if not incident.affected_user_id:
        return jsonify({'error': 'This incident has no associated user account.'}), 400

    target_user = db.session.get(User, incident.affected_user_id)
    if not target_user:
        return jsonify({'error': 'Affected user account no longer exists.'}), 404
    if target_user.user_id == current_user.user_id:
        return jsonify({'error': 'You cannot disable your own administrator account.'}), 400

    prev_status = target_user.account_status
    target_user.account_status = 'disabled'

    action_note = f"Containment action executed: Administrator '{current_user.username}' disabled account '{target_user.username}'."
    incident.response_actions = (
        f"{incident.response_actions}\n{action_note}".strip()
        if incident.response_actions
        else action_note
    )

    db.session.add(IncidentUpdate(
        incident_id=incident.incident_id,
        analyst_id=current_user.user_id,
        notes=action_note,
        previous_status=incident.status,
        updated_status=incident.status,
    ))
    record_security_log(
        user_id=target_user.user_id,
        attempted_username=target_user.username,
        event_type='Account deactivation',
        ip_address=ip_address,
        description=action_note,
        status='Warning',
        severity='Medium',
    )
    record_audit_log(
        user_id=current_user.user_id,
        action='INCIDENT_CONTAINMENT_DISABLE_USER',
        target=f"user:{target_user.username} (via incident:#{incident.incident_id})",
        previous_value=prev_status,
        updated_value='disabled',
        description=action_note,
    )
    db.session.commit()

    return jsonify({
        'message': f"Account '{target_user.username}' disabled as containment action.",
        'incident': incident.to_dict(include_updates=True),
    }), 200


@incident_bp.route('/<int:incident_id>/export', methods=['GET'])
@roles_required('admin', 'analyst')
def export_incident_report(incident_id):
    """Export an incident report as a downloadable text summary."""
    incident = db.session.get(Incident, incident_id)
    if not incident:
        return jsonify({'error': 'Incident not found.'}), 404

    data = incident.to_dict(include_updates=True)
    lines = [
        '====================================================================',
        'SECUREACCESS - SECURITY INCIDENT REPORT',
        '====================================================================',
        f"Incident ID      : #{data['incident_id']}",
        f"Title            : {data['title']}",
        f"Threat Category  : {data['threat_category']}",
        f"Severity         : {data['severity']}",
        f"Current Status   : {data['status']}",
        f"Related Alert ID : {data['alert_id'] or 'N/A'}",
        f"Affected Account : {data['affected_account']}",
        f"Assigned Analyst : {data['assigned_analyst']}",
        f"Created At (UTC) : {data['created_at']}",
        f"Resolved At (UTC): {data['resolved_at'] or 'Not yet resolved'}",
        '',
        '--- Description ---',
        data['description'],
        '',
        '--- Response & Containment Actions ---',
        data['response_actions'] or 'None documented.',
        '',
        '--- Resolution Summary ---',
        data['resolution'] or 'Pending resolution.',
        '',
        '--- Chronological Investigation Timeline ---',
    ]
    for upd in data.get('updates', []):
        lines.append(
            f"[{upd['timestamp']}] ({upd['analyst_name']}) "
            f"[{upd['previous_status'] or 'New'} -> {upd['updated_status']}]: {upd['notes']}"
        )
    lines.append('====================================================================')

    report_text = '\n'.join(lines)
    return Response(
        report_text,
        mimetype='text/plain',
        headers={'Content-Disposition': f'attachment; filename=incident_{incident_id}_report.txt'},
    )
