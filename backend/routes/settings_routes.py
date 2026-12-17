"""
Threat Detection Rule Configuration API endpoints (Administrator only).
"""

from flask import Blueprint, jsonify, request
from flask_login import current_user

from extensions import db
from models import DetectionRule
from services.logging_service import record_audit_log
from services.security import roles_required
from services.threat_detection import ensure_default_rules

settings_bp = Blueprint('settings', __name__, url_prefix='/api/settings')

VALID_SEVERITIES = ('Low', 'Medium', 'High', 'Critical')


@settings_bp.route('/rules', methods=['GET'])
@roles_required('admin')
def list_detection_rules():
    """Return all configurable threat detection rules."""
    ensure_default_rules()
    rules = DetectionRule.query.order_by(DetectionRule.rule_id.asc()).all()
    return jsonify({'rules': [r.to_dict() for r in rules]}), 200


@settings_bp.route('/rules/<int:rule_id>', methods=['PUT'])
@roles_required('admin')
def update_detection_rule(rule_id):
    """Update threshold, time window, severity, or enabled state of a detection rule."""
    rule = db.session.get(DetectionRule, rule_id)
    if not rule:
        return jsonify({'error': 'Detection rule not found.'}), 404

    data = request.get_json(silent=True) or {}

    try:
        threshold = int(data.get('threshold', rule.threshold))
        time_window = int(data.get('time_window', rule.time_window))
    except (TypeError, ValueError):
        return jsonify({'error': 'Threshold and time window must be valid integers.'}), 400

    if threshold < 1 or threshold > 1000:
        return jsonify({'error': 'Threshold must be between 1 and 1000.'}), 400
    if time_window < 10 or time_window > 86400:
        return jsonify({'error': 'Time window must be between 10 seconds and 86400 seconds (24h).'}), 400

    severity = (data.get('severity') or rule.severity).strip()
    if severity not in VALID_SEVERITIES:
        return jsonify({'error': 'Severity must be Low, Medium, High, or Critical.'}), 400

    enabled = bool(data.get('enabled', rule.enabled))

    prev_val = f"threshold={rule.threshold}, window={rule.time_window}s, severity={rule.severity}, enabled={rule.enabled}"
    new_val = f"threshold={threshold}, window={time_window}s, severity={severity}, enabled={enabled}"

    rule.threshold = threshold
    rule.time_window = time_window
    rule.severity = severity
    rule.enabled = enabled

    record_audit_log(
        user_id=current_user.user_id,
        action='UPDATE_DETECTION_RULE',
        target=f"rule:{rule.rule_name} (#{rule.rule_id})",
        previous_value=prev_val,
        updated_value=new_val,
        description=f"Administrator '{current_user.username}' updated detection rule '{rule.rule_name}'.",
    )
    db.session.commit()

    return jsonify({'message': 'Detection rule updated.', 'rule': rule.to_dict()}), 200
