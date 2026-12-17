"""
Rule-Based Threat Detection Engine for SecureAccess.
Analyzes application security events using configurable detection thresholds
and prevents duplicate alert flooding within active detection windows.

Note: Matches represent suspicious activities requiring analyst investigation,
not automatically confirmed cyberattacks.
"""

from datetime import timedelta
from flask import current_app
from extensions import db
from models import Alert, DetectionRule, SecurityLog, utc_now
from services.logging_service import record_security_log

DEFAULT_RULES = [
    {
        'rule_key': 'brute_force',
        'rule_name': 'Suspected Brute-Force Attack',
        'description': (
            'Triggers when repeated failed login attempts occur for the same account '
            'within the configured window and temporarily restricts login.'
        ),
        'threshold': 5,
        'time_window': 300,
        'severity': 'High',
        'enabled': True,
    },
    {
        'rule_key': 'unauthorized_access',
        'rule_name': 'Unauthorized Access Attempt',
        'description': (
            'Triggers when a normal user attempts to access an administrator or '
            'analyst restricted API endpoint or resource.'
        ),
        'threshold': 1,
        'time_window': 300,
        'severity': 'Medium',
        'enabled': True,
    },
    {
        'rule_key': 'repeated_access_violations',
        'rule_name': 'Repeated Access Violations',
        'description': (
            'Triggers when a user attempts to access restricted resources multiple '
            'times within the configured time window.'
        ),
        'threshold': 3,
        'time_window': 600,
        'severity': 'High',
        'enabled': True,
    },
    {
        'rule_key': 'suspicious_successful_login',
        'rule_name': 'Suspicious Successful Login',
        'description': (
            'Triggers when a successful login occurs shortly after multiple failed '
            'login attempts for the same account.'
        ),
        'threshold': 3,
        'time_window': 900,
        'severity': 'Medium',
        'enabled': True,
    },
    {
        'rule_key': 'privilege_modification',
        'rule_name': 'Privilege Modification',
        'description': (
            'Triggers whenever a user role is changed, generating an audit trail '
            'entry and administrator alert notification.'
        ),
        'threshold': 1,
        'time_window': 60,
        'severity': 'Medium',
        'enabled': True,
    },
    {
        'rule_key': 'disabled_account_activity',
        'rule_name': 'Disabled Account Activity',
        'description': (
            'Triggers when login is attempted using a disabled account, denying '
            'authentication and logging the event.'
        ),
        'threshold': 1,
        'time_window': 300,
        'severity': 'Medium',
        'enabled': True,
    },
]

OPEN_ALERT_STATUSES = ('New', 'Acknowledged', 'Under Investigation')


def ensure_default_rules():
    """Insert default detection rules if they are missing from the database."""
    existing_keys = {r.rule_key for r in DetectionRule.query.all()}
    created = False
    for rule_def in DEFAULT_RULES:
        if rule_def['rule_key'] not in existing_keys:
            db.session.add(DetectionRule(**rule_def))
            created = True
    if created:
        db.session.commit()


def _get_rule(rule_key):
    """Fetch an enabled detection rule by key, ensuring defaults exist if empty."""
    rule = DetectionRule.query.filter_by(rule_key=rule_key).first()
    if not rule:
        ensure_default_rules()
        rule = DetectionRule.query.filter_by(rule_key=rule_key).first()
    if not rule or not rule.enabled:
        return None
    return rule


def _create_deduplicated_alert(user_id, threat_type, severity, description, ip_address, time_window):
    """
    Create an alert only if an active alert of the same threat_type for the same
    user (or IP when user is unknown) has not already been raised inside time_window.
    """
    window_start = utc_now() - timedelta(seconds=time_window)
    query = Alert.query.filter(
        Alert.threat_type == threat_type,
        Alert.created_at >= window_start,
        Alert.status.in_(OPEN_ALERT_STATUSES),
    )
    if user_id is not None:
        query = query.filter(Alert.user_id == user_id)
    else:
        query = query.filter(Alert.user_id.is_(None), Alert.ip_address == ip_address)

    existing = query.first()
    if existing:
        return None

    alert = Alert(
        user_id=user_id,
        threat_type=threat_type,
        severity=severity,
        description=description,
        ip_address=ip_address,
        status='New',
    )
    db.session.add(alert)
    return alert


def evaluate_failed_login(user, attempted_username, ip_address):
    """
    Rule 1: Suspected Brute-Force Attack.
    Counts failed logins within the rule window and restricts account if threshold is reached.
    """
    rule = _get_rule('brute_force')
    if not rule:
        return None

    now = utc_now()
    window_start = now - timedelta(seconds=rule.time_window)

    query = SecurityLog.query.filter(
        SecurityLog.event_type == 'Failed login',
        SecurityLog.timestamp >= window_start,
    )
    if user is not None:
        query = query.filter(SecurityLog.user_id == user.user_id)
    else:
        query = query.filter(SecurityLog.attempted_username == attempted_username)

    failed_count = query.count()
    if failed_count < rule.threshold:
        return None

    lockout_minutes = current_app.config.get('LOCKOUT_DURATION_MINUTES', 15)
    if user is not None and user.account_status == 'active':
        user.account_status = 'restricted'
        user.restricted_until = now + timedelta(minutes=lockout_minutes)
        record_security_log(
            user_id=user.user_id,
            attempted_username=user.username,
            event_type='Account restriction',
            ip_address=ip_address,
            description=(
                f"Account '{user.username}' temporarily restricted for {lockout_minutes} minutes "
                f"after {failed_count} failed login attempts within {rule.time_window}s."
            ),
            status='Blocked',
            severity='High',
        )

    target_label = user.username if user else attempted_username
    return _create_deduplicated_alert(
        user_id=user.user_id if user else None,
        threat_type='Suspected Brute-Force Attack',
        severity=rule.severity,
        description=(
            f"Detected {failed_count} failed login attempts for '{target_label}' "
            f"within {rule.time_window} seconds from IP {ip_address}. Requires analyst review."
        ),
        ip_address=ip_address,
        time_window=rule.time_window,
    )


def evaluate_unauthorized_access(user, ip_address, endpoint):
    """
    Rule 2 (Unauthorized Access) and Rule 3 (Repeated Access Violations).
    """
    created_alerts = []

    rule_unauth = _get_rule('unauthorized_access')
    if rule_unauth:
        alert = _create_deduplicated_alert(
            user_id=user.user_id,
            threat_type='Unauthorized Access Attempt',
            severity=rule_unauth.severity,
            description=(
                f"User '{user.username}' (role: {user.role}) attempted unauthorized access "
                f"to restricted resource '{endpoint}' from IP {ip_address}."
            ),
            ip_address=ip_address,
            time_window=rule_unauth.time_window,
        )
        if alert:
            created_alerts.append(alert)

    rule_repeated = _get_rule('repeated_access_violations')
    if rule_repeated:
        window_start = utc_now() - timedelta(seconds=rule_repeated.time_window)
        violation_count = SecurityLog.query.filter(
            SecurityLog.user_id == user.user_id,
            SecurityLog.event_type == 'Unauthorized access attempt',
            SecurityLog.timestamp >= window_start,
        ).count()
        if violation_count >= rule_repeated.threshold:
            alert = _create_deduplicated_alert(
                user_id=user.user_id,
                threat_type='Repeated Access Violations',
                severity=rule_repeated.severity,
                description=(
                    f"User '{user.username}' triggered {violation_count} unauthorized access "
                    f"violations within {rule_repeated.time_window} seconds (latest: {endpoint})."
                ),
                ip_address=ip_address,
                time_window=rule_repeated.time_window,
            )
            if alert:
                created_alerts.append(alert)

    return created_alerts


def evaluate_suspicious_successful_login(user, ip_address):
    """
    Rule 4: Suspicious Successful Login.
    Flags a successful login occurring shortly after multiple failed login attempts.
    """
    rule = _get_rule('suspicious_successful_login')
    if not rule:
        return None

    window_start = utc_now() - timedelta(seconds=rule.time_window)
    recent_failures = SecurityLog.query.filter(
        SecurityLog.user_id == user.user_id,
        SecurityLog.event_type == 'Failed login',
        SecurityLog.timestamp >= window_start,
    ).count()

    if recent_failures < rule.threshold:
        return None

    return _create_deduplicated_alert(
        user_id=user.user_id,
        threat_type='Suspicious Successful Login',
        severity=rule.severity,
        description=(
            f"User '{user.username}' successfully logged in from IP {ip_address} after "
            f"{recent_failures} failed login attempts in the past {rule.time_window} seconds."
        ),
        ip_address=ip_address,
        time_window=rule.time_window,
    )


def evaluate_privilege_modification(actor_user, target_user, previous_role, new_role, ip_address):
    """
    Rule 5: Privilege Modification.
    Generates an administrator notification alert whenever a user's role changes.
    """
    rule = _get_rule('privilege_modification')
    if not rule:
        return None

    # Privilege changes are discrete administrative events; allow a distinct alert per role change
    alert = Alert(
        user_id=target_user.user_id,
        threat_type='Privilege Modification',
        severity=rule.severity,
        description=(
            f"Administrator '{actor_user.username}' modified role for '{target_user.username}' "
            f"from '{previous_role}' to '{new_role}'."
        ),
        ip_address=ip_address,
        status='New',
    )
    db.session.add(alert)
    return alert


def evaluate_disabled_account_login(user, ip_address):
    """
    Rule 6: Disabled Account Activity.
    Raises an alert when someone attempts to authenticate with a disabled account.
    """
    rule = _get_rule('disabled_account_activity')
    if not rule:
        return None

    window_start = utc_now() - timedelta(seconds=rule.time_window)
    attempts = SecurityLog.query.filter(
        SecurityLog.user_id == user.user_id,
        SecurityLog.event_type == 'Disabled account login attempt',
        SecurityLog.timestamp >= window_start,
    ).count()

    if attempts < rule.threshold:
        return None

    return _create_deduplicated_alert(
        user_id=user.user_id,
        threat_type='Disabled Account Activity',
        severity=rule.severity,
        description=(
            f"Login attempted on disabled account '{user.username}' from IP {ip_address} "
            f"({attempts} attempt(s) within {rule.time_window} seconds)."
        ),
        ip_address=ip_address,
        time_window=rule.time_window,
    )
