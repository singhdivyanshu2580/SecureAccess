"""Automated tests for the rule-based threat detection engine, alerts, and incident workflow."""

from models import Alert, AuditLog, Incident, SecurityLog, User
from tests.conftest import login_as, seed_user


def test_rule1_brute_force_restriction_and_deduplication(app, client):
    seed_user(app, 'target_u', 'target@example.com', 'TargetPass@123', role='user')

    # 5 failed login attempts trigger Rule 1
    for _ in range(5):
        resp = login_as(client, 'target_u', 'WrongPassword@1')
        assert resp.status_code == 401

    with app.app_context():
        user = User.query.filter_by(username='target_u').first()
        assert user.account_status == 'restricted'
        assert user.restricted_until is not None

        alerts = Alert.query.filter_by(user_id=user.user_id, threat_type='Suspected Brute-Force Attack').all()
        assert len(alerts) == 1
        assert alerts[0].severity == 'High'

        restriction_log = SecurityLog.query.filter_by(user_id=user.user_id, event_type='Account restriction').first()
        assert restriction_log is not None

    # 6th attempt even with CORRECT password is blocked while restricted, and no duplicate alert created
    blocked_resp = login_as(client, 'target_u', 'TargetPass@123')
    assert blocked_resp.status_code == 403

    with app.app_context():
        user = User.query.filter_by(username='target_u').first()
        alerts = Alert.query.filter_by(user_id=user.user_id, threat_type='Suspected Brute-Force Attack').all()
        assert len(alerts) == 1


def test_rule2_and_rule3_unauthorized_and_repeated_violations(app, client):
    seed_user(app, 'curious_user', 'curious@example.com', 'Curious@123', role='user')
    login_as(client, 'curious_user', 'Curious@123')

    # 3 unauthorized attempts
    assert client.get('/api/users').status_code == 403
    assert client.get('/api/settings/rules').status_code == 403
    assert client.get('/api/audit-logs').status_code == 403

    with app.app_context():
        user = User.query.filter_by(username='curious_user').first()
        unauth_alerts = Alert.query.filter_by(
            user_id=user.user_id, threat_type='Unauthorized Access Attempt'
        ).all()
        repeated_alerts = Alert.query.filter_by(
            user_id=user.user_id, threat_type='Repeated Access Violations'
        ).all()
        assert len(unauth_alerts) == 1
        assert unauth_alerts[0].severity == 'Medium'
        assert len(repeated_alerts) == 1
        assert repeated_alerts[0].severity == 'High'


def test_rule4_suspicious_successful_login(app, client):
    seed_user(app, 'jdoe_test', 'jdoe_test@example.com', 'ValidPass@123', role='user')

    for _ in range(3):
        assert login_as(client, 'jdoe_test', 'BadPass@123').status_code == 401

    ok_resp = login_as(client, 'jdoe_test', 'ValidPass@123')
    assert ok_resp.status_code == 200

    with app.app_context():
        user = User.query.filter_by(username='jdoe_test').first()
        alert = Alert.query.filter_by(user_id=user.user_id, threat_type='Suspicious Successful Login').first()
        assert alert is not None


def test_rule5_privilege_mod_and_rule6_disabled_account(app, client):
    admin_id = seed_user(app, 'admin1', 'admin1@example.com', 'AdminPass@123', role='admin')
    target_id = seed_user(app, 'staff1', 'staff1@example.com', 'StaffPass@123', role='user')
    disabled_id = seed_user(app, 'disabled1', 'disabled1@example.com', 'Disabled@123', role='user', account_status='disabled')

    # Rule 6: disabled account login
    dis_resp = login_as(client, 'disabled1', 'Disabled@123')
    assert dis_resp.status_code == 403

    with app.app_context():
        dis_alert = Alert.query.filter_by(user_id=disabled_id, threat_type='Disabled Account Activity').first()
        assert dis_alert is not None

    # Rule 5: admin promotes user to analyst
    login_res = login_as(client, 'admin1', 'AdminPass@123')
    headers = {'X-CSRF-Token': login_res.get_json()['csrf_token']}
    role_resp = client.patch(f'/api/users/{target_id}/role', json={'role': 'analyst'}, headers=headers)
    assert role_resp.status_code == 200

    with app.app_context():
        priv_alert = Alert.query.filter_by(user_id=target_id, threat_type='Privilege Modification').first()
        assert priv_alert is not None
        audit = AuditLog.query.filter_by(user_id=admin_id, action='ROLE_CHANGE').first()
        assert audit is not None
        assert audit.previous_value == 'user'
        assert audit.updated_value == 'analyst'


def test_alert_escalation_and_incident_lifecycle(app, client):
    seed_user(app, 'soc_lead', 'lead@example.com', 'LeadPass@123', role='analyst')
    target_id = seed_user(app, 'victim_u', 'victim@example.com', 'Victim@123', role='user')

    # Trigger alert on victim_u
    for _ in range(5):
        login_as(client, 'victim_u', 'Wrong@123')

    with app.app_context():
        alert = Alert.query.filter_by(user_id=target_id).first()
        assert alert is not None
        alert_id = alert.alert_id

    # Analyst logs in and escalates alert
    login_res = login_as(client, 'soc_lead', 'LeadPass@123')
    headers = {'X-CSRF-Token': login_res.get_json()['csrf_token']}

    esc_resp = client.post(
        f'/api/alerts/{alert_id}/escalate',
        json={'title': 'Investigate Brute Force on victim_u'},
        headers=headers,
    )
    assert esc_resp.status_code == 201
    inc_id = esc_resp.get_json()['incident']['incident_id']

    # Analyst attempts admin-only containment -> must be blocked (403)
    containment_resp = client.post(f'/api/incidents/{inc_id}/disable-account', headers=headers)
    assert containment_resp.status_code == 403

    # Analyst adds note and resolves incident
    note_resp = client.post(
        f'/api/incidents/{inc_id}/notes',
        json={'notes': 'Verified source IP is external scanner.'},
        headers=headers,
    )
    assert note_resp.status_code == 201

    resolve_resp = client.put(
        f'/api/incidents/{inc_id}',
        json={
            'status': 'Resolved',
            'response_actions': 'Account kept restricted pending user password reset.',
            'resolution': 'Mitigated via temporary lockout.',
        },
        headers=headers,
    )
    assert resolve_resp.status_code == 200
    assert resolve_resp.get_json()['incident']['status'] == 'Resolved'
    assert resolve_resp.get_json()['incident']['resolved_at'] is not None

    # Export report and CSV logs
    assert client.get(f'/api/incidents/{inc_id}/export').status_code == 200
    assert client.get('/api/logs/export').status_code == 200

    with app.app_context():
        from extensions import db
        inc = db.session.get(Incident, inc_id)
        assert len(inc.updates) >= 3
