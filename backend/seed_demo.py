"""
Development-Only Demo Data Generator for SecureAccess.
Creates sample users across all three roles, realistic 7-day security logs,
triggers real rule-based threat detection scenarios (brute-force lockout,
unauthorized access, suspicious login, privilege modification, disabled login),
and populates sample incidents and audit logs for local SOC demonstration.

WARNING: Do NOT run this script in production.
"""

import os
import sys
from datetime import timedelta
from werkzeug.security import generate_password_hash

sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from app import create_app
from extensions import db
from models import Alert, Incident, IncidentUpdate, SecurityLog, User, utc_now
from services.logging_service import record_audit_log, record_security_log
from services.threat_detection import (
    ensure_default_rules,
    evaluate_disabled_account_login,
    evaluate_failed_login,
    evaluate_privilege_modification,
    evaluate_suspicious_successful_login,
    evaluate_unauthorized_access,
)


def get_or_create_user(username, email, password, role, account_status='active', days_ago=7):
    user = User.query.filter_by(username=username).first()
    if user:
        return user, False
    user = User(
        username=username,
        email=email,
        password_hash=generate_password_hash(password),
        role=role,
        account_status=account_status,
        created_at=utc_now() - timedelta(days=days_ago),
        last_login=utc_now() - timedelta(hours=3) if account_status == 'active' else None,
    )
    db.session.add(user)
    db.session.flush()
    return user, True


def seed_demo_data():
    if os.getenv('FLASK_ENV', 'development') == 'production':
        raise RuntimeError('seed_demo.py is restricted to local development environments only.')

    demo_password = os.getenv('DEMO_USER_PASSWORD', 'SecureDemo@123')
    app = create_app()

    with app.app_context():
        db.create_all()
        ensure_default_rules()

        admin, created_admin = get_or_create_user('admin_soc', 'admin.soc@secureaccess.local', demo_password, 'admin', 'active', 14)
        analyst1, _ = get_or_create_user('analyst_maya', 'maya.soc@secureaccess.local', demo_password, 'analyst', 'active', 12)
        analyst2, _ = get_or_create_user('analyst_alex', 'alex.soc@secureaccess.local', demo_password, 'analyst', 'active', 10)
        jdoe, created_jdoe = get_or_create_user('jdoe', 'jdoe@company.local', demo_password, 'user', 'active', 9)
        asmith, _ = get_or_create_user('asmith', 'asmith@company.local', demo_password, 'user', 'active', 8)
        bwayne, _ = get_or_create_user('bwayne', 'bwayne@company.local', demo_password, 'user', 'active', 6)
        disabled_user, _ = get_or_create_user('former_intern', 'intern@company.local', demo_password, 'user', 'disabled', 20)

        if not created_admin and not created_jdoe and SecurityLog.query.count() > 15:
            print('[INFO] Demo dataset appears to already exist. Skipping duplicate seed.')
            return

        now = utc_now()

        # Historical normal activity across past 6 days for realistic dashboard trends
        historical_events = [
            (admin, admin.username, 'Successful login', '192.168.10.10', 'Administrator daily login.', 'Success', 'Low', 6),
            (analyst1, analyst1.username, 'Successful login', '192.168.10.22', 'Analyst morning shift login.', 'Success', 'Low', 5),
            (jdoe, jdoe.username, 'Successful login', '10.0.4.15', 'Standard user login.', 'Success', 'Low', 5),
            (jdoe, jdoe.username, 'Failed login', '10.0.4.15', 'Typo on password attempt.', 'Failure', 'Medium', 4),
            (jdoe, jdoe.username, 'Successful login', '10.0.4.15', 'Successful login after retry.', 'Success', 'Low', 4),
            (asmith, asmith.username, 'Successful login', '10.0.4.88', 'Standard user login.', 'Success', 'Low', 3),
            (analyst2, analyst2.username, 'Successful login', '192.168.10.25', 'Analyst afternoon login.', 'Success', 'Low', 2),
            (bwayne, bwayne.username, 'Password change', '10.0.8.12', 'User rotated personal password.', 'Success', 'Low', 2),
            (admin, admin.username, 'Successful login', '192.168.10.10', 'Administrator session started.', 'Success', 'Low', 1),
        ]
        for usr, uname, evt, ip, desc, st, sev, days_back in historical_events:
            db.session.add(SecurityLog(
                user_id=usr.user_id,
                attempted_username=uname,
                event_type=evt,
                ip_address=ip,
                description=desc,
                status=st,
                severity=sev,
                timestamp=now - timedelta(days=days_back, hours=2),
            ))

        # Scenario 1: Brute-force attack on 'asmith' -> triggers Rule 1 + temporary account restriction
        for i in range(5):
            record_security_log(
                user_id=asmith.user_id,
                attempted_username=asmith.username,
                event_type='Failed login',
                ip_address='203.0.113.45',
                description=f"Automated demo brute-force failed login #{i + 1} for 'asmith'.",
                status='Failure',
                severity='Medium',
            )
        db.session.flush()
        bf_alert = evaluate_failed_login(asmith, asmith.username, '203.0.113.45')

        # Scenario 2: Repeated unauthorized access by 'jdoe' -> triggers Rule 2 & Rule 3
        for endpoint in ['GET /api/users', 'GET /api/settings/rules', 'DELETE /api/users/1']:
            record_security_log(
                user_id=jdoe.user_id,
                attempted_username=jdoe.username,
                event_type='Unauthorized access attempt',
                ip_address='10.0.4.15',
                description=f"User 'jdoe' (role: user) attempted unauthorized access to {endpoint}.",
                status='Blocked',
                severity='Medium',
            )
        db.session.flush()
        unauth_alerts = evaluate_unauthorized_access(jdoe, '10.0.4.15', 'DELETE /api/users/1')

        # Scenario 3: Suspicious successful login after 3 failed attempts for 'bwayne' -> triggers Rule 4
        for i in range(3):
            record_security_log(
                user_id=bwayne.user_id,
                attempted_username=bwayne.username,
                event_type='Failed login',
                ip_address='198.51.100.77',
                description=f"Failed login #{i + 1} for 'bwayne' from external IP.",
                status='Failure',
                severity='Medium',
            )
        record_security_log(
            user_id=bwayne.user_id,
            attempted_username=bwayne.username,
            event_type='Successful login',
            ip_address='198.51.100.77',
            description="User 'bwayne' logged in after multiple failed attempts.",
            status='Success',
            severity='Low',
        )
        db.session.flush()
        evaluate_suspicious_successful_login(bwayne, '198.51.100.77')

        # Scenario 4: Disabled account login attempt -> triggers Rule 6
        record_security_log(
            user_id=disabled_user.user_id,
            attempted_username=disabled_user.username,
            event_type='Disabled account login attempt',
            ip_address='198.51.100.19',
            description="Login attempted on disabled account 'former_intern'.",
            status='Blocked',
            severity='Medium',
        )
        db.session.flush()
        evaluate_disabled_account_login(disabled_user, '198.51.100.19')

        # Scenario 5: Privilege modification audit & alert -> triggers Rule 5
        record_audit_log(
            user_id=admin.user_id,
            action='ROLE_CHANGE',
            target=f"user:{analyst2.username} (#{analyst2.user_id})",
            previous_value='user',
            updated_value='analyst',
            description=f"Administrator '{admin.username}' promoted '{analyst2.username}' to Security Analyst.",
        )
        evaluate_privilege_modification(admin, analyst2, 'user', 'analyst', '192.168.10.10')
        db.session.flush()

        # Escalate Brute-Force Alert into an Active Incident
        if bf_alert:
            bf_alert.status = 'Under Investigation'
            inc1 = Incident(
                alert_id=bf_alert.alert_id,
                title='Brute-Force Attempt Targeting Account asmith',
                threat_category='Suspected Brute-Force Attack',
                description=bf_alert.description,
                affected_user_id=asmith.user_id,
                severity='High',
                assigned_to=analyst1.user_id,
                status='Under Investigation',
                response_actions='Account automatically placed on temporary login restriction. Reviewing source IP 203.0.113.45.',
            )
            db.session.add(inc1)
            db.session.flush()
            db.session.add(IncidentUpdate(
                incident_id=inc1.incident_id,
                analyst_id=analyst1.user_id,
                notes='Escalated from Threat Alert. Confirming with user asmith whether attempts were legitimate.',
                previous_status='Open',
                updated_status='Under Investigation',
            ))

        # Escalate Repeated Access Violations into a Resolved Incident for dashboard variety
        repeated_alert = next((a for a in unauth_alerts if a.threat_type == 'Repeated Access Violations'), None)
        if repeated_alert:
            repeated_alert.status = 'Resolved'
            inc2 = Incident(
                alert_id=repeated_alert.alert_id,
                title='Repeated Admin Endpoint Probing by Standard User jdoe',
                threat_category='Repeated Access Violations',
                description=repeated_alert.description,
                affected_user_id=jdoe.user_id,
                severity='High',
                assigned_to=analyst2.user_id,
                status='Resolved',
                response_actions='Verified RBAC blocked all 3 requests. Issued policy reminder to user.',
                resolution='Confirmed benign testing by developer during local training. Closed after verification.',
                resolved_at=now - timedelta(hours=1),
            )
            db.session.add(inc2)
            db.session.flush()
            db.session.add(IncidentUpdate(
                incident_id=inc2.incident_id,
                analyst_id=analyst2.user_id,
                notes='Reviewed security logs; all unauthorized requests returned HTTP 403.',
                previous_status='Open',
                updated_status='In Progress',
            ))
            db.session.add(IncidentUpdate(
                incident_id=inc2.incident_id,
                analyst_id=analyst2.user_id,
                notes='User confirmed accidental navigation via saved bookmarks. Resolving incident.',
                previous_status='In Progress',
                updated_status='Resolved',
            ))

        record_audit_log(
            user_id=admin.user_id,
            action='DEMO_SEED_EXECUTED',
            target='secureaccess_db',
            previous_value=None,
            updated_value='sample_soc_dataset',
            description='Development demo dataset populated with sample users, logs, alerts, and incidents.',
        )

        db.session.commit()
        print('[OK] Development demo data seeded successfully!')
        print(f"     Admin login   : admin_soc / {demo_password}")
        print(f"     Analyst login : analyst_maya / {demo_password}")
        print(f"     User login    : jdoe / {demo_password}")


if __name__ == '__main__':
    seed_demo_data()
