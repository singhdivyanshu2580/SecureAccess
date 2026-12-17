"""
SQLAlchemy ORM models mapping to the secureaccess_db MySQL schema.
"""

from datetime import datetime, timezone
from flask_login import UserMixin
from extensions import db


def utc_now():
    """Return current UTC datetime without tzinfo for consistent SQL DATETIME storage."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(UserMixin, db.Model):
    """Application user identity with RBAC role and account lock state."""

    __tablename__ = 'users'

    user_id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    username = db.Column(db.String(50), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.Enum('admin', 'analyst', 'user', name='user_roles'), nullable=False, default='user', index=True)
    account_status = db.Column(
        db.Enum('active', 'disabled', 'restricted', name='account_statuses'),
        nullable=False,
        default='active',
        index=True,
    )
    restricted_until = db.Column(db.DateTime, nullable=True)
    last_login = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utc_now, index=True)

    def get_id(self):
        """Return primary key as string for Flask-Login session tracking."""
        return str(self.user_id)

    def is_currently_restricted(self):
        """Check whether a temporary restriction is still active."""
        if self.account_status != 'restricted':
            return False
        if self.restricted_until is None:
            return True
        return self.restricted_until > utc_now()

    @property
    def is_active(self):
        """Deny Flask-Login session validity if account is disabled or actively restricted."""
        if self.account_status == 'disabled':
            return False
        if self.is_currently_restricted():
            return False
        return True

    def to_dict(self):
        """Serialize user safely without exposing password_hash."""
        return {
            'user_id': self.user_id,
            'username': self.username,
            'email': self.email,
            'role': self.role,
            'account_status': self.account_status,
            'restricted_until': self.restricted_until.isoformat() + 'Z' if self.restricted_until else None,
            'last_login': self.last_login.isoformat() + 'Z' if self.last_login else None,
            'created_at': self.created_at.isoformat() + 'Z' if self.created_at else None,
        }


class SecurityLog(db.Model):
    """Records authentication attempts, access violations, and account security events."""

    __tablename__ = 'security_logs'

    log_id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.user_id', ondelete='SET NULL'), nullable=True, index=True)
    attempted_username = db.Column(db.String(120), nullable=False, index=True)
    event_type = db.Column(db.String(80), nullable=False, index=True)
    ip_address = db.Column(db.String(45), nullable=False, index=True)
    description = db.Column(db.Text, nullable=False)
    status = db.Column(
        db.Enum('Success', 'Failure', 'Blocked', 'Warning', name='log_statuses'),
        nullable=False,
        default='Success',
        index=True,
    )
    severity = db.Column(
        db.Enum('Low', 'Medium', 'High', 'Critical', name='severity_levels'),
        nullable=False,
        default='Low',
        index=True,
    )
    timestamp = db.Column(db.DateTime, nullable=False, default=utc_now, index=True)

    user = db.relationship('User', foreign_keys=[user_id], lazy='joined')

    def to_dict(self):
        return {
            'log_id': self.log_id,
            'user_id': self.user_id,
            'username': self.user.username if self.user else None,
            'attempted_username': self.attempted_username,
            'event_type': self.event_type,
            'ip_address': self.ip_address,
            'description': self.description,
            'status': self.status,
            'severity': self.severity,
            'timestamp': self.timestamp.isoformat() + 'Z' if self.timestamp else None,
        }


class Alert(db.Model):
    """Threat alert created by the rule-based detection engine."""

    __tablename__ = 'alerts'

    alert_id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.user_id', ondelete='SET NULL'), nullable=True, index=True)
    threat_type = db.Column(db.String(100), nullable=False, index=True)
    severity = db.Column(
        db.Enum('Low', 'Medium', 'High', 'Critical', name='alert_severities'),
        nullable=False,
        default='Medium',
        index=True,
    )
    description = db.Column(db.Text, nullable=False)
    ip_address = db.Column(db.String(45), nullable=False)
    status = db.Column(
        db.Enum(
            'New',
            'Acknowledged',
            'Under Investigation',
            'False Positive',
            'Resolved',
            name='alert_statuses',
        ),
        nullable=False,
        default='New',
        index=True,
    )
    investigation_notes = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utc_now, index=True)
    updated_at = db.Column(db.DateTime, nullable=False, default=utc_now, onupdate=utc_now)

    user = db.relationship('User', foreign_keys=[user_id], lazy='joined')

    def to_dict(self):
        return {
            'alert_id': self.alert_id,
            'user_id': self.user_id,
            'username': self.user.username if self.user else 'Unknown / External',
            'threat_type': self.threat_type,
            'severity': self.severity,
            'description': self.description,
            'ip_address': self.ip_address,
            'status': self.status,
            'investigation_notes': self.investigation_notes or '',
            'created_at': self.created_at.isoformat() + 'Z' if self.created_at else None,
            'updated_at': self.updated_at.isoformat() + 'Z' if self.updated_at else None,
        }


class Incident(db.Model):
    """Security incident tracked through SOC investigation and containment lifecycle."""

    __tablename__ = 'incidents'

    incident_id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    alert_id = db.Column(db.Integer, db.ForeignKey('alerts.alert_id', ondelete='SET NULL'), nullable=True, index=True)
    title = db.Column(db.String(200), nullable=False)
    threat_category = db.Column(db.String(100), nullable=False, default='Suspicious Activity')
    description = db.Column(db.Text, nullable=False)
    affected_user_id = db.Column(db.Integer, db.ForeignKey('users.user_id', ondelete='SET NULL'), nullable=True)
    severity = db.Column(
        db.Enum('Low', 'Medium', 'High', 'Critical', name='incident_severities'),
        nullable=False,
        default='Medium',
        index=True,
    )
    assigned_to = db.Column(db.Integer, db.ForeignKey('users.user_id', ondelete='SET NULL'), nullable=True, index=True)
    status = db.Column(
        db.Enum('Open', 'Under Investigation', 'In Progress', 'Resolved', 'Closed', name='incident_statuses'),
        nullable=False,
        default='Open',
        index=True,
    )
    response_actions = db.Column(db.Text, nullable=True)
    resolution = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utc_now, index=True)
    resolved_at = db.Column(db.DateTime, nullable=True)

    alert = db.relationship('Alert', foreign_keys=[alert_id], lazy='joined')
    affected_user = db.relationship('User', foreign_keys=[affected_user_id], lazy='joined')
    assignee = db.relationship('User', foreign_keys=[assigned_to], lazy='joined')
    updates = db.relationship(
        'IncidentUpdate',
        backref='incident',
        cascade='all, delete-orphan',
        order_by='IncidentUpdate.timestamp.asc()',
        lazy='select',
    )

    def to_dict(self, include_updates=False):
        data = {
            'incident_id': self.incident_id,
            'alert_id': self.alert_id,
            'title': self.title,
            'threat_category': self.threat_category,
            'description': self.description,
            'affected_user_id': self.affected_user_id,
            'affected_account': self.affected_user.username if self.affected_user else (
                self.alert.user.username if (self.alert and self.alert.user) else 'N/A'
            ),
            'affected_account_status': self.affected_user.account_status if self.affected_user else None,
            'severity': self.severity,
            'assigned_to': self.assigned_to,
            'assigned_analyst': self.assignee.username if self.assignee else 'Unassigned',
            'status': self.status,
            'response_actions': self.response_actions or '',
            'resolution': self.resolution or '',
            'created_at': self.created_at.isoformat() + 'Z' if self.created_at else None,
            'resolved_at': self.resolved_at.isoformat() + 'Z' if self.resolved_at else None,
        }
        if include_updates:
            data['updates'] = [u.to_dict() for u in self.updates]
        return data


class IncidentUpdate(db.Model):
    """Chronological audit timeline for incident investigation notes and status changes."""

    __tablename__ = 'incident_updates'

    update_id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    incident_id = db.Column(
        db.Integer,
        db.ForeignKey('incidents.incident_id', ondelete='CASCADE'),
        nullable=False,
        index=True,
    )
    analyst_id = db.Column(db.Integer, db.ForeignKey('users.user_id', ondelete='SET NULL'), nullable=True)
    notes = db.Column(db.Text, nullable=False)
    previous_status = db.Column(db.String(40), nullable=True)
    updated_status = db.Column(db.String(40), nullable=False)
    timestamp = db.Column(db.DateTime, nullable=False, default=utc_now, index=True)

    analyst = db.relationship('User', foreign_keys=[analyst_id], lazy='joined')

    def to_dict(self):
        return {
            'update_id': self.update_id,
            'incident_id': self.incident_id,
            'analyst_id': self.analyst_id,
            'analyst_name': self.analyst.username if self.analyst else 'System',
            'notes': self.notes,
            'previous_status': self.previous_status,
            'updated_status': self.updated_status,
            'timestamp': self.timestamp.isoformat() + 'Z' if self.timestamp else None,
        }


class AuditLog(db.Model):
    """Immutable administrative and analyst audit trail."""

    __tablename__ = 'audit_logs'

    audit_id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.user_id', ondelete='SET NULL'), nullable=True, index=True)
    action = db.Column(db.String(100), nullable=False, index=True)
    target = db.Column(db.String(150), nullable=False)
    previous_value = db.Column(db.String(255), nullable=True)
    updated_value = db.Column(db.String(255), nullable=True)
    description = db.Column(db.Text, nullable=False)
    timestamp = db.Column(db.DateTime, nullable=False, default=utc_now, index=True)

    actor = db.relationship('User', foreign_keys=[user_id], lazy='joined')

    def to_dict(self):
        return {
            'audit_id': self.audit_id,
            'user_id': self.user_id,
            'performed_by': self.actor.username if self.actor else 'System',
            'performed_by_role': self.actor.role if self.actor else 'system',
            'action': self.action,
            'target': self.target,
            'previous_value': self.previous_value,
            'updated_value': self.updated_value,
            'description': self.description,
            'timestamp': self.timestamp.isoformat() + 'Z' if self.timestamp else None,
        }


class DetectionRule(db.Model):
    """Configurable rule thresholds and windows for the threat detection engine."""

    __tablename__ = 'detection_rules'

    rule_id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    rule_key = db.Column(db.String(64), unique=True, nullable=False)
    rule_name = db.Column(db.String(120), unique=True, nullable=False)
    description = db.Column(db.Text, nullable=False)
    threshold = db.Column(db.Integer, nullable=False, default=5)
    time_window = db.Column(db.Integer, nullable=False, default=300)
    severity = db.Column(
        db.Enum('Low', 'Medium', 'High', 'Critical', name='rule_severities'),
        nullable=False,
        default='High',
    )
    enabled = db.Column(db.Boolean, nullable=False, default=True)
    updated_at = db.Column(db.DateTime, nullable=False, default=utc_now, onupdate=utc_now)

    def to_dict(self):
        return {
            'rule_id': self.rule_id,
            'rule_key': self.rule_key,
            'rule_name': self.rule_name,
            'description': self.description,
            'threshold': self.threshold,
            'time_window': self.time_window,
            'severity': self.severity,
            'enabled': bool(self.enabled),
            'updated_at': self.updated_at.isoformat() + 'Z' if self.updated_at else None,
        }
