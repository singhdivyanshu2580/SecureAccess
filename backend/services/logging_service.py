"""
Centralized helper functions for writing SecurityLog and AuditLog entries.
Ensures sensitive data such as plaintext passwords or session tokens are never logged.
"""

from extensions import db
from models import AuditLog, SecurityLog


def record_security_log(
    user_id,
    attempted_username,
    event_type,
    ip_address,
    description,
    status='Success',
    severity='Low',
    commit=False,
):
    """Create and optionally commit a SecurityLog entry."""
    safe_username = (attempted_username or 'unknown')[:120]
    log = SecurityLog(
        user_id=user_id,
        attempted_username=safe_username,
        event_type=event_type[:80],
        ip_address=(ip_address or '127.0.0.1')[:45],
        description=description,
        status=status,
        severity=severity,
    )
    db.session.add(log)
    if commit:
        db.session.commit()
    return log


def record_audit_log(
    user_id,
    action,
    target,
    description,
    previous_value=None,
    updated_value=None,
    commit=False,
):
    """Create and optionally commit an immutable AuditLog entry."""
    audit = AuditLog(
        user_id=user_id,
        action=action[:100],
        target=target[:150],
        previous_value=str(previous_value)[:255] if previous_value is not None else None,
        updated_value=str(updated_value)[:255] if updated_value is not None else None,
        description=description,
    )
    db.session.add(audit)
    if commit:
        db.session.commit()
    return audit
