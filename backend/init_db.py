"""
Database Initialization Script for SecureAccess.
Creates the secureaccess_db MySQL database (if using MySQL), initializes all tables,
seeds the 6 default threat detection rules, and optionally provisions an initial
Administrator account from environment variables or CLI prompt.
"""

import argparse
import getpass
import os
import sys
import pymysql
from werkzeug.security import generate_password_hash

# Ensure backend directory is on import path
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from app import create_app
from extensions import db
from models import User
from services.logging_service import record_audit_log, record_security_log
from services.security import validate_email, validate_password_strength, validate_username
from services.threat_detection import ensure_default_rules


def create_mysql_database_if_needed(app):
    """Create the target MySQL database if SQLALCHEMY_DATABASE_URI uses MySQL."""
    uri = app.config.get('SQLALCHEMY_DATABASE_URI', '')
    if not uri.startswith('mysql'):
        return

    db_host = os.getenv('DB_HOST', '127.0.0.1')
    db_port = int(os.getenv('DB_PORT', '3306'))
    db_user = os.getenv('DB_USER', 'root')
    db_password = os.getenv('DB_PASSWORD', '')
    db_name = os.getenv('DB_NAME', 'secureaccess_db')

    conn = pymysql.connect(
        host=db_host,
        port=db_port,
        user=db_user,
        password=db_password,
        charset='utf8mb4',
    )
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                f"CREATE DATABASE IF NOT EXISTS `{db_name}` "
                "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
            )
        conn.commit()
        print(f"[OK] Verified MySQL database '{db_name}' exists.")
    finally:
        conn.close()


def provision_initial_admin(username, email, password):
    """Create an initial administrator account if one does not already exist."""
    existing_admin = User.query.filter_by(role='admin').first()
    if existing_admin:
        print(f"[INFO] Administrator account already exists ('{existing_admin.username}'). Skipping admin creation.")
        return

    ok_u, err_u = validate_username(username)
    ok_e, err_e = validate_email(email)
    ok_p, err_p = validate_password_strength(password)
    if not (ok_u and ok_e and ok_p):
        raise ValueError(err_u or err_e or err_p)

    admin = User(
        username=username,
        email=email.lower(),
        password_hash=generate_password_hash(password),
        role='admin',
        account_status='active',
    )
    db.session.add(admin)
    db.session.flush()

    record_security_log(
        user_id=admin.user_id,
        attempted_username=admin.username,
        event_type='User registration',
        ip_address='127.0.0.1',
        description=f"Initial administrator account '{admin.username}' provisioned via init_db.py.",
        status='Success',
        severity='Low',
    )
    record_audit_log(
        user_id=admin.user_id,
        action='INIT_ADMIN_PROVISION',
        target=f"user:{admin.username} (#{admin.user_id})",
        previous_value=None,
        updated_value='role=admin, status=active',
        description='Initial administrator provisioned during database initialization.',
    )
    db.session.commit()
    print(f"[OK] Initial administrator '{admin.username}' created successfully.")


def main():
    parser = argparse.ArgumentParser(description='Initialize SecureAccess database tables and rules.')
    parser.add_argument('--admin-username', default=os.getenv('INIT_ADMIN_USERNAME', 'admin'))
    parser.add_argument('--admin-email', default=os.getenv('INIT_ADMIN_EMAIL', 'admin@secureaccess.local'))
    parser.add_argument('--admin-password', default=os.getenv('INIT_ADMIN_PASSWORD'))
    parser.add_argument('--skip-admin', action='store_true', help='Skip creating an initial admin account.')
    args = parser.parse_args()

    app = create_app()
    create_mysql_database_if_needed(app)

    with app.app_context():
        db.create_all()
        ensure_default_rules()
        print('[OK] Database tables and default detection rules initialized.')

        if not args.skip_admin:
            existing_admin = User.query.filter_by(role='admin').first()
            if existing_admin:
                print(f"[INFO] Administrator already exists ('{existing_admin.username}').")
            else:
                password = args.admin_password
                if not password:
                    print('\nNo administrator exists yet. Enter a strong password to create the initial admin account:')
                    password = getpass.getpass('Admin password: ')
                provision_initial_admin(args.admin_username, args.admin_email, password)


if __name__ == '__main__':
    main()
