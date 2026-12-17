"""Pytest fixtures and test helpers for SecureAccess backend tests."""

import os
import sys
import pytest
from werkzeug.security import generate_password_hash

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from app import create_app
from config import TestConfig
from extensions import db
from models import User
from services.security import auth_rate_limiter
from services.threat_detection import ensure_default_rules


@pytest.fixture()
def app():
    """Create a fresh Flask app and in-memory database per test."""
    auth_rate_limiter.reset()
    application = create_app(TestConfig)
    with application.app_context():
        db.create_all()
        ensure_default_rules()
        yield application
        db.session.remove()
        db.drop_all()


@pytest.fixture()
def client(app):
    """Return a Flask test client with helper methods for CSRF-protected requests."""
    return app.test_client()


def get_csrf_headers(client):
    """Fetch a valid session CSRF token and return request headers."""
    resp = client.get('/api/auth/csrf-token')
    assert resp.status_code == 200
    token = resp.get_json()['csrf_token']
    return {'X-CSRF-Token': token}


def seed_user(app, username, email, password, role='user', account_status='active'):
    """Create a user directly in the test database."""
    with app.app_context():
        user = User(
            username=username,
            email=email,
            password_hash=generate_password_hash(password),
            role=role,
            account_status=account_status,
        )
        db.session.add(user)
        db.session.commit()
        return user.user_id


def login_as(client, identifier, password):
    """Perform a CSRF-authenticated login request."""
    headers = get_csrf_headers(client)
    return client.post(
        '/api/auth/login',
        json={'identifier': identifier, 'password': password},
        headers=headers,
    )
