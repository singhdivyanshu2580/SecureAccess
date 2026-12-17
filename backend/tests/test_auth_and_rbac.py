"""Automated tests for authentication, CSRF protection, password validation, and RBAC."""

from models import SecurityLog, User
from tests.conftest import get_csrf_headers, login_as, seed_user


def test_csrf_required_on_mutations(client):
    resp = client.post('/api/auth/login', json={'identifier': 'nobody', 'password': 'Password@123'})
    assert resp.status_code == 403
    assert 'CSRF' in resp.get_json()['error']


def test_registration_enforces_strength_and_defaults_to_user_role(app, client):
    headers = get_csrf_headers(client)

    # Weak password rejected
    weak_resp = client.post(
        '/api/auth/register',
        json={'username': 'alice', 'email': 'alice@example.com', 'password': 'weak'},
        headers=headers,
    )
    assert weak_resp.status_code == 400

    # Valid registration ignores client-supplied 'role': 'admin'
    ok_resp = client.post(
        '/api/auth/register',
        json={
            'username': 'alice',
            'email': 'alice@example.com',
            'password': 'StrongPassword@123',
            'role': 'admin',
        },
        headers=headers,
    )
    assert ok_resp.status_code == 201
    data = ok_resp.get_json()
    assert data['user']['role'] == 'user'

    with app.app_context():
        user = User.query.filter_by(username='alice').first()
        assert user is not None
        assert user.role == 'user'
        log = SecurityLog.query.filter_by(user_id=user.user_id, event_type='User registration').first()
        assert log is not None


def test_login_logout_profile_and_password_change(app, client):
    seed_user(app, 'bob_user', 'bob@example.com', 'BobPass@123', role='user')

    # Wrong password returns generic error
    bad_resp = login_as(client, 'bob@example.com', 'WrongPass@123')
    assert bad_resp.status_code == 401
    assert bad_resp.get_json()['error'] == 'Invalid username/email or password.'

    # Successful login by email
    ok_resp = login_as(client, 'bob@example.com', 'BobPass@123')
    assert ok_resp.status_code == 200
    assert ok_resp.get_json()['user']['username'] == 'bob_user'

    # Change password using updated CSRF token
    headers = {'X-CSRF-Token': ok_resp.get_json()['csrf_token']}
    pw_resp = client.put(
        '/api/auth/change-password',
        json={'current_password': 'BobPass@123', 'new_password': 'NewBobPass@456'},
        headers=headers,
    )
    assert pw_resp.status_code == 200

    # Personal login history returns events
    hist_resp = client.get('/api/auth/login-history')
    assert hist_resp.status_code == 200
    assert len(hist_resp.get_json()['logs']) >= 2

    # Logout
    out_resp = client.post('/api/auth/logout', headers=headers)
    assert out_resp.status_code == 200


def test_rbac_enforcement_across_roles(app, client):
    seed_user(app, 'normal_u', 'normal@example.com', 'Normal@123', role='user')
    seed_user(app, 'soc_analyst', 'analyst@example.com', 'Analyst@123', role='analyst')
    seed_user(app, 'soc_admin', 'admin@example.com', 'Admin@123', role='admin')

    # Normal user denied admin and analyst endpoints
    login_as(client, 'normal_u', 'Normal@123')
    for path in ['/api/dashboard/stats', '/api/users', '/api/logs', '/api/alerts', '/api/incidents', '/api/audit-logs', '/api/settings/rules']:
        resp = client.get(path)
        assert resp.status_code == 403

    # Analyst allowed SOC endpoints, denied admin-only endpoints
    login_res = login_as(client, 'soc_analyst', 'Analyst@123')
    assert login_res.status_code == 200
    assert client.get('/api/dashboard/stats').status_code == 200
    assert client.get('/api/logs').status_code == 200
    assert client.get('/api/alerts').status_code == 200
    assert client.get('/api/incidents').status_code == 200
    assert client.get('/api/audit-logs').status_code == 200
    assert client.get('/api/users').status_code == 403
    assert client.get('/api/settings/rules').status_code == 403

    # Admin allowed on all endpoints
    admin_res = login_as(client, 'soc_admin', 'Admin@123')
    assert admin_res.status_code == 200
    assert client.get('/api/users').status_code == 200
    assert client.get('/api/settings/rules').status_code == 200
