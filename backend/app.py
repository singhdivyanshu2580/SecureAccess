"""
SecureAccess Flask Application Entry Point.
Initializes database, session authentication, CORS, CSRF protection,
REST API blueprints, and consistent JSON error handlers.
"""

import os
import socket
import sys
from flask import Flask, jsonify, request
from sqlalchemy import text

from config import Config
from extensions import cors, db, login_manager
from models import User
from routes.alert_routes import alert_bp
from routes.audit_routes import audit_bp
from routes.auth_routes import auth_bp
from routes.dashboard_routes import dashboard_bp
from routes.incident_routes import incident_bp
from routes.log_routes import log_bp
from routes.settings_routes import settings_bp
from routes.user_routes import user_bp
from services.security import verify_csrf_token


def create_app(config_class=Config):
    """Application factory for SecureAccess backend."""
    app = Flask(__name__)
    app.config.from_object(config_class)

    # Initialize Flask extensions
    db.init_app(app)
    login_manager.init_app(app)
    cors.init_app(
        app,
        resources={r"/api/*": {"origins": app.config['CORS_ORIGINS']}},
        supports_credentials=True,
    )

    @login_manager.user_loader
    def load_user(user_id):
        try:
            return db.session.get(User, int(user_id))
        except (TypeError, ValueError):
            return None

    @login_manager.unauthorized_handler
    def unauthorized():
        return jsonify({'error': 'Authentication required. Please log in.'}), 401

    # Enforce CSRF token validation on all state-changing API requests
    @app.before_request
    def enforce_csrf():
        if request.path.startswith('/api/') and request.method in ('POST', 'PUT', 'PATCH', 'DELETE'):
            if not verify_csrf_token():
                return jsonify({'error': 'Invalid or missing CSRF token.'}), 403

    # Register REST API blueprints
    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(user_bp)
    app.register_blueprint(log_bp)
    app.register_blueprint(alert_bp)
    app.register_blueprint(incident_bp)
    app.register_blueprint(audit_bp)
    app.register_blueprint(settings_bp)

    @app.route('/', methods=['GET'])
    def index():
        """Root API status endpoint."""
        return jsonify({
            'service': 'SecureAccess API',
            'status': 'running',
            'health': '/api/health',
        }), 200

    @app.route('/api/health', methods=['GET'])
    def health_check():
        """Simple health check verifying database connectivity."""
        try:
            db.session.execute(text('SELECT 1'))
            return jsonify({'status': 'ok', 'service': 'SecureAccess API', 'database': 'connected'}), 200
        except Exception:
            return jsonify({'status': 'degraded', 'service': 'SecureAccess API', 'database': 'error'}), 500

    # Consistent JSON error handlers
    @app.errorhandler(400)
    def bad_request(_err):
        return jsonify({'error': 'Bad request.'}), 400

    @app.errorhandler(403)
    def forbidden(_err):
        return jsonify({'error': 'Access denied.'}), 403

    @app.errorhandler(404)
    def not_found(_err):
        return jsonify({'error': 'Requested resource was not found.'}), 404

    @app.errorhandler(405)
    def method_not_allowed(_err):
        return jsonify({'error': 'HTTP method not allowed.'}), 405

    @app.errorhandler(500)
    def internal_error(_err):
        db.session.rollback()
        return jsonify({'error': 'An unexpected internal server error occurred.'}), 500

    return app


app = create_app()


def _is_port_in_use(host, port):
    """Return True if another process is already listening on host:port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.5)
        return sock.connect_ex((host, port)) == 0


if __name__ == '__main__':
    host = '127.0.0.1'
    port = int(os.getenv('PORT', '5000'))
    # Only check before the Werkzeug reloader spawns its child process
    if os.environ.get('WERKZEUG_RUN_MAIN') != 'true' and _is_port_in_use(host, port):
        print(
            f"[ERROR] Port {port} on {host} is already in use by another process.\n"
            f"Stop the conflicting process or change PORT in backend/.env before starting SecureAccess.",
            file=sys.stderr,
        )
        sys.exit(1)
    app.run(host=host, port=port, debug=app.config.get('DEBUG', False))
