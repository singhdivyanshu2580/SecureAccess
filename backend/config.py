"""
Application configuration for SecureAccess.
Loads sensitive settings from environment variables (.env) with safe local development defaults.
"""

import os
from datetime import timedelta
from urllib.parse import quote_plus
from dotenv import load_dotenv

# Load environment variables from project root .env or backend/.env if present
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
PROJECT_ROOT = os.path.abspath(os.path.join(BASE_DIR, '..'))
load_dotenv(os.path.join(PROJECT_ROOT, '.env'))
load_dotenv(os.path.join(BASE_DIR, '.env'))


def _build_mysql_uri():
    """Construct the SQLAlchemy MySQL connection URI from environment variables."""
    direct_url = os.getenv('DATABASE_URL')
    if direct_url:
        return direct_url

    db_user = os.getenv('DB_USER', 'root')
    db_password = quote_plus(os.getenv('DB_PASSWORD', ''))
    db_host = os.getenv('DB_HOST', '127.0.0.1')
    db_port = os.getenv('DB_PORT', '3306')
    db_name = os.getenv('DB_NAME', 'secureaccess_db')
    return f"mysql+pymysql://{db_user}:{db_password}@{db_host}:{db_port}/{db_name}?charset=utf8mb4"


class Config:
    """Base configuration shared across environments."""

    FLASK_ENV = os.getenv('FLASK_ENV', 'development')
    DEBUG = os.getenv('FLASK_DEBUG', 'True').lower() == 'true'

    SECRET_KEY = os.getenv('SECRET_KEY')
    if not SECRET_KEY:
        if FLASK_ENV == 'development':
            # Development-only fallback; never rely on this in production
            SECRET_KEY = 'dev-only-insecure-change-me-in-env'
        else:
            raise RuntimeError('SECRET_KEY environment variable must be set in production.')

    SQLALCHEMY_DATABASE_URI = _build_mysql_uri()
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {
        'pool_pre_ping': True,
        'pool_recycle': 280,
    }

    # Session and cookie security
    SESSION_LIFETIME_MINUTES = int(os.getenv('SESSION_LIFETIME_MINUTES', '60'))
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=SESSION_LIFETIME_MINUTES)
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = os.getenv('SESSION_COOKIE_SAMESITE', 'Lax')
    SESSION_COOKIE_SECURE = os.getenv('SESSION_COOKIE_SECURE', 'False').lower() == 'true'
    REMEMBER_COOKIE_HTTPONLY = True

    # CORS origins for React frontend
    CORS_ORIGINS = [
        origin.strip()
        for origin in os.getenv(
            'CORS_ORIGINS',
            'http://localhost:5173,http://127.0.0.1:5173,http://localhost:5174,http://127.0.0.1:5174',
        ).split(',')
        if origin.strip()
    ]

    # Authentication rate limiting and temporary restriction duration
    AUTH_RATE_LIMIT_MAX_ATTEMPTS = int(os.getenv('AUTH_RATE_LIMIT_MAX_ATTEMPTS', '20'))
    AUTH_RATE_LIMIT_WINDOW_SECONDS = int(os.getenv('AUTH_RATE_LIMIT_WINDOW_SECONDS', '60'))
    LOCKOUT_DURATION_MINUTES = int(os.getenv('LOCKOUT_DURATION_MINUTES', '15'))

    # Set False only during automated unit tests when explicitly overridden
    TESTING = False
    WTF_CSRF_ENABLED = True


class TestConfig(Config):
    """Isolated configuration for automated unit and integration tests."""

    TESTING = True
    DEBUG = True
    SECRET_KEY = 'test-secret-key-for-pytest'
    SQLALCHEMY_DATABASE_URI = 'sqlite:///:memory:'
    SQLALCHEMY_ENGINE_OPTIONS = {}
    LOCKOUT_DURATION_MINUTES = 15
