# SecureAccess – IAM & Threat Detection Dashboard

**SecureAccess** is a full-stack Identity and Access Management (IAM) and Cybersecurity Detection & Response (D&R) web application simulating a small-scale Security Operations Center (SOC).

> **Scope Disclaimer:** SecureAccess monitors its **own application security events** (authentication attempts, RBAC access violations, privilege modifications, and account lifecycle actions) stored in MySQL. It is an **academic SOC simulation** designed for learning and demonstrating IAM, SIEM-style logging, rule-based detection, and incident response workflows—not an enterprise-wide SIEM or endpoint detection platform.

---

## Key Capabilities

1. **Identity & Access Management (IAM) with RBAC**
   - **Administrator (`admin`)**: Full user lifecycle management (add, edit, role assignment, activate/disable, lift temporary restrictions, password resets), detection rule configuration, security & audit log monitoring, alert triage, and incident management/containment.
   - **Security Analyst (`analyst`)**: Access to SOC dashboard, security logs (with CSV export), threat alert investigation & escalation, incident lifecycle management, and investigation audit logs.
   - **Normal User (`user`)**: Self-registration (always provisioned with least-privilege `user` role), personal profile updates, password changes, personal login history, and account security status.
2. **Authentication & Security Controls**
   - Secure password hashing (`werkzeug.security`), password strength validation, and session-based authentication (`Flask-Login`).
   - Session-bound CSRF protection (`X-CSRF-Token`) on all state-changing API requests (`POST`, `PUT`, `PATCH`, `DELETE`).
   - Sliding-window auth rate limiting and automatic temporary account lockouts after repeated failed attempts.
   - Parameterized SQLAlchemy ORM queries, generic authentication errors, and environment-driven secrets.
3. **Rule-Based Threat Detection Engine (Python)**
   - **Rule 1 – Suspected Brute-Force Attack**: Flags 5 failed login attempts within 5 minutes (`300s`), generates a `High` alert, and temporarily restricts the account.
   - **Rule 2 – Unauthorized Access Attempt**: Denies (`403`) normal user access to restricted endpoints, logs the event, and creates a `Medium` alert.
   - **Rule 3 – Repeated Access Violations**: Flags 3+ unauthorized attempts within 10 minutes (`600s`) with a `High` alert.
   - **Rule 4 – Suspicious Successful Login**: Flags a successful login occurring after 3+ recent failed login attempts.
   - **Rule 5 – Privilege Modification**: Records an audit trail entry and creates an alert notification whenever a user role changes.
   - **Rule 6 – Disabled Account Activity**: Blocks login attempts on disabled accounts and logs/alerts the activity.
   - Built-in alert deduplication prevents alert flooding within active detection windows.
4. **Incident Management & Audit Logging**
   - Full SOC incident lifecycle: `Open → Under Investigation → In Progress → Resolved → Closed`.
   - Chronological `incident_updates` timeline, analyst assignment, response/containment notes, Admin-only containment account disablement, and downloadable incident reports.
   - Read-only `audit_logs` tracking administrative and analyst actions.

---

## Project Structure

```text
SecurityAccess/
├── .env.example
├── .gitignore
├── README.md
├── database/
│   └── schema.sql               # Complete MySQL 8.0 database schema + default rules
├── backend/
│   ├── app.py                   # Flask application factory, CSRF check, error handlers
│   ├── config.py                # Env-driven MySQL, session, CORS, and rate-limit settings
│   ├── extensions.py            # SQLAlchemy, Flask-Login, CORS instances
│   ├── models.py                # ORM models for all 7 tables
│   ├── init_db.py               # Database/table initialization script
│   ├── seed_demo.py             # Development-only demo data & rule-trigger script
│   ├── requirements.txt
│   ├── routes/                  # REST API blueprints (auth, dashboard, users, logs, alerts, incidents, audit, settings)
│   ├── services/                # Security helpers, logging helpers, threat detection engine
│   └── tests/                   # Automated pytest suite
└── frontend/
    ├── package.json
    ├── index.html
    ├── vite.config.js           # Vite dev server with /api proxy to Flask
    └── src/
        ├── App.jsx
        ├── context/AuthContext.jsx
        ├── services/api.js      # Axios client with automatic CSRF header injection
        ├── styles/global.css    # Brown (#4E342E, #795548) & Grey (#303030, #F2F2F2) theme
        ├── components/          # Layout, StatusBadge, ConfirmModal, StateFeedback
        └── pages/               # Login, Register, Dashboard, Users, Logs, Alerts, Incidents, Audit, Settings, Profile
```

---

## MySQL Configuration & Setup (Windows)

### Option A: Using MySQL Workbench
1. Open **MySQL Workbench** and connect to your local MySQL 8.0 server (`127.0.0.1:3306`).
2. Open `database/schema.sql` (`File → Open SQL Script...`).
3. Execute the entire script. This creates the `secureaccess_db` database, all 7 tables (`users`, `security_logs`, `alerts`, `incidents`, `incident_updates`, `audit_logs`, `detection_rules`), foreign keys, indexes, and the 6 default detection rules.

### Option B: Using the Initialization Script (`init_db.py`)
After configuring `.env` (see below), `python backend/init_db.py` will automatically create `secureaccess_db` (if missing), create all tables, ensure default detection rules exist, and prompt you to create an initial Administrator account.

---

## Step-by-Step Execution Instructions (Windows + VS Code)

1. **Open the Project in VS Code**
   - Open `SecurityAccess` folder in Visual Studio Code.

2. **Create Environment Configuration**
   - Copy `.env.example` to `.env` in the project root:
     ```powershell
     Copy-Item .env.example .env
     ```
   - Edit `.env` and set your local MySQL credentials (`DB_USER`, `DB_PASSWORD`, `DB_HOST=127.0.0.1`, `DB_NAME=secureaccess_db`) and a random `SECRET_KEY`.

3. **Set Up & Run the Flask Backend**
   Open a VS Code terminal in the project root:
   ```powershell
   cd backend
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```
   *(If PowerShell blocks `Activate.ps1`, run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` or invoke `.\venv\Scripts\python.exe` directly.)*

   Initialize the database and optionally load local demo data:
   ```powershell
   python init_db.py
   python seed_demo.py
   ```
   > `seed_demo.py` is **development-only** and prints demo credentials (`admin_soc`, `analyst_maya`, `jdoe`) with default password `SecureDemo@123` (or `DEMO_USER_PASSWORD` from `.env`).

   Start the Flask backend server:
   ```powershell
   python app.py
   ```
   The REST API will listen on `http://127.0.0.1:5000`.

4. **Set Up & Run the React Frontend**
   Open a second VS Code terminal:
   ```powershell
   cd frontend
   npm.cmd install
   npm.cmd run dev
   ```
   Open `http://localhost:5173` in your browser. Vite proxies `/api` requests directly to `http://127.0.0.1:5000`.

---

## Running Automated Backend Tests

From `backend/`:
```powershell
pytest -v
```
Tests run against an isolated in-memory SQLite test configuration (`TestConfig`) and verify:
- CSRF token enforcement on state-changing routes
- Password strength validation and default least-privilege registration
- Role-Based Access Control across `admin`, `analyst`, and `user`
- All 6 rule-based threat detection rules + alert deduplication + temporary account lockout
- Incident escalation, lifecycle transitions, containment permission checks, and exports

---

## REST API Overview

| Module | Endpoints | Allowed Roles |
| --- | --- | --- |
| Auth & Profile | `GET /api/auth/csrf-token`, `GET /api/auth/me`, `POST /api/auth/register`, `POST /api/auth/login`, `POST /api/auth/logout`, `PUT /api/auth/profile`, `PUT /api/auth/change-password`, `GET /api/auth/login-history` | Public (auth routes) / Authenticated |
| Dashboard | `GET /api/dashboard/stats`, `GET /api/dashboard/notifications` | `admin`, `analyst` |
| User Management | `GET/POST /api/users`, `PUT /api/users/<id>`, `PATCH /api/users/<id>/role`, `PATCH /api/users/<id>/status`, `PATCH /api/users/<id>/unrestrict`, `POST /api/users/<id>/reset-password` | `admin` (`GET /api/users/analysts` also `analyst`) |
| Security Logs | `GET /api/logs`, `GET /api/logs/export` | `admin`, `analyst` |
| Threat Alerts | `GET /api/alerts`, `GET /api/alerts/<id>`, `PATCH /api/alerts/<id>/status`, `POST /api/alerts/<id>/escalate` | `admin`, `analyst` |
| Incidents | `GET/POST /api/incidents`, `GET/PUT/PATCH /api/incidents/<id>`, `POST /api/incidents/<id>/notes`, `POST /api/incidents/<id>/disable-account` (`admin` only), `GET /api/incidents/<id>/export` | `admin`, `analyst` |
| Audit Logs | `GET /api/audit-logs` (Read-Only) | `admin`, `analyst` |
| Detection Settings | `GET /api/settings/rules`, `PUT /api/settings/rules/<id>` | `admin` |

---

## Manual Security & API Testing Guide

### 1. Testing with Postman
1. Send `GET http://127.0.0.1:5000/api/auth/csrf-token` and copy the `csrf_token` from the JSON response.
2. Postman automatically stores the Flask `session` cookie.
3. Send `POST http://127.0.0.1:5000/api/auth/login` with header `X-CSRF-Token: <token>` and body `{"identifier": "admin_soc", "password": "<password>"}`.
4. Note the rotated `csrf_token` returned in the login response and use it in `X-CSRF-Token` for subsequent `POST`/`PUT`/`PATCH` requests (such as `PATCH /api/users/4/role`).
5. Verify RBAC by logging in as `jdoe` (`user`) and sending `GET http://127.0.0.1:5000/api/users` → expect `403 Forbidden` and a new `Unauthorized Access Attempt` alert visible to analysts.

### 2. Testing with Burp Suite
1. Configure your browser (or Postman) to proxy through Burp Suite (`127.0.0.1:8080`).
2. **CSRF Verification**: Intercept a `PATCH /api/users/<id>/role` request in Burp Repeater, remove or alter the `X-CSRF-Token` header, and forward → verify Flask rejects the request with `403 Invalid or missing CSRF token`.
3. **Privilege Escalation Prevention**: Intercept `POST /api/auth/register` and inject `"role": "admin"` into the JSON payload → verify the created account is strictly assigned `"role": "user"`.
4. **Brute-Force Detection**: Use Burp Intruder on `POST /api/auth/login` with 5 incorrect passwords for a test account → verify the 5th failure triggers temporary account restriction (`403`) and creates a `Suspected Brute-Force Attack` alert.

### 3. Observing Local Traffic with Wireshark
1. Start Wireshark on the **Loopback (`Npcap Loopback Adapter`)** interface and apply display filter `tcp.port == 5000 || tcp.port == 5173`.
2. Perform a login and inspect HTTP payloads in local dev (`HTTP`) to observe why **HTTPS/TLS** is required outside local development (`SESSION_COOKIE_SECURE=True`), and verify that security logs (`GET /api/logs`) and responses never expose password hashes, plaintext passwords, or database credentials.
