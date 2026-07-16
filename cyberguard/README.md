# CyberGuard AI

**Intelligent Cybersecurity Framework for Threat Detection and Network Protection**

CyberGuard AI is a full-stack Django web application that simulates a modern cybersecurity
monitoring platform. It combines hardened authentication, rule-based threat detection, a
security health scoring engine, a phishing URL checker, a file risk scanner, activity
auditing, email alerting, and PDF/CSV reporting into one cohesive product.

Built as a BCA major project / internship deliverable / portfolio piece, the codebase follows
Django best practices, is fully modular, and is documented for easy evaluation.

---

## Table of Contents

1. [Features](#features)
2. [Technology Stack](#technology-stack)
3. [Project / Folder Structure](#project--folder-structure)
4. [Installation Guide](#installation-guide)
5. [Environment Variables](#environment-variables)
6. [Default Ports & URLs](#default-ports--urls)
7. [Documentation](#documentation)
8. [Security Notes](#security-notes)
9. [License](#license)

---

## Features

### 🔐 Authentication
- Registration with email OTP verification
- Login / Logout
- Forgot password + OTP-based password reset
- Change password (while logged in)
- Django's PBKDF2 password hashing + strong password validators
- Idle session timeout (auto logout) and hard session expiry
- Account lockout after 5 consecutive failed login attempts (auto-unlocks after a cooldown)

### 📊 User Dashboard
- Welcome card, Security Health Score ring, failed login count, last login, active sessions
- Recent activity timeline and rotating security tips
- Chart.js visualisations: login activity, threat distribution, scan results

### 🛡 Threat Detection Engine (rule-based)
- Multiple failed login attempts
- Brute-force pattern detection
- Suspicious login time (outside typical hours)
- Unknown browser/device fingerprint
- New/unusual IP address behaviour
- Generates Low / Medium / High risk alerts automatically

### 💯 Security Health Score (0–100)
Weighted score based on password strength, email verification, failed logins, recent
security events, and account lock status — with plain-English recommendations.

### 🔗 URL Phishing Checker
Rule-based checks: HTTPS usage, raw IP hostnames, suspicious keywords, URL length,
special characters, subdomain count, suspicious TLDs, `@` symbol tricks, and
hyphen-heavy typosquatting domains. Produces Safe / Suspicious / Dangerous + reasons.

### 📁 File Scanner
Checks file extension against a dangerous-extension list, double extensions
(e.g. `invoice.pdf.exe`), empty files, and oversized files. Produces
Safe / Suspicious / Potentially Dangerous + reasons. Scan history is stored
(metadata only — file contents are never persisted).

### 🧾 Activity Logs
Every login, logout, failed login, password change, OTP verification, URL scan,
and file scan is recorded with search + filter + pagination.

### 📧 Email Alerts (Gmail SMTP)
New login, password reset, password changed, and account locked notifications.
Falls back to the Django console backend automatically if no SMTP credentials
are configured, so the app is fully demoable without email setup.

### 🧑‍💼 Admin Tools
- Custom-built analytics dashboard (separate from Django Admin) with platform-wide charts
- User activation/deactivation
- Full Django Admin for direct data management (users, logs, threats, scans)

### 📄 Reports
- On-screen Security Summary
- Downloadable PDF security report (ReportLab)
- Downloadable CSV of activity logs

### 🤖 AI Phishing Email Detector (Google Gemini)
Paste an email or upload a `.txt`/`.eml` file. Gemini analyzes it and returns:
Phishing Probability (0–100%), Risk Level (Safe / Suspicious / High Risk), a plain-English
summary, flagged indicators (fake sender, suspicious URLs, urgent language, fake login
requests, banking scams, QR-code scams, attachment risk, social engineering, credential
harvesting), and concrete recommendations. High-risk results also raise a threat alert.
Scan history is stored per user.

### 💬 AI Security Assistant Chatbot (Google Gemini)
A chat interface (right = you, left = AI) that answers cybersecurity questions only —
SQL injection, XSS, ransomware, Zero Trust, hashing vs encryption, DDoS, securing Django
apps, and more. Off-topic questions get a polite redirect instead of an answer. Supports
Markdown responses, a typing animation, copy-to-clipboard, clear-chat, and remembers the
conversation for the current session.

**Both AI features require a `GEMINI_API_KEY`** (see [Environment Variables](#environment-variables)).
Without one, both pages still load and respond — they just show a friendly "AI not configured"
message instead of a result, so the rest of the demo is never blocked.

---

## Technology Stack

| Layer          | Technology                                   |
|----------------|-----------------------------------------------|
| Backend        | Django (5.x/6.x)                              |
| Frontend       | HTML5, CSS3, Bootstrap 5, Bootstrap Icons     |
| Charts         | Chart.js                                      |
| Database       | SQLite (default) — swappable to MySQL         |
| PDF Generation | ReportLab                                     |
| Auth           | Django's built-in auth system + custom OTP    |
| Email          | Gmail SMTP (console backend fallback for dev) |

---

## Project / Folder Structure

```
cyberguard/
├── cyberguard/            # Project settings, root URLconf, WSGI/ASGI
│   ├── settings.py
│   ├── urls.py
│   └── wsgi.py
├── core/                  # Landing page, shared middleware, base models
│   ├── middleware.py      # SessionTimeoutMiddleware, ActivityTrackingMiddleware
│   ├── context_processors.py
│   └── views.py
├── accounts/              # Auth: register, login, OTP, password reset/change
│   ├── models.py          # UserProfile, OTPVerification, LoginHistory
│   ├── forms.py
│   ├── utils.py           # OTP + alert email helpers, password strength scoring
│   └── views.py
├── dashboard/             # User dashboard + custom admin analytics dashboard
│   ├── scoring.py         # Security Health Score engine
│   └── views.py
├── threats/               # Rule-based threat detection engine + alerts UI
│   ├── engine.py
│   └── models.py
├── scanner/               # URL phishing checker + file scanner
│   ├── engine.py
│   └── models.py
├── logs_app/              # Central ActivityLog model + log viewer
│   └── models.py
├── reports/               # Security summary, PDF export, CSV export
│   └── views.py
├── templates/             # All HTML templates (dark cyber theme)
├── static/                # CSS/JS
├── docs/                  # Additional documentation (ER diagram, architecture, schema)
├── requirements.txt
├── .env.example
└── manage.py
```

---

## Installation Guide

### 1. Clone & create a virtual environment
```bash
git clone <your-repo-url> cyberguard
cd cyberguard
python -m venv venv
source venv/bin/activate      # Windows: venv\Scripts\activate
```

### 2. Install dependencies
```bash
pip install -r requirements.txt
```

### 3. Configure environment variables
Copy `.env.example` to `.env` and fill in values (or export them directly in your shell).
At minimum, set a `DJANGO_SECRET_KEY` for anything beyond local demo use.

For Gmail SMTP alerts, generate a Gmail **App Password** (Google Account →
Security → 2-Step Verification → App Passwords) and set `EMAIL_HOST_USER` /
`EMAIL_HOST_PASSWORD`. If left unset, emails are printed to the console instead.

For the AI Phishing Detector and AI Security Assistant, get a free Gemini API key at
https://aistudio.google.com/apikey and set `GEMINI_API_KEY`. Without it, both AI pages
still load normally but return a friendly "AI not configured" message instead of a result.

### 4. Run migrations
```bash
python manage.py makemigrations
python manage.py migrate
```

### 5. Create a superuser (for Django Admin + Admin Analytics Dashboard)
```bash
python manage.py createsuperuser
```

### 6. Collect static files (production only)
```bash
python manage.py collectstatic
```

### 7. Run the development server
```bash
python manage.py runserver
```
Visit **http://127.0.0.1:8000/**

---

## Environment Variables

| Variable               | Purpose                                       | Default (if unset)          |
|-------------------------|-----------------------------------------------|------------------------------|
| `DJANGO_SECRET_KEY`     | Django cryptographic secret key                | insecure dev key            |
| `DJANGO_DEBUG`          | Debug mode (`True`/`False`)                    | `True`                       |
| `DJANGO_ALLOWED_HOSTS`  | Comma-separated allowed hosts                  | `*`                          |
| `EMAIL_HOST_USER`       | Gmail address used to send alerts               | — (console backend used)    |
| `EMAIL_HOST_PASSWORD`   | Gmail App Password                              | —                             |
| `GEMINI_API_KEY`        | Google Gemini API key for AI features           | — (AI pages show a fallback message) |
| `GEMINI_MODEL`          | Gemini model name to use                        | `gemini-2.5-flash`            |
| `DB_NAME/USER/PASSWORD/HOST/PORT` | MySQL settings (only if you switch DB) | —                    |

---

## Default Ports & URLs

| Page                        | URL                              |
|-----------------------------|-----------------------------------|
| Landing page                | `/`                               |
| Register                    | `/accounts/register/`             |
| Login                       | `/accounts/login/`                |
| User Dashboard              | `/dashboard/`                     |
| Threat Alerts               | `/threats/`                       |
| URL Phishing Checker        | `/scanner/url/`                   |
| File Scanner                | `/scanner/file/`                  |
| Activity Logs               | `/logs/`                          |
| Reports                     | `/reports/`                       |
| AI Phishing Detector        | `/ai/phishing-detector/`          |
| AI Security Assistant       | `/ai/assistant/`                  |
| Admin Analytics (custom)    | `/dashboard/admin-panel/`         |
| Django Admin                | `/admin/`                         |

---

## Documentation

Additional docs are in the [`docs/`](docs/) folder:
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — system architecture & request flow
- [`docs/DATABASE_SCHEMA.md`](docs/DATABASE_SCHEMA.md) — full table/field reference
- [`docs/ER_DIAGRAM.md`](docs/ER_DIAGRAM.md) — entity-relationship diagram (Mermaid)

---

## Security Notes

- This project uses **transparent, rule-based** detection (not opaque ML) so every verdict
  is explainable — appropriate for an academic setting and easy to defend in a viva/interview.
- Passwords are always hashed via Django's PBKDF2 hasher; plaintext passwords are never stored.
- The file scanner only inspects file **metadata** (name, extension, size) — file contents
  are never persisted to disk.
- `DEBUG=True` and the default `SECRET_KEY` are for local development only — always set
  a real secret key and `DEBUG=False` before any public deployment.

---

## License

This project is provided for educational and portfolio purposes.
