# Project Architecture

## High-Level Overview

CyberGuard AI follows Django's standard MVT (Model-View-Template) pattern, split across
seven focused apps so each concern (auth, dashboard, threats, scanning, logging,
reporting) stays independently testable and readable.

```
┌─────────────────────────────────────────────────────────────────────┐
│                          Browser (Bootstrap 5 UI)                    │
└───────────────────────────────┬───────────────────────────────────────┘
                                 │ HTTP
┌───────────────────────────────▼───────────────────────────────────────┐
│                         Django URL Router (cyberguard/urls.py)        │
├───────────┬───────────┬───────────┬───────────┬───────────┬───────────┤
│  core     │ accounts  │ dashboard │  threats  │  scanner  │  logs_app │
│ (landing) │ (auth,    │ (metrics, │ (rule     │ (URL &    │ (activity │
│           │  OTP,     │  charts,  │  engine,  │  file     │  log      │
│           │  lockout) │  scoring) │  alerts)  │  checks)  │  viewer)  │
└───────────┴─────┬─────┴─────┬─────┴─────┬─────┴─────┬─────┴───────────┘
                   │           │           │           │
                   ▼           ▼           ▼           ▼
         ┌─────────────────────────────────────────────────┐
         │        Shared Models Layer (Django ORM)          │
         │  UserProfile, OTPVerification, LoginHistory,     │
         │  ThreatAlert, URLScanResult, FileScanResult,     │
         │  ActivityLog                                     │
         └─────────────────────┬─────────────────────────────┘
                                ▼
                     ┌────────────────────┐
                     │   SQLite / MySQL    │
                     └────────────────────┘

         reports app reads from all of the above to build
         PDF (ReportLab) and CSV exports.
```

## Request Flow: Login with Threat Detection

1. User submits the login form (`accounts/views.py::login_view`).
2. Credentials are checked via Django's `authenticate()`.
3. On success: a `LoginHistory` row is written, `ActivityLog.record()` logs the event,
   and `threats.engine.analyze_login()` runs 5 rule checks (failed-attempt rate,
   brute-force volume, odd login hour, unknown device, unfamiliar IP). Any matches create
   a `ThreatAlert` and trigger an email via `accounts.utils.send_security_alert_email()`.
4. On failure: `UserProfile.failed_login_attempts` increments; if it reaches
   `MAX_FAILED_LOGIN_ATTEMPTS` (5), the account is locked for
   `ACCOUNT_LOCKOUT_DURATION_MINUTES` (15) and an alert email is sent.
5. `core.middleware.SessionTimeoutMiddleware` then enforces an idle timeout on every
   subsequent request, and `ActivityTrackingMiddleware` updates `UserProfile.last_seen`.

## Security Health Score Pipeline

`dashboard/scoring.py::calculate_security_score(user)` reads:
- cached password-strength score on `UserProfile` (max 30 pts)
- email verification flag (max 20 pts)
- current failed-login count (max 20 pts)
- `ThreatAlert` history in the last 30 days (max 20 pts)
- account lock status (max 10 pts)

...and produces a 0–100 score, a label (Excellent / Good / Needs Improvement / High Risk),
and a list of plain-English recommendations. This same function powers both the
dashboard widget and the PDF report.

## Rule-Based Scanning Engines

- `scanner/engine.py::check_url()` — pure-function heuristic scorer for phishing URLs
  (HTTPS, IP-literal hosts, suspicious keywords, length, special characters, TLD list,
  `@`-symbol trick, hyphen count). No external API calls — fully offline and explainable.
- `scanner/engine.py::check_file()` — inspects filename/size metadata only (extension list,
  double-extension trick, empty files, oversized files). File contents are never scanned
  or stored, keeping the demo safe to run with arbitrary uploads.

## Middleware Stack

| Middleware                        | Responsibility                                  |
|------------------------------------|--------------------------------------------------|
| `SessionTimeoutMiddleware`         | Auto-logout after `SESSION_IDLE_TIMEOUT` seconds  |
| `ActivityTrackingMiddleware`       | Updates `UserProfile.last_seen` on every request  |

Both are custom, added in `cyberguard/settings.py::MIDDLEWARE` after Django's built-ins.

## Why Rule-Based Instead of ML?

For an academic/portfolio context, transparent rule-based logic is preferable to a
black-box model: every decision can be traced to a specific, explainable condition,
which is easier to demonstrate, defend in an interview, and extend later (e.g. swapping
a rule for a trained classifier without changing the surrounding architecture).
