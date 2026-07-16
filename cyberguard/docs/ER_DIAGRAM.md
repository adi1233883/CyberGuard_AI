# Entity-Relationship Diagram

The diagram below (Mermaid syntax) renders automatically on GitHub and most
Markdown viewers that support Mermaid.

```mermaid
erDiagram
    USER ||--o| USERPROFILE : has
    USER ||--o{ OTPVERIFICATION : requests
    USER ||--o{ LOGINHISTORY : generates
    USER ||--o{ THREATALERT : triggers
    USER ||--o{ URLSCANRESULT : performs
    USER ||--o{ FILESCANRESULT : performs
    USER ||--o{ ACTIVITYLOG : performs

    USER {
        int id PK
        string username
        string email
        string password
        bool is_active
        bool is_staff
        datetime date_joined
    }

    USERPROFILE {
        int id PK
        int user_id FK
        bool email_verified
        int failed_login_attempts
        bool is_locked
        datetime locked_until
        string last_login_ip
        datetime last_seen
        int security_score
    }

    OTPVERIFICATION {
        int id PK
        int user_id FK
        string code
        string purpose
        datetime created_at
        bool is_used
    }

    LOGINHISTORY {
        int id PK
        int user_id FK
        string ip_address
        string user_agent
        bool was_successful
        datetime timestamp
    }

    THREATALERT {
        int id PK
        int user_id FK
        string threat_type
        string risk_level
        text description
        string ip_address
        bool is_resolved
        datetime created_at
    }

    URLSCANRESULT {
        int id PK
        int user_id FK
        string url
        string verdict
        int score
        text reasons
        datetime scanned_at
    }

    FILESCANRESULT {
        int id PK
        int user_id FK
        string file_name
        int file_size
        string verdict
        text reasons
        datetime scanned_at
    }

    ACTIVITYLOG {
        int id PK
        int user_id FK
        string action
        string description
        string ip_address
        string user_agent
        datetime timestamp
    }
```

### Relationship Summary
- One `User` has exactly one `UserProfile` (1:1) — auto-created via a Django signal.
- One `User` can have many `OTPVerification`, `LoginHistory`, `ThreatAlert`,
  `URLScanResult`, `FileScanResult`, and `ActivityLog` records (1:N).
- All child tables cascade-delete when the parent `User` is deleted.
