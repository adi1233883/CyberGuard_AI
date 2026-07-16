# Database Schema

All models use Django's default `BigAutoField` primary key (`id`) unless noted.

## accounts app

### UserProfile (extends `auth.User` 1-to-1)
| Field                 | Type              | Notes                                   |
|------------------------|-------------------|------------------------------------------|
| user                  | OneToOneField(User) | CASCADE delete                          |
| email_verified        | BooleanField       | default False                            |
| failed_login_attempts | PositiveIntegerField | default 0                              |
| is_locked             | BooleanField       | default False                            |
| locked_until          | DateTimeField      | nullable                                 |
| last_login_ip         | GenericIPAddressField | nullable                              |
| last_seen             | DateTimeField      | nullable, updated by ActivityTrackingMiddleware |
| security_score        | PositiveIntegerField | cached password-strength contribution  |
| created_at / updated_at | DateTimeField    | auto                                     |

### OTPVerification
| Field     | Type        | Notes                                  |
|-----------|-------------|------------------------------------------|
| user      | ForeignKey(User) | CASCADE                              |
| code      | CharField(6)| 6-digit numeric OTP                     |
| purpose   | CharField   | signup / reset / login                  |
| created_at| DateTimeField | auto                                   |
| is_used   | BooleanField | default False                          |

### LoginHistory
| Field         | Type        | Notes                          |
|---------------|-------------|----------------------------------|
| user          | ForeignKey(User) | CASCADE                     |
| ip_address    | GenericIPAddressField | nullable               |
| user_agent    | CharField(300) |                               |
| was_successful| BooleanField | default True                   |
| timestamp     | DateTimeField | auto                           |
| location_guess| CharField(150) | default "Unknown"             |

---

## threats app

### ThreatAlert
| Field        | Type        | Notes                                             |
|--------------|-------------|-----------------------------------------------------|
| user         | ForeignKey(User) | CASCADE                                        |
| threat_type  | CharField   | brute_force / multiple_failed_logins / suspicious_time / unknown_device / multiple_attempts / suspicious_behavior / phishing_url / malicious_file |
| risk_level   | CharField   | low / medium / high                                |
| description  | TextField   |                                                     |
| ip_address   | GenericIPAddressField | nullable                                 |
| is_resolved  | BooleanField | default False                                     |
| created_at   | DateTimeField | auto                                              |

---

## scanner app

### URLScanResult
| Field      | Type        | Notes                              |
|------------|-------------|---------------------------------------|
| user       | ForeignKey(User) | CASCADE                          |
| url        | URLField(1000) |                                   |
| verdict    | CharField   | safe / suspicious / dangerous        |
| score      | IntegerField | 0-100 risk score                    |
| reasons    | TextField   | newline-separated findings           |
| scanned_at | DateTimeField | auto                               |

### FileScanResult
| Field      | Type        | Notes                                  |
|------------|-------------|-------------------------------------------|
| user       | ForeignKey(User) | CASCADE                              |
| file_name  | CharField(255) |                                       |
| file_size  | PositiveBigIntegerField | bytes                       |
| verdict    | CharField   | safe / suspicious / dangerous            |
| reasons    | TextField   | newline-separated findings               |
| scanned_at | DateTimeField | auto                                    |

---

## logs_app app

### ActivityLog
| Field       | Type        | Notes                                                  |
|-------------|-------------|-----------------------------------------------------------|
| user        | ForeignKey(User) | CASCADE, nullable                                     |
| action      | CharField   | login/logout/failed_login/password_change/password_reset/otp_verify/url_scan/file_scan/account_locked/account_unlocked/registration/threat_detected/profile_update |
| description | CharField(255) |                                                        |
| ip_address  | GenericIPAddressField | nullable                                       |
| user_agent  | CharField(300) |                                                        |
| timestamp   | DateTimeField | auto, indexed                                          |

---

## Built-in Django tables used
- `auth_user` — Django's default User model (username, email, password hash, etc.)
- `django_session` — session storage
- `django_admin_log` — Django Admin's built-in change history
