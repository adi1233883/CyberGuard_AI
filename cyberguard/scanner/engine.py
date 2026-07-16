"""
Rule-based scanning engines
============================
url_checker  - inspects a URL string for common phishing indicators.
file_checker - inspects an uploaded file's metadata for common risk indicators.

Both are intentionally simple, transparent, rule-based systems (no external
API calls) so results are explainable - well suited to an academic project.
"""

import re
import os
from urllib.parse import urlparse

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "account", "update", "secure", "banking", "confirm",
    "signin", "password", "wallet", "gift", "bonus", "free", "urgent",
    "suspended", "click", "prize",
]

SUSPICIOUS_TLDS = [".xyz", ".top", ".click", ".gq", ".tk", ".ml", ".cf", ".ga", ".buzz", ".rest"]

IP_PATTERN = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def check_url(url: str):
    """
    Analyze a URL using rule-based heuristics.
    Returns (verdict, score, reasons_list).
    verdict in {'safe', 'suspicious', 'dangerous'}
    score: 0-100 risk score (higher = riskier)
    """
    reasons = []
    score = 0

    parsed = urlparse(url if "://" in url else f"http://{url}")
    hostname = parsed.hostname or ""
    scheme = parsed.scheme

    # 1. HTTPS check
    if scheme != "https":
        score += 20
        reasons.append("URL does not use HTTPS encryption (insecure connection).")

    # 2. IP address used instead of domain name
    if IP_PATTERN.match(hostname):
        score += 30
        reasons.append("URL uses a raw IP address instead of a domain name - a common phishing tactic.")

    # 3. Suspicious keywords in the URL
    lowered = url.lower()
    found_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in lowered]
    if found_keywords:
        score += min(len(found_keywords) * 8, 25)
        reasons.append(f"Contains suspicious keyword(s): {', '.join(found_keywords[:5])}.")

    # 4. Excessive URL length
    if len(url) > 100:
        score += 10
        reasons.append("URL is unusually long, which can be used to hide the real destination.")

    # 5. Excessive special characters / subdomains
    special_char_count = len(re.findall(r"[-_@%]", url))
    if special_char_count > 5:
        score += 10
        reasons.append("URL contains an unusually high number of special characters.")

    subdomain_count = hostname.count(".")
    if subdomain_count > 3:
        score += 15
        reasons.append("URL has an excessive number of subdomains, often used to disguise phishing links.")

    # 6. Suspicious / disposable-looking TLD
    if any(hostname.endswith(tld) for tld in SUSPICIOUS_TLDS):
        score += 15
        reasons.append("Domain uses a top-level domain (TLD) commonly associated with spam or phishing sites.")

    # 7. '@' symbol trick (browser ignores everything before @ )
    if "@" in url:
        score += 20
        reasons.append("URL contains an '@' symbol, which can be used to disguise the actual destination domain.")

    # 8. Hyphen-heavy domain (typosquatting indicator)
    if hostname.count("-") >= 3:
        score += 10
        reasons.append("Domain name contains multiple hyphens, a common typosquatting pattern.")

    score = min(score, 100)

    if score >= 50:
        verdict = "dangerous"
    elif score >= 20:
        verdict = "suspicious"
    else:
        verdict = "safe"
        reasons.append("No major red flags detected based on rule-based analysis.")

    return verdict, score, reasons


def check_file(filename: str, size_bytes: int, max_size_mb: int, dangerous_extensions: list):
    """
    Analyze an uploaded file's metadata using rule-based heuristics.
    Returns (verdict, reasons_list).
    """
    reasons = []
    risk_points = 0

    name_lower = filename.lower()
    _, ext = os.path.splitext(name_lower)

    # 1. Dangerous extension check
    if ext in dangerous_extensions:
        risk_points += 50
        reasons.append(f"File extension '{ext}' is commonly associated with executable/malicious files.")

    # 2. Double extension check (e.g. invoice.pdf.exe)
    parts = name_lower.split(".")
    if len(parts) > 2:
        second_last_ext = f".{parts[-2]}"
        if second_last_ext in [".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt"]:
            risk_points += 40
            reasons.append(f"File has a double extension ('{second_last_ext}{ext}'), a common malware disguise technique.")

    # 3. Empty file check
    if size_bytes == 0:
        risk_points += 15
        reasons.append("File is empty (0 bytes), which is unusual and could indicate a corrupted or crafted file.")

    # 4. Oversized file check
    max_bytes = max_size_mb * 1024 * 1024
    if size_bytes > max_bytes:
        risk_points += 20
        reasons.append(f"File exceeds the maximum allowed size of {max_size_mb} MB.")

    # 5. No extension at all
    if ext == "":
        risk_points += 10
        reasons.append("File has no extension, making its type impossible to verify.")

    risk_points = min(risk_points, 100)

    if risk_points >= 50:
        verdict = "dangerous"
    elif risk_points >= 15:
        verdict = "suspicious"
    else:
        verdict = "safe"
        reasons.append("No major red flags detected based on file metadata analysis.")

    return verdict, reasons
