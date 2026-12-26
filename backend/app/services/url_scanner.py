"""Combines the rule-based checks with the reputation services."""
from ..utils.url_utils import parse_url
from . import reputation
from .risk import HIGH_AT, MEDIUM_AT, level_for
from .url_analyzer import analyze_url

STATUS = {"HIGH": "Likely phishing website", "MEDIUM": "Suspicious website", "LOW": "No strong warning signs"}


def scan_url(raw: str) -> dict:
    parsed = parse_url(raw)
    score, findings = analyze_url(parsed)
    virustotal = reputation.check_virustotal(parsed.url)
    safe_browsing = reputation.check_safe_browsing([parsed.url])

    if safe_browsing["status"] == "flagged":
        score = max(score, 95)
    if virustotal["status"] == "flagged":
        if virustotal["malicious"] >= 3:
            score = max(score, 90)
        else:
            score = max(score + 15, MEDIUM_AT if virustotal["malicious"] else score)
    score = min(score, 100)

    level = level_for(score)
    status = STATUS[level]
    if "flagged" in (safe_browsing["status"], virustotal["status"]) and score >= HIGH_AT:
        status = "Reported as dangerous"
    return {
        "url": parsed.url,
        "domain": parsed.registered_domain,
        "score": score,
        "risk_level": level,
        "status": status,
        "findings": findings,
        "sources": {"virustotal": virustotal, "safe_browsing": safe_browsing},
    }
