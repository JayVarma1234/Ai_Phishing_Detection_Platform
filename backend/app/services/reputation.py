"""Lookups against VirusTotal (v3) and Google Safe Browsing (v5).

Both are optional. A missing key, quota limit or outage is reported in the
result and never fails the scan.
"""
import base64

import httpx

from ..config.settings import get_settings

VT_URL = "https://www.virustotal.com/api/v3/urls"
SB_URL = "https://safebrowsing.googleapis.com/v5/urls:search"
TIMEOUT = 8.0


def _status(status: str, detail: str, **extra) -> dict:
    return {"status": status, "detail": detail, **extra}


def check_virustotal(url: str, transport: httpx.BaseTransport | None = None) -> dict:
    settings = get_settings()
    if not settings.virustotal_api_key:
        return _status("not_configured", "No API key set")
    url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    headers = {"x-apikey": settings.virustotal_api_key}
    try:
        with httpx.Client(timeout=TIMEOUT, transport=transport) as client:
            response = client.get(f"{VT_URL}/{url_id}", headers=headers)
            if response.status_code == 404:
                if settings.virustotal_submit_unknown:
                    client.post(VT_URL, headers=headers, data={"url": url}).raise_for_status()
                    return _status("unknown", "Not seen before; submitted for analysis. Scan again later.")
                return _status("unknown", "VirusTotal has no report for this URL")
            if response.status_code == 429:
                return _status("unavailable", "Rate limit reached; try again in a minute")
            response.raise_for_status()
            stats = response.json()["data"]["attributes"]["last_analysis_stats"]
            malicious = int(stats.get("malicious", 0))
            suspicious = int(stats.get("suspicious", 0))
            total = sum(int(v) for v in stats.values())
    except (httpx.HTTPError, KeyError, TypeError, ValueError, AttributeError):
        return _status("unavailable", "VirusTotal could not be reached or rejected the request")
    detail = f"{malicious} malicious and {suspicious} suspicious of {total} engines"
    state = "flagged" if malicious or suspicious else "clean"
    return _status(state, detail, malicious=malicious, suspicious=suspicious)


def check_safe_browsing(urls: list[str], transport: httpx.BaseTransport | None = None) -> dict:
    key = get_settings().safe_browsing_api_key
    if not key:
        return _status("not_configured", "No API key set")
    params = [("alt", "json"), *(("urls", u) for u in urls[:50])]
    try:
        with httpx.Client(timeout=TIMEOUT, transport=transport) as client:
            response = client.get(SB_URL, params=params, headers={"x-goog-api-key": key})
            response.raise_for_status()
            matches = response.json().get("threats", [])
        threats = sorted({t for match in matches for t in match.get("threatTypes", [])})
    except (httpx.HTTPError, TypeError, ValueError, AttributeError):
        return _status("unavailable", "Safe Browsing could not be reached or rejected the request")
    if matches:
        return _status("flagged", "Listed as: " + ", ".join(threats or ["unsafe"]), threats=threats)
    return _status("clean", "Not on Google's unsafe lists")
