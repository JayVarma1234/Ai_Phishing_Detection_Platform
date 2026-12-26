"""Keyword, threat and link analysis for email text."""
import re
from html.parser import HTMLParser

from ..utils.url_utils import parse_url, split_domain
from . import reputation
from .risk import level_for
from .url_analyzer import BRANDS, analyze_url

# category -> (label, points for first hit, maximum points, patterns)
RULES = {
    "urgency": ("Urgent or pressuring language", 12, 24, [
        r"\burgent(ly)?\b", r"\bimmediate(ly)?\b", r"\bact now\b", r"\bwithin \d+ (hours?|days?)\b",
        r"\bfinal (notice|warning)\b", r"\bexpires? (today|soon)\b", r"\bas soon as possible\b",
    ]),
    "threat": ("Threatening language", 18, 30, [
        r"\b(account|access|card)\b.{0,40}\b(suspended|locked|blocked|terminated|disabled|closed)\b",
        r"\b(suspend|lock|block|terminate|disable|close)\b.{0,20}\byour account\b",
        r"\blegal action\b", r"\barrest warrant\b", r"\bpenalty\b", r"\bunauthori[sz]ed (access|transaction|login)\b",
    ]),
    "credentials": ("Asks you to sign in or share secrets", 25, 40, [
        r"\b(verify|confirm|update|validate)\b.{0,30}\b(account|identity|password|details|information|kyc)\b",
        r"\b(click|tap)\b.{0,30}\b(log ?in|sign ?in|verify)\b",
        r"\b(share|send|enter|provide|reply with)\b.{0,30}\b(otp|pin|cvv|password|card number)\b",
        r"\breset your password\b",
    ]),
    "lure": ("Too-good-to-be-true offer", 20, 35, [
        r"\byou('ve| have)? (won|been selected)\b", r"\blottery\b", r"\bprize\b", r"\bfree gift\b",
        r"\bclaim (your|now)\b", r"\bguaranteed (income|returns)\b", r"\binheritance\b",
    ]),
    "payment": ("Unusual payment request", 20, 35, [
        r"\bgift cards?\b", r"\bwire transfer\b", r"\bbitcoin\b|\bcrypto(currency)?\b",
        r"\bprocessing fee\b", r"\bpay\b.{0,20}\b(now|immediately)\b",
    ]),
    "greeting": ("Generic greeting", 8, 8, [r"\bdear (customer|user|member|sir|madam|account holder|valued)\b"]),
    "attachment": ("Mentions a risky attachment type", 20, 20, [
        r"\b[\w-]+\.(exe|scr|bat|js|vbs|iso|apk|html?|docm|xlsm)\b(?![./])",
    ]),
}
FREE_MAIL = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "rediffmail.com", "proton.me"}
URL_RE = re.compile(r"""(?:https?://|www\.)[^\s<>"')\]]+""", re.I)
DOMAIN_IN_TEXT = re.compile(r"\b((?:[a-z0-9-]+\.)+[a-z]{2,})\b", re.I)
MAX_LINKS = 20


class _Anchors(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str]] = []  # (href, visible text)
        self.text: list[str] = []
        self._href = None
        self._label: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href") or ""
            self._label = []

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href, "".join(self._label).strip()))
            self._href = None

    def handle_data(self, data):
        self.text.append(data)
        if self._href is not None:
            self._label.append(data)


def _extract(body: str) -> tuple[str, list[tuple[str, str]]]:
    """Return readable text plus (url, visible label) pairs, for plain or HTML mail."""
    anchors: list[tuple[str, str]] = []
    text = body
    if re.search(r"<\s*(a|html|body|div|p|br|table)\b", body, re.I):
        parser = _Anchors()
        parser.feed(body)
        parser.close()
        anchors = [(h, t) for h, t in parser.links if h.lower().startswith(("http", "www."))]
        text = " ".join(parser.text)
    seen = {href for href, _ in anchors}
    for match in URL_RE.findall(text):
        url = match.rstrip(".,;:!?")
        if url not in seen:
            seen.add(url)
            anchors.append((url, ""))
    return text, anchors


def _sender_findings(sender: str) -> list[dict]:
    match = re.search(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)", sender)
    if not match:
        return []
    domain = split_domain(match.group(1).lower())[0]
    display = sender[: match.start()].lower().replace(" ", "")
    for brand, domains in BRANDS.items():
        claims = brand in display or brand in domain.split(".")[0]
        if claims and domain not in domains:
            where = "a free email service" if domain in FREE_MAIL else domain
            return [{"category": "sender", "message": f"Sender claims to be '{brand}' but writes from {where}", "points": 35}]
    return []


def analyze_email(sender: str, subject: str, body: str) -> dict:
    text, links = _extract(body)
    searchable = re.sub(r"\s+", " ", f"{subject}\n{text}").lower()
    findings: list[dict] = []

    for category, (label, base, cap, patterns) in RULES.items():
        matched = []
        for pattern in patterns:
            found = re.search(pattern, searchable)
            if found:
                matched.append(found.group(0)[:60])
        if matched:
            points = min(base + 6 * (len(matched) - 1), cap)
            findings.append({"category": category, "message": label, "matches": matched[:4], "points": points})

    findings.extend(_sender_findings(sender))

    analysed, mismatch = [], False
    for href, label in links[:MAX_LINKS]:
        try:
            parsed = parse_url(href)
        except ValueError:
            continue
        score, url_findings = analyze_url(parsed)
        shown = DOMAIN_IN_TEXT.search(label)
        if shown and split_domain(shown.group(1).lower())[0] != parsed.registered_domain:
            score = min(score + 50, 100)
            mismatch = True
            url_findings.append({"message": f"Text shows {shown.group(1)} but the link goes elsewhere", "points": 50})
        analysed.append({"url": parsed.url, "score": score, "risk_level": level_for(score),
                         "findings": [f["message"] for f in url_findings]})

    safe_browsing = reputation.check_safe_browsing([a["url"] for a in analysed]) if analysed else {
        "status": "skipped", "detail": "No links found"}

    worst = max((a["score"] for a in analysed), default=0)
    if worst >= 30:
        findings.append({"category": "links", "message": "Contains suspicious links", "points": min(worst, 50)})
    if mismatch:
        findings.append({"category": "links", "message": "A link's visible address does not match its destination", "points": 20})

    score = min(sum(f["points"] for f in findings), 100)
    if safe_browsing["status"] == "flagged":
        score = max(score, 95)
    level = level_for(score)
    status = {
        "HIGH": "Warning: Likely phishing attempt",
        "MEDIUM": "Warning: Possible phishing attempt",
        "LOW": "No strong warning signs",
    }[level]
    return {
        "score": score,
        "risk_level": level,
        "status": status,
        "findings": findings,
        "links": analysed,
        "links_found": len(links),
        "sources": {"safe_browsing": safe_browsing},
    }
