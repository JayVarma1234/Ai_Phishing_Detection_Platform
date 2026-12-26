"""Rule-based URL checks. Each finding adds points to a 0-100 risk score."""
from ..utils.url_utils import ParsedUrl

# brand -> domains that genuinely belong to it (extend as needed)
BRANDS = {
    "paypal": {"paypal.com", "paypal.me"},
    "google": {"google.com", "google.co.in", "google.co.uk"},
    "microsoft": {"microsoft.com", "microsoftonline.com"},
    "apple": {"apple.com"},
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk", "amazonaws.com"},
    "facebook": {"facebook.com"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com", "whatsapp.net"},
    "netflix": {"netflix.com"},
    "linkedin": {"linkedin.com"},
    "dropbox": {"dropbox.com"},
    "flipkart": {"flipkart.com"},
    "paytm": {"paytm.com"},
    "phonepe": {"phonepe.com"},
    "hdfcbank": {"hdfcbank.com", "hdfcbank.bank.in"},
    "icicibank": {"icicibank.com", "icicibank.bank.in"},
    "onlinesbi": {"onlinesbi.sbi", "onlinesbi.com"},
}
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly",
    "cutt.ly", "shorturl.at", "rb.gy",
}
RISKY_TLDS = {"zip", "mov", "tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "country", "work", "rest", "cam"}
BAIT_WORDS = ("login", "signin", "verify", "secure", "account", "update", "confirm", "banking", "password", "wallet", "kyc")
LOOKALIKES = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t"})


def _edit_distance(a: str, b: str) -> int:
    """Edit distance that counts a swap of neighbouring letters as one step."""
    rows = [list(range(len(b) + 1))]
    for i, ca in enumerate(a, 1):
        row = [i]
        for j, cb in enumerate(b, 1):
            cost = min(rows[i - 1][j] + 1, row[j - 1] + 1, rows[i - 1][j - 1] + (ca != cb))
            if i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                cost = min(cost, rows[i - 2][j - 2] + 1)
            row.append(cost)
        rows.append(row)
    return rows[-1][-1]


def is_official(domain: str) -> bool:
    return any(domain in domains for domains in BRANDS.values())


def _brand_finding(parsed: ParsedUrl) -> tuple[str, int] | None:
    if is_official(parsed.registered_domain):
        return None
    name = parsed.registered_domain.split(".")[0]
    normalised = name.translate(LOOKALIKES).replace("rn", "m")
    tokens = set(normalised.split("-"))
    other_tokens = {t for label in parsed.subdomains for t in label.translate(LOOKALIKES).split("-")}
    for brand in BRANDS:
        if normalised == brand and name != brand:
            return f"Domain imitates '{brand}' with look-alike characters", 60
        if name != brand and len(brand) >= 5 and len(name) >= 5 and _edit_distance(normalised, brand) == 1:
            return f"Domain is one typo away from '{brand}'", 50
        # Short brand names must match a whole token ("pineapple" is not "apple").
        if brand in tokens and name != brand or (len(brand) >= 6 and brand in normalised and name != brand):
            return f"Uses the brand '{brand}' in a domain that the brand is not known to own", 45
        if brand in other_tokens:
            return f"Puts '{brand}' in a subdomain of an unrelated domain", 45
    return None


def analyze_url(parsed: ParsedUrl) -> tuple[int, list[dict]]:
    findings: list[dict] = []

    def add(message: str, points: int) -> None:
        findings.append({"message": message, "points": points})

    if parsed.had_userinfo:
        add("Contains '@' before the host, which hides the real destination", 45)
    if parsed.is_ip:
        add("Uses a raw IP address instead of a domain name", 40)
    else:
        if any(label.startswith("xn--") for label in parsed.host.split(".")):
            add("Uses international characters that can imitate other letters (punycode)", 40)
        brand = _brand_finding(parsed)
        if brand:
            add(*brand)
        if parsed.registered_domain in SHORTENERS:
            add("Link shortener hides the real destination", 30)
        if parsed.host.rsplit(".", 1)[-1] in RISKY_TLDS:
            add("Domain ending is frequently abused", 20)
        if len(parsed.subdomains) >= 3:
            add("Unusually many subdomains", 20)
        if parsed.host.count("-") >= 3:
            add("Many hyphens in the host name", 15)

    if parsed.scheme == "http":
        add("Connection is not encrypted (http)", 10)
    if parsed.port not in (None, 80, 443):
        add(f"Uses an unusual port ({parsed.port})", 15)

    if not is_official(parsed.registered_domain):
        haystack = f"{parsed.host}{parsed.path}?{parsed.query}".lower()
        hits = [word for word in BAIT_WORDS if word in haystack]
        if hits:
            add(f"Sign-in or urgency words in the link: {', '.join(hits[:4])}", min(10 * len(hits), 25))
        if parsed.path.lower().endswith((".exe", ".scr", ".apk", ".bat", ".js", ".msi")):
            add("Link downloads a program or script", 30)
    if len(parsed.url) > 100:
        add("Very long URL", 10)

    return min(sum(f["points"] for f in findings), 100), findings
