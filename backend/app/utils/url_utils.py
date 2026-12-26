"""URL validation and parsing. URLs are only analysed, never fetched."""
import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

# Suffixes under which unrelated people register their own names.
MULTI_SUFFIXES = {
    "co.in", "net.in", "org.in", "gov.in", "ac.in", "nic.in", "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.au", "net.au", "org.au", "co.nz", "co.jp", "com.br", "co.za", "com.sg", "com.mx",
    "github.io", "netlify.app", "vercel.app", "web.app", "firebaseapp.com", "pages.dev",
    "onrender.com", "herokuapp.com", "blogspot.com", "weebly.com", "wixsite.com",
}
LABEL = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")


@dataclass
class ParsedUrl:
    url: str           # normalised, with any username/password removed
    scheme: str
    host: str          # ASCII (punycode) form
    port: int | None
    path: str
    query: str
    is_ip: bool
    had_userinfo: bool
    registered_domain: str
    subdomains: list[str]


def _numeric_ip(host: str) -> str | None:
    """Recognise 1.2.3.4, IPv6, and the integer or hex spellings browsers accept."""
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    if re.fullmatch(r"0x[0-9a-f]{1,8}|\d{8,10}", host):
        number = int(host, 0)
        if number < 2**32:
            return str(ipaddress.ip_address(number))
    return None


def split_domain(host: str) -> tuple[str, list[str]]:
    labels = host.split(".")
    size = 3 if ".".join(labels[-2:]) in MULTI_SUFFIXES else 2
    if len(labels) <= size:
        return host, []
    return ".".join(labels[-size:]), labels[:-size]


def parse_url(raw: str) -> ParsedUrl:
    """Validate and normalise a URL. Raises ValueError with a readable message."""
    text = raw.strip()
    if not text:
        raise ValueError("Enter a URL to scan")
    if len(text) > 2048:
        raise ValueError("URL is too long")
    if any(c.isspace() or ord(c) < 32 for c in text):
        raise ValueError("A URL cannot contain spaces or control characters")
    if "://" not in text:
        if re.match(r"^(javascript|data|mailto|file|tel|vbscript):", text, re.I):
            raise ValueError("Only http and https links can be scanned")
        text = "http://" + text

    try:
        # Browsers treat backslashes as forward slashes.
        parts = urlsplit(text.replace("\\", "/"))
        port = parts.port
    except ValueError:
        raise ValueError("That does not look like a valid URL") from None

    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError("Only http and https links can be scanned")

    host = (parts.hostname or "").rstrip(".")
    if not host:
        raise ValueError("The URL has no host name")

    ip = _numeric_ip(host)
    if ip is None:
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            raise ValueError("The host name is not valid") from None
        labels = host.split(".")
        if len(labels) < 2 or len(host) > 253 or not all(LABEL.match(label) for label in labels):
            raise ValueError("Enter a full domain name, such as example.com")
        domain, subdomains = split_domain(host)
    else:
        domain, subdomains = ip, []

    netloc = f"[{host}]" if ":" in host else host
    if port:
        netloc += f":{port}"
    clean = urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))
    return ParsedUrl(
        url=clean, scheme=scheme, host=host, port=port, path=parts.path, query=parts.query,
        is_ip=ip is not None, had_userinfo="@" in parts.netloc,
        registered_domain=domain, subdomains=subdomains,
    )
