from urllib.parse import urlsplit
import ipaddress
import re

SUSPICIOUS_WORDS = [
    "login", "verify", "account", "secure",
    "password", "banking", "update",
    "confirm", "urgent", "suspended"
]

SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co",
    "is.gd", "cutt.ly", "ow.ly"
]


def extract_features(url):
    raw_url = str(url).strip()
    candidate = raw_url
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", candidate):
        candidate = "https://" + candidate

    try:
        parts = urlsplit(candidate)
        host = parts.hostname or ""
    except ValueError:
        parts = urlsplit("")
        host = ""

    host = host.lower()
    try:
        ipaddress.ip_address(host)
        has_ip = 1
    except ValueError:
        has_ip = 0

    return {
        "url_length": len(raw_url),
        "https": int(parts.scheme.lower() == "https") if host else 0,
        "has_ip": has_ip,
        "has_at": int("@" in parts.netloc),
        "dots": raw_url.count("."),
        "hyphens": raw_url.count("-"),
        "digits": sum(c.isdigit() for c in raw_url),
        "subdomains": max(0, len(host.split(".")) - 2) if host else 0,
        "suspicious_words": sum(
            word in raw_url.lower() for word in SUSPICIOUS_WORDS
        ),
        "has_shortener": int(host in SHORTENERS),
        "has_punycode": int("xn--" in host)
    }
