from urllib.parse import urlsplit
import re


def analyze_url(url):
    """Validates the submitted URL format before ML feature extraction."""
    raw_url = str(url or "").strip()
    if not raw_url:
        return {
            "submitted_url": raw_url,
            "valid": False,
            "verdict": "Invalid URL",
            "risk_score": 0,
            "indicators": ["Please enter a non-empty URL."],
        }

    candidate = raw_url
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", candidate):
        candidate = "https://" + candidate

    try:
        parts = urlsplit(candidate)
    except ValueError:
        return {
            "submitted_url": raw_url,
            "valid": False,
            "verdict": "Invalid URL",
            "risk_score": 0,
            "indicators": ["Malformed URL syntax could not be parsed."],
        }

    host = parts.hostname or ""
    if not host or ("." not in host and host != "localhost"):
        return {
            "submitted_url": raw_url,
            "valid": False,
            "verdict": "Invalid URL",
            "risk_score": 0,
            "indicators": ["URL must contain a valid domain name or IP address."],
        }

    return {
        "submitted_url": raw_url,
        "valid": True,
    }
