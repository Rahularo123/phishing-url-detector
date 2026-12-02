"""
Threat Intelligence integration (Google Safe Browsing API v4).
Checks submitted URLs against Google's live database of known phishing and malware sites.
"""
import os
import time
import requests

_BASE_DIR = os.path.dirname(os.path.abspath(__file__))
_ENV_PATH = os.path.join(_BASE_DIR, ".env")

_intel_cache = {}  # url -> (expires_at, (flags, risk_floor))
_CACHE_TTL_SECONDS = 900    # 15 minutes for successful lookups
_CACHE_ERR_SECONDS = 120    # 2 minutes if network failed

_THREAT_LABELS = {
    "SOCIAL_ENGINEERING": "Phishing / Social Engineering",
    "MALWARE": "Malware Distribution",
    "UNWANTED_SOFTWARE": "Unwanted Software",
    "POTENTIALLY_HARMFUL_APPLICATION": "Harmful Application",
}


def _get_api_key():
    """Reads GOOGLE_SAFE_BROWSING_KEY from environment or ml/.env without extra packages."""
    key = os.environ.get("GOOGLE_SAFE_BROWSING_KEY", "").strip()
    if key:
        return key

    if os.path.exists(_ENV_PATH):
        try:
            with open(_ENV_PATH, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    k, v = line.split("=", 1)
                    if k.strip() == "GOOGLE_SAFE_BROWSING_KEY":
                        return v.strip().strip('"').strip("'")
        except OSError:
            pass
    return ""

def check_threat_intel(url):
    """
    Queries Google Safe Browsing API v4 for known malicious URLs.
    Returns: (flags_list, risk_floor)
    """
    api_key = _get_api_key()
    if not api_key:
        return [], 0  # Gracefully skip if no API key is configured

    cached = _intel_cache.get(url)
    if cached and cached[0] > time.time():
        return cached[1]

    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
    payload = {
        "client": {
            "clientId": "phishing-url-detector",
            "clientVersion": "1.0.0",
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }

    try:
        resp = requests.post(endpoint, json=payload, timeout=2.5)
        if resp.status_code != 200:
            return [], 0

        matches = resp.json().get("matches", [])
        if matches:
            threat_types = {m.get("threatType", "") for m in matches}
            names = [_THREAT_LABELS.get(t, t) for t in sorted(threat_types) if t]
            detail = ", ".join(names) if names else "Confirmed Threat"
            result = (
                [{"label": f"Flagged by Google Safe Browsing ({detail})", "severity": "high"}],
                95,
            )
        else:
            result = ([], 0)

        ttl = _CACHE_TTL_SECONDS
    except requests.RequestException:
        result = ([], 0)
        ttl = _CACHE_ERR_SECONDS

    if len(_intel_cache) > 5000:
        _intel_cache.clear()
    _intel_cache[url] = (time.time() + ttl, result)
    return result    