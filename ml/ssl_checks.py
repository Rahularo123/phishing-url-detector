"""
Live SSL/TLS Certificate Forensic Inspection.
Inspects a website's HTTPS certificate during the TLS handshake
without downloading or executing any webpage HTML/JavaScript.
"""
import socket
import ssl
import time
from urllib.parse import urlparse

import certifi

# Cache results so scanning the same domain twice is instant
# host -> (expires_at, result_dict)
_ssl_cache = {}
_CACHE_VALID_SECONDS = 3600    # 1 hour for valid certificates
_CACHE_FAIL_SECONDS = 300      # 5 minutes for errors / timeouts

def _fetch_cert_info(hostname, port=443):
    """
    Connects to (hostname, port) using TLS, verifies the certificate,
    and extracts issue date, expiry date, and issuer organization.
    """
    try:
        ascii_host = hostname.encode("idna").decode("ascii")
    except UnicodeError:
        return {"status": "unreachable"}

    cache_key = (ascii_host, port)
    cached = _ssl_cache.get(cache_key)
    if cached and cached[0] > time.time():
        return cached[1]

    ctx = ssl.create_default_context(cafile=certifi.where())
    result = {"status": "unreachable"}

    try:
        with socket.create_connection((ascii_host, port), timeout=3) as sock:
            with ctx.wrap_socket(sock, server_hostname=ascii_host) as ssock:
                cert = ssock.getpeercert()
                not_before = cert.get("notBefore")
                not_after = cert.get("notAfter")

                age_days = None
                if not_before:
                    issued_ts = ssl.cert_time_to_seconds(not_before)
                    age_days = max(int((time.time() - issued_ts) / 86400), 0)

                issuer_fields = dict(x[0] for x in cert.get("issuer", ()))
                issuer_name = (
                    issuer_fields.get("organizationName")
                    or issuer_fields.get("commonName")
                    or "Unknown Issuer"
                )

                result = {
                    "status": "valid",
                    "age_days": age_days,
                    "issuer": issuer_name,
                }
                ttl = _CACHE_VALID_SECONDS

    except ssl.SSLCertVerificationError as err:
        result = {
            "status": "invalid",
            "reason": str(err),
        }
        ttl = _CACHE_FAIL_SECONDS

    except (ssl.SSLError, socket.timeout, OSError):
        result = {"status": "unreachable"}
        ttl = _CACHE_FAIL_SECONDS

    if len(_ssl_cache) > 5000:
        _ssl_cache.clear()
    _ssl_cache[cache_key] = (time.time() + ttl, result)
    return result

def check_ssl_certificate(url, domain_age_days=None):
    """
    Runs SSL/TLS forensics on HTTPS URLs.
    Returns: (flags_list, risk_delta, risk_floor)
    """
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        return [], 0, 0

    port = parsed.port or 443
    info = _fetch_cert_info(parsed.hostname, port)

    flags = []
    risk_delta = 0
    risk_floor = 0

    if info["status"] == "invalid":
        flags.append({
            "label": "Invalid, expired, or untrusted SSL certificate",
            "severity": "high",
        })
        risk_delta = 25
        risk_floor = 65

    elif info["status"] == "unreachable":
        flags.append({
            "label": "Could not verify SSL certificate (HTTPS host unreachable)",
            "severity": "low",
        })
        risk_delta = 5

    elif info["status"] == "valid":
        cert_age = info.get("age_days")
        # Avoid false positives: mature domains (2+ years old) auto-renew certs every 60-90 days
        is_mature_domain = domain_age_days is not None and domain_age_days > 730

        if cert_age is not None and cert_age <= 7 and not is_mature_domain:
            flags.append({
                "label": f"Brand-new SSL certificate (issued {cert_age}d ago by {info['issuer']})",
                "severity": "medium",
            })
            risk_delta = 10

    return flags, risk_delta, risk_floor