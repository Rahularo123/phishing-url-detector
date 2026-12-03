"""
Domain-level checks that sit on top of the ML model:
  - domain age, looked up live through RDAP
  - brand impersonation / typosquatting against a list of well-known brands
"""
import re
import time
import unicodedata
from datetime import datetime, timezone

import requests
import tldextract
import whois

# brand name -> official domains (the first one is shown to the user)
BRANDS = {
    "paypal": ["paypal.com"],
    "google": ["google.com", "google.co.in"],
    "mongodb": ["mongodb.com"],
    "facebook": ["facebook.com"],
    "instagram": ["instagram.com"],
    "whatsapp": ["whatsapp.com"],
    "amazon": ["amazon.com", "amazon.in", "amazon.co.uk"],
    "apple": ["apple.com"],
    "microsoft": ["microsoft.com"],
    "netflix": ["netflix.com"],
    "linkedin": ["linkedin.com"],
    "twitter": ["twitter.com"],
    "github": ["github.com"],
    "dropbox": ["dropbox.com"],
    "ebay": ["ebay.com"],
    "yahoo": ["yahoo.com"],
    "paytm": ["paytm.com"],
    "flipkart": ["flipkart.com"],
    "hdfcbank": ["hdfcbank.com"],
    "icicibank": ["icicibank.com"],
     "adobe": ["adobe.com"],
    "outlook": ["outlook.com"],
    "onedrive": ["onedrive.live.com"],
    "telegram": ["telegram.org"],
    "spotify": ["spotify.com"],
    "discord": ["discord.com"],
    "zoom": ["zoom.us"],
    "roblox": ["roblox.com"],
    "steam": ["steampowered.com"],
    "samsung": ["samsung.com"],
    "nintendo": ["nintendo.com"],
    "booking": ["booking.com"],
    "airbnb": ["airbnb.com"],
    "dhl": ["dhl.com"],
    "fedex": ["fedex.com"],
    "ups": ["ups.com"],
    "visa": ["visa.com"],
    "mastercard": ["mastercard.com"],
    "americanexpress": ["americanexpress.com"],
    "coinbase": ["coinbase.com"],
    "binance": ["binance.com"],
     "sbi": ["sbi.co.in"],
    "axisbank": ["axisbank.com"],
    "kotak": ["kotak.com"],
    "bankofbaroda": ["bankofbaroda.in"],
    "pnb": ["pnbindia.in"],
    "canarabank": ["canarabank.com"],
    "irctc": ["irctc.co.in"],
    "uidai": ["uidai.gov.in"],
    "incometax": ["incometax.gov.in"],


}
OFFICIAL_DOMAINS = {d for domains in BRANDS.values() for d in domains}

# characters attackers swap in to imitate letters (1 can pass for l or i)
_SUBSTITUTIONS = [
    {"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"},
    {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"},
]


def _normalized_variants(text):
    variants = set()
    for table in _SUBSTITUTIONS:
        swapped = text.translate(str.maketrans(table))
        variants.add(swapped)
        variants.add(swapped.replace("rn", "m").replace("vv", "w"))
    return variants


def _edit_distance(a, b):
    """Number of single-character edits (including adjacent swaps) needed to turn a into b."""
    la, lb = len(a), len(b)
    dp = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        dp[i][0] = i
    for j in range(lb + 1):
        dp[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            best = min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                best = min(best, dp[i - 2][j - 2] + 1)
            dp[i][j] = best
    return dp[la][lb]


def _registered_domain(url):
    ext = tldextract.extract(url)
    if not ext.domain or not ext.suffix:
        return None  # IP address or malformed host
    return f"{ext.domain}.{ext.suffix}".lower()


def is_official_domain(url):
    return _registered_domain(url) in OFFICIAL_DOMAINS


_FIVE_LETTER_SAFE_WORDS = {"apply", "ample", "stream", "team", "steak", "steal", "abode"}


def check_brand_impersonation(url):
    """Returns {'label', 'severity'} if the URL imitates a known brand, else None."""
    ext = tldextract.extract(url)
    if not ext.domain or not ext.suffix:
        return None

    registered = f"{ext.domain}.{ext.suffix}".lower()
    if registered in OFFICIAL_DOMAINS:
        return None

    hostname = ".".join(p for p in (ext.subdomain, ext.domain, ext.suffix) if p).lower()
    label = ext.domain.lower()
    compact = label.replace("-", "")
    sub_labels = [s for s in ext.subdomain.lower().split(".") if s]

    # every word-like piece of the hostname we want to compare against brands
    domain_pieces = set(label.split("-")) | {compact}
    pieces = set(domain_pieces)
    for s in sub_labels:
        pieces.add(s)
        pieces.add(s.replace("-", ""))
        pieces.update(s.split("-"))
    pieces.discard("")
    disguise_candidates = pieces

    # brands that own this label on another TLD (google.de, amazon.de) are skipped
    brands = {b: d for b, d in BRANDS.items() if label != b}

    # 1. the brand's real address buried inside a longer hostname
    for domains in brands.values():
        for d in domains:
            if re.search(rf"(^|\.){re.escape(d)}(\.|$)", hostname):
                return {"label": f"Mimics {d} using a different domain", "severity": "high"}

    # 2. a disguised spelling of the brand name
    for brand, domains in brands.items():
        official = domains[0]
        if compact == brand and label != brand:  # pay-pal.com
            return {"label": f"Looks like a misspelling of {official}", "severity": "high"}
        for cand in disguise_candidates:
            if cand == brand:
                continue
            if brand in _normalized_variants(cand):
                return {"label": f"Looks like a misspelling of {official}", "severity": "high"}
            if len(brand) >= 6:
                limit = 1 if len(brand) < 8 else 2
                if _edit_distance(cand, brand) <= limit:
                    return {"label": f"Looks like a misspelling of {official}", "severity": "high"}
            elif len(brand) == 5 and cand in domain_pieces and cand not in _FIVE_LETTER_SAFE_WORDS:
                if _edit_distance(cand, brand) <= 1:
                    return {"label": f"Looks like a misspelling of {official}", "severity": "high"}

    # 3. the exact brand name used on an unrelated domain
    for brand, domains in brands.items():
        if brand in pieces:
            return {
                "label": f"Uses the name '{brand}' but is not {domains[0]}",
                "severity": "medium",
            }

    return None


# ---------------- domain age via RDAP ----------------

_age_cache = {}  # registered domain -> (expires_at, age_in_days or None)
_CACHE_OK_SECONDS = 24 * 3600
_CACHE_FAIL_SECONDS = 600

# Multi-tenant hosting platforms where parent domain age does not reflect user subdomains
SHARED_HOSTING_DOMAINS = {
    "pages.dev", "workers.dev", "blogspot.com", "github.io", "gitlab.io",
    "vercel.app", "netlify.app", "4everland.app", "surge.sh", "wasmer.app",
    "framer.app", "framer.ai", "bolt.host", "edgeone.dev", "builtwithrocket.new",
    "typedream.app", "craftum.io", "trycloudflare.com", "ngrok.io", "ngrok-free.app",
    "duckdns.org", "square.site", "weebly.com", "weeblysite.com", "webflow.io",
    "wixsite.com", "gitbook.io", "cpanel.site", "cprapid.com", "herokuapp.com",
    "pantheonsite.io", "000webhostapp.com", "linodeobjects.com", "backblazeb2.com",
    "misitiohostgator.com",
}


def is_shared_hosting_subdomain(url):
    """True when URL uses a tenant subdomain on a multi-user hosting platform."""
    ext = tldextract.extract(url)
    if not ext.domain or not ext.suffix or not ext.subdomain:
        return False
    if ext.subdomain.lower() == "www":
        return False
    registered = f"{ext.domain}.{ext.suffix}".lower()
    return registered in SHARED_HOSTING_DOMAINS


def _lookup_age_days(domain):
    try:
        resp = requests.get(
            f"https://rdap.org/domain/{domain}",
            timeout=4,
            headers={"Accept": "application/rdap+json"},
        )
        if resp.status_code == 200:
            for event in resp.json().get("events", []):
                if event.get("eventAction") == "registration":
                    registered_at = datetime.fromisoformat(event["eventDate"].replace("Z", "+00:00"))
                    if registered_at.tzinfo is None:
                        registered_at = registered_at.replace(tzinfo=timezone.utc)
                    return max((datetime.now(timezone.utc) - registered_at).days, 0)
    except Exception:
        pass

    # Fallback to WHOIS for TLDs unsupported by rdap.org (e.g. .edu)
    try:
        w = whois.whois(domain, quiet=True, timeout=4)
        created = w.creation_date
        if isinstance(created, (list, tuple)):
            created = next((d for d in created if isinstance(d, datetime)), None)
        if isinstance(created, datetime):
            if created.tzinfo is None:
                created = created.replace(tzinfo=timezone.utc)
            return max((datetime.now(timezone.utc) - created).days, 0)
    except Exception:
        return None
    return None


def get_domain_age_days(url):
    """Age of the domain in days, or None if it can't be determined."""
    if is_shared_hosting_subdomain(url):
        return None

    domain = _registered_domain(url)
    if not domain:
        return None

    try:
        domain = domain.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    if not re.fullmatch(r"[a-z0-9.-]+", domain):
        return None  # never put odd characters into the lookup address

    cached = _age_cache.get(domain)
    if cached and cached[0] > time.time():
        return cached[1]

    age = _lookup_age_days(domain)
    if len(_age_cache) > 5000:
        _age_cache.clear()
    ttl = _CACHE_OK_SECONDS if age is not None else _CACHE_FAIL_SECONDS
    _age_cache[domain] = (time.time() + ttl, age)
    return age

# ---------------- homoglyph & punycode (IDN) checks ----------------

# Non-Latin lookalike characters mapped to their Latin/ASCII visual twins
_CONFUSABLES = str.maketrans({
    # Cyrillic lookalikes
    "\u0430": "a",  # а
    "\u0435": "e",  # е
    "\u043e": "o",  # о
    "\u0440": "p",  # р
    "\u0441": "c",  # с
    "\u0443": "y",  # у
    "\u0445": "x",  # х
    "\u0456": "i",  # і
    "\u0458": "j",  # ј
    "\u0455": "s",  # ѕ
    "\u0501": "d",  # ԁ
    "\u04bb": "h",  # һ
    "\u04cf": "l",  # ӏ
    # Greek lookalikes
    "\u03b1": "a",  # α
    "\u03b5": "e",  # ε
    "\u03b9": "i",  # ι
    "\u03bf": "o",  # ο
    "\u03c1": "p",  # ρ
    "\u03c5": "y",  # υ
    "\u03ba": "k",  # κ
    "\u03bd": "v",  # ν
    # Common Latin accented / dotless lookalikes
    "\u0131": "i",  # ı (Turkish dotless i)
})


def _decode_idna_label(label):
    """Decodes a punycode label (xn--...) to Unicode, or returns it unchanged."""
    if label.startswith("xn--"):
        try:
            return label.encode("ascii").decode("idna")
        except UnicodeError:
            return label
    return label


def _get_scripts(text):
    """Returns the set of Unicode scripts (e.g. LATIN, CYRILLIC) used by letters in text."""
    scripts = set()
    for ch in text:
        if ch.isalpha():
            name = unicodedata.name(ch, "")
            if name:
                scripts.add(name.split()[0])
    return scripts


def check_homoglyph_attack(url):
    """
    Detects Internationalized Domain Name (IDN) Punycode and lookalike homoglyph attacks.
    Returns a tuple: (flags_list, risk_floor)
    """
    ext = tldextract.extract(url)
    if not ext.domain or not ext.suffix:
        return [], 0

    host_parts = [p for p in (ext.subdomain, ext.domain, ext.suffix) if p]
    raw_labels = ".".join(host_parts).lower().split(".")
    decoded_labels = [_decode_idna_label(lbl) for lbl in raw_labels]

    # Check if raw URL had xn-- OR if raw Unicode turns into xn-- when encoded
    has_punycode = any(lbl.startswith("xn--") for lbl in raw_labels)
    if not has_punycode:
        try:
            ascii_host = ".".join(raw_labels).encode("idna").decode("ascii")
            has_punycode = any(lbl.startswith("xn--") for lbl in ascii_host.split("."))
        except UnicodeError:
            pass

    flags = []
    risk_floor = 0

    # 1. Inspect Unicode scripts across domain & subdomain (exclude suffix like .com)
    domain_and_sub = decoded_labels[:-1]
    all_scripts = set()
    for lbl in domain_and_sub:
        scripts = _get_scripts(lbl)
        all_scripts.update(scripts)
        if len(scripts) > 1:
            script_list = " + ".join(sorted(scripts))
            flags.append({
                "label": f"Mixed-script homoglyph characters detected ({script_list})",
                "severity": "high",
            })
            risk_floor = max(risk_floor, 88)
            break

    # Also catch different scripts across labels (e.g. Cyrillic subdomain + Latin domain)
    if risk_floor < 88 and len(all_scripts) > 1:
        script_list = " + ".join(sorted(all_scripts))
        flags.append({
            "label": f"Mixed scripts across domain labels ({script_list})",
            "severity": "high",
        })
        risk_floor = max(risk_floor, 85)

    # 2. Flag Punycode / IDN usage (informational low risk if pure single-script Latin)
    if has_punycode:
        if all_scripts == {"LATIN"}:
            flags.append({
                "label": "Uses internationalized Punycode (xn--) domain",
                "severity": "low",
            })
        else:
            flags.append({
                "label": "Uses internationalized Punycode (xn--) domain",
                "severity": "medium",
            })
            risk_floor = max(risk_floor, 45)

    # 3. Translate lookalike characters to ASCII and check if it impersonates a brand
    for lbl in domain_and_sub:
        ascii_guess = unicodedata.normalize("NFKC", lbl).translate(_CONFUSABLES)
        if ascii_guess != lbl:
            compact_guess = ascii_guess.replace("-", "")
            for brand, domains in BRANDS.items():
                if brand in compact_guess or _edit_distance(compact_guess, brand) <= (1 if len(brand) >= 6 else 0):
                    flags.append({
                        "label": f"Homoglyph spoof impersonating {domains[0]}",
                        "severity": "high",
                    })
                    risk_floor = max(risk_floor, 92)
                    return flags, risk_floor

    return flags, risk_floor