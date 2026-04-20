import os
import socket
import time
import requests
from datetime import datetime, timezone

from app.utils.logger import get_logger

logger = get_logger(__name__)

ABUSEIPDB_KEY  = os.getenv("ABUSEIPDB_API_KEY", "")
IPINFO_TOKEN   = os.getenv("IPINFO_TOKEN", "")
GREYNOISE_KEY  = os.getenv("GREYNOISE_API_KEY", "")
WHOISXML_KEY   = os.getenv("WHOISXML_API_KEY", "")

UNIVERSAL_RDAP    = "https://rdap.org/domain/"
TLD_SPECIFIC_RDAP = {
    "com": "https://rdap.verisign.com/com/v1/domain/",
    "net": "https://rdap.verisign.com/net/v1/domain/",
    "org": "https://rdap.publicinterestregistry.org/rdap/domain/",
    "uk":  "https://rdap.nominet.uk/uk/domain/",
    "io":  "https://rdap.nic.io/domain/",
}

SUSPICIOUS_REGISTRARS = [
    "namecheap", "godaddy", "publicdomainregistry",
    "namebright", "registrar.eu", "enom", "name.com", "dynadot",
]

SUSPICIOUS_HOSTING = [
    "frantech", "buyvm", "sharktech", "hostkey", "aeza",
    "combahton", "serverius", "quasi", "serverastra",
]

# These platforms are free/low-cost website builders commonly used by scammers
# to create convincing-looking charity sites with zero accountability.
# A real charity operating at any scale would almost always use its own domain.
# We flag the subdomain (e.g. username.wixsite.com) rather than silently
# returning risk=0 as the previous code did.
KNOWN_HOSTING_PLATFORMS = [
    "wixsite.com", "wixstudio.com", "wix.com",
    "squarespace.com", "webflow.io", "webflow.com",
    "wordpress.com", "blogger.com", "blogspot.com",
    "weebly.com", "godaddysites.com", "sites.google.com",
    "github.io", "netlify.app", "vercel.app",
    "carrd.co", "strikingly.com", "jimdo.com",
]

# These are credible platforms where a hosted subdomain is LOW suspicion
# (e.g. a small community group on GitHub Pages or a developer's Netlify app).
# We still flag them, but with a lower risk contribution.
_LOW_SUSPICION_PLATFORMS = {
    "github.io", "netlify.app", "vercel.app",
}

WHOIS_PRIVACY_INDICATORS = [
    "whoisguard", "privacyprotect", "domainsbyproxy", "domains by proxy",
    "perfect privacy", "contactprivacy", "contact privacy",
    "privacydotlink", "privacy dot link", "registrant redacted",
    "data redacted", "gdpr masked", "redacted for privacy",
    "not disclosed", "withheld for privacy", "identity protection",
    "private registration",
]

RDAP_MAX_RETRIES = 2
RDAP_TIMEOUT     = 6
API_MAX_RETRIES  = 3
API_TIMEOUT      = 6

# ── RDAP in-memory cache ──────────────────────────────────────────────────────
_rdap_cache: dict[str, tuple[dict, float]] = {}
RDAP_CACHE_TTL_SECONDS = 6 * 3600   # 6 hours


def _get_cached_rdap(domain: str) -> dict | None:
    if domain in _rdap_cache:
        result, ts = _rdap_cache[domain]
        if time.time() - ts < RDAP_CACHE_TTL_SECONDS:
            logger.debug("RDAP cache hit for %s", domain)
            return result
        del _rdap_cache[domain]
    return None


def _set_rdap_cache(domain: str, result: dict) -> None:
    _rdap_cache[domain] = (result, time.time())


def _get_hosting_platform(domain: str) -> str | None:
    """Returns the matched hosting platform suffix, or None."""
    d = domain.lower()
    for p in KNOWN_HOSTING_PLATFORMS:
        if d.endswith("." + p) or d == p:
            return p
    return None


def _is_hosted_subdomain(domain: str) -> bool:
    return _get_hosting_platform(domain) is not None


def _check_whois_privacy(registrar: str, registrant_name: str = "") -> dict:
    combined = (registrar or "").lower() + " " + (registrant_name or "").lower()
    for indicator in WHOIS_PRIVACY_INDICATORS:
        if indicator in combined:
            return {
                "privacy_masked":    True,
                "risk_contribution": 3,
                "flag": (
                    "Domain registration details are hidden behind a privacy service — "
                    "established charities rarely hide their registration information"
                ),
            }
    return {"privacy_masked": False, "risk_contribution": 0, "flag": None}


def _get_rdap_endpoints(domain: str) -> list[str]:
    endpoints = [UNIVERSAL_RDAP]
    parts = domain.lower().split(".")
    if len(parts) >= 2:
        tld = parts[-1]
        if tld in TLD_SPECIFIC_RDAP:
            endpoints.append(TLD_SPECIFIC_RDAP[tld])
    return endpoints


def _parse_rdap_response(data: dict, domain: str) -> dict:
    registered_str  = None
    expiry_str      = None
    registrar       = "Unknown"
    registrant_name = ""

    for event in data.get("events", []):
        action = event.get("eventAction", "")
        date   = event.get("eventDate", "")[:10]
        if action == "registration":
            registered_str = date
        elif action in ("expiration", "expiry"):
            expiry_str = date

    for entity in data.get("entities", []):
        roles   = entity.get("roles", [])
        vcard   = entity.get("vcardArray", [])
        vfields = vcard[1] if len(vcard) > 1 else []
        for field in vfields:
            if field[0] == "fn":
                if "registrar" in roles:
                    registrar = field[3]
                elif "registrant" in roles:
                    registrant_name = field[3]

    privacy = _check_whois_privacy(registrar, registrant_name)

    if not registered_str:
        result = {
            "domain_age_days":   None,
            "registered_date":   None,
            "expiry_date":       expiry_str,
            "registrar":         registrar,
            "privacy_masked":    privacy["privacy_masked"],
            "risk_contribution": privacy["risk_contribution"],
            "flags":             [],
            "source":            "RDAP",
        }
        if privacy["flag"]:
            result["flags"].append(privacy["flag"])
        return result

    registered = datetime.strptime(registered_str, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    now        = datetime.now(timezone.utc)
    age_days   = (now - registered).days

    days_until_expiry = None
    if expiry_str:
        try:
            expiry = datetime.strptime(expiry_str, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            days_until_expiry = (expiry - now).days
        except ValueError:
            pass

    risk  = privacy["risk_contribution"]
    flags = []
    if privacy["flag"]:
        flags.append(privacy["flag"])

    if age_days < 30:
        risk += 30
        flags.append(f"Domain registered only {age_days} days ago — very new for a charity website")
    elif age_days < 90:
        risk += 18
        flags.append(f"Domain registered {age_days} days ago — less than 3 months old")
    elif age_days < 180:
        risk += 8
        flags.append(f"Domain registered {age_days} days ago — under 6 months old")
    elif age_days < 365:
        risk += 4
        flags.append(f"Domain registered {age_days} days ago — under 1 year old")

    if days_until_expiry is not None and days_until_expiry < 30:
        risk += 8
        flags.append(
            f"Domain expires in {days_until_expiry} days — renewal is urgently overdue"
        )
    elif days_until_expiry is not None and days_until_expiry < 90:
        risk += 3
        flags.append(
            f"Domain expires in {days_until_expiry} days — "
            f"established organisations typically renew well in advance"
        )

    if any(sus in registrar.lower() for sus in SUSPICIOUS_REGISTRARS):
        risk += 1
        flags.append(
            f"Registered with a commonly used low-cost registrar ({registrar}) — "
            f"minor signal only, many legitimate organisations use these"
        )

    return {
        "domain_age_days":   age_days,
        "registered_date":   registered_str,
        "expiry_date":       expiry_str,
        "days_until_expiry": days_until_expiry,
        "registrar":         registrar,
        "privacy_masked":    privacy["privacy_masked"],
        "risk_contribution": min(35, risk),
        "flags":             flags,
        "source":            "RDAP",
    }


def _check_rdap(domain: str) -> dict:
    # Check cache first
    cached = _get_cached_rdap(domain)
    if cached:
        return cached

    # ── BUG FIX: Hosted subdomain handling ───────────────────────────────────
    # Previous code returned risk=0, flags=[] for all hosted subdomains.
    # This created a false negative path: a Wix charity scam got zero domain
    # risk contribution simply by being on wixsite.com.
    #
    # New behaviour:
    # - RDAP is still skipped (it would return the platform's registration, not
    #   the scammer's page, so the data would be meaningless).
    # - We instead emit a calibrated informational flag. The risk contribution
    #   is intentionally small (5 pts) because hosted platforms are also used
    #   by real small charities — it is a weak signal, not a definitive one.
    # - Developer platforms (github.io, netlify.app, vercel.app) get 0 risk
    #   because they are almost never used for donation fraud.
    platform = _get_hosting_platform(domain)
    if platform:
        logger.debug("RDAP skipped for hosted subdomain %s (platform: %s)", domain, platform)

        if platform in _LOW_SUSPICION_PLATFORMS:
            result = {
                "domain_age_days":   None,
                "registered_date":   None,
                "registrar":         f"Hosted platform ({platform})",
                "privacy_masked":    False,
                "risk_contribution": 0,
                "flags":             [],
                "source":            "PLATFORM_SUBDOMAIN",
                "hosted_platform":   platform,
            }
        else:
            result = {
                "domain_age_days":   None,
                "registered_date":   None,
                "registrar":         f"Hosted platform ({platform})",
                "privacy_masked":    True,   # owner identity is hidden by platform
                "risk_contribution": 5,
                "flags": [
                    f"This site is hosted on {platform} — the owner's identity is not "
                    f"publicly verifiable. Established charities collecting significant "
                    f"donations typically operate their own domain."
                ],
                "source":            "PLATFORM_SUBDOMAIN",
                "hosted_platform":   platform,
            }
        _set_rdap_cache(domain, result)
        return result

    endpoints  = _get_rdap_endpoints(domain)
    last_error = None

    for endpoint in endpoints:
        for attempt in range(RDAP_MAX_RETRIES):
            try:
                response = requests.get(
                    f"{endpoint}{domain}",
                    timeout=RDAP_TIMEOUT,
                    headers={"Accept": "application/json"},
                )
                if response.status_code == 200:
                    logger.debug("RDAP success: %s via %s", domain, endpoint)
                    result = _parse_rdap_response(response.json(), domain)
                    _set_rdap_cache(domain, result)
                    return result
                if response.status_code == 404:
                    break
            except requests.exceptions.Timeout:
                last_error = f"Timeout on {endpoint}"
            except Exception as exc:
                last_error = str(exc)

    logger.warning("All RDAP endpoints failed for %s: %s", domain, last_error)
    result = {
        "domain_age_days":   None,
        "registered_date":   None,
        "registrar":         "Unknown",
        "privacy_masked":    False,
        "risk_contribution": 8,
        "flags": ["Domain registration details are hidden or unavailable — treat with additional caution"],
        "error":  str(last_error),
        "source": "RDAP_FAILED",
    }
    # Don't cache failures — retry on next scan
    return result


def _check_whoisxml(domain: str) -> dict | None:
    if not WHOISXML_KEY:
        return None

    for attempt in range(API_MAX_RETRIES):
        try:
            response = requests.get(
                "https://www.whoisxmlapi.com/whoisserver/WhoisService",
                params={"apiKey": WHOISXML_KEY, "domainName": domain, "outputFormat": "JSON"},
                timeout=API_TIMEOUT,
            )
            if response.status_code == 200:
                data            = response.json()
                record          = data.get("WhoisRecord", {})
                created_raw     = record.get("createdDate", "")
                expires_raw     = record.get("expiresDate", "")
                registrar       = record.get("registrarName", "Unknown")
                registrant_name = (
                    record.get("registrant", {}).get("name", "")
                    if isinstance(record.get("registrant"), dict) else ""
                )
                privacy = _check_whois_privacy(registrar, registrant_name)

                if not created_raw:
                    return None

                created_str = created_raw[:10]
                registered  = datetime.strptime(created_str, "%Y-%m-%d").replace(tzinfo=timezone.utc)
                age_days    = (datetime.now(timezone.utc) - registered).days

                risk  = privacy["risk_contribution"]
                flags = []
                if privacy["flag"]:
                    flags.append(privacy["flag"])

                if age_days < 30:
                    risk += 30
                    flags.append(f"Domain registered only {age_days} days ago — very new for a charity website")
                elif age_days < 90:
                    risk += 18
                    flags.append(f"Domain registered {age_days} days ago — less than 3 months old")
                elif age_days < 180:
                    risk += 8
                    flags.append(f"Domain registered {age_days} days ago — under 6 months old")
                elif age_days < 365:
                    risk += 4
                    flags.append(f"Domain registered {age_days} days ago — under 1 year old")

                logger.debug("WhoisXML success for %s", domain)
                return {
                    "domain_age_days":   age_days,
                    "registered_date":   created_str,
                    "expiry_date":       expires_raw[:10] if expires_raw else None,
                    "registrar":         registrar,
                    "privacy_masked":    privacy["privacy_masked"],
                    "risk_contribution": min(35, risk),
                    "flags":             flags,
                    "source":            "WhoisXML",
                }
        except Exception as exc:
            logger.debug("WhoisXML attempt %d failed: %s", attempt + 1, exc)

    return None


def _resolve_ip(domain: str) -> str | None:
    try:
        return socket.gethostbyname(domain)
    except Exception:
        return None


def _check_abuseipdb(ip: str) -> dict:
    if not ABUSEIPDB_KEY or not ip:
        return {"risk_contribution": 0, "flags": [], "checked": False}

    for attempt in range(API_MAX_RETRIES):
        try:
            response = requests.get(
                "https://api.abuseipdb.com/api/v2/check",
                headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"},
                params={"ipAddress": ip, "maxAgeInDays": 90},
                timeout=API_TIMEOUT,
            )
            if response.status_code == 200:
                data          = response.json().get("data", {})
                abuse_score   = data.get("abuseConfidenceScore", 0)
                total_reports = data.get("totalReports", 0)
                risk  = 0
                flags = []
                if abuse_score >= 80:
                    risk = 15
                    flags.append(f"Hosting IP has {abuse_score}% abuse confidence ({total_reports} reports)")
                elif abuse_score >= 50:
                    risk = 8
                    flags.append(f"Hosting IP has moderate abuse history ({total_reports} reports)")
                elif abuse_score >= 20:
                    risk = 3
                    flags.append(f"Hosting IP has some abuse reports ({total_reports})")
                return {
                    "ip": ip, "abuse_score": abuse_score, "total_reports": total_reports,
                    "country": data.get("countryCode", ""), "isp": data.get("isp", ""),
                    "risk_contribution": risk, "flags": flags, "checked": True,
                }
            if response.status_code == 429:
                break
        except Exception as exc:
            logger.debug("AbuseIPDB attempt %d: %s", attempt + 1, exc)

    return {"risk_contribution": 0, "flags": [], "checked": False}


def _check_ipinfo(ip: str) -> dict:
    if not IPINFO_TOKEN or not ip:
        return {"checked": False}

    for attempt in range(API_MAX_RETRIES):
        try:
            response = requests.get(
                f"https://ipinfo.io/{ip}/json",
                headers={"Authorization": f"Bearer {IPINFO_TOKEN}"},
                timeout=API_TIMEOUT,
            )
            if response.status_code == 200:
                data  = response.json()
                org   = data.get("org", "")
                risk  = 0
                flags = []
                if any(s in org.lower() for s in SUSPICIOUS_HOSTING):
                    risk = 5
                    flags.append(f"Website hosted on {org} — associated with abuse-tolerant hosting")
                return {
                    "ip": ip, "org": org, "country": data.get("country", ""),
                    "city": data.get("city", ""),
                    "risk_contribution": risk, "flags": flags, "checked": True,
                }
        except Exception as exc:
            logger.debug("IPinfo attempt %d: %s", attempt + 1, exc)

    return {"checked": False}


def _check_greynoise(ip: str) -> dict:
    if not GREYNOISE_KEY or not ip:
        return {"checked": False}

    for attempt in range(API_MAX_RETRIES):
        try:
            response = requests.get(
                f"https://api.greynoise.io/v3/community/{ip}",
                headers={"key": GREYNOISE_KEY},
                timeout=API_TIMEOUT,
            )
            if response.status_code == 200:
                data           = response.json()
                noise          = data.get("noise", False)
                riot           = data.get("riot", False)
                classification = data.get("classification", "unknown")
                name           = data.get("name", "")
                risk  = 0
                flags = []
                if classification == "malicious":
                    risk = 10
                    flags.append(f"Hosting IP classified as malicious by GreyNoise ({name})")
                elif noise and not riot:
                    risk = 5
                    flags.append("Hosting IP is an active internet scanner (GreyNoise)")
                return {
                    "ip": ip, "noise": noise, "riot": riot,
                    "classification": classification, "name": name,
                    "risk_contribution": risk, "flags": flags, "checked": True,
                }
            if response.status_code == 404:
                return {"checked": True, "risk_contribution": 0, "flags": [], "classification": "not_found"}
        except Exception as exc:
            logger.debug("GreyNoise attempt %d: %s", attempt + 1, exc)

    return {"checked": False}


def check_domain(domain: str) -> dict:
    """Full domain intelligence: registration age + WHOIS privacy + IP threat intel."""
    clean_domain = domain.replace("www.", "").split(":")[0].lower()

    whoisxml_result = _check_whoisxml(clean_domain)
    domain_data     = whoisxml_result if whoisxml_result else _check_rdap(clean_domain)

    ip               = _resolve_ip(clean_domain)
    abuse_result     = _check_abuseipdb(ip) if ip else {"risk_contribution": 0, "flags": []}
    ipinfo_result    = _check_ipinfo(ip)    if ip else {"checked": False}
    greynoise_result = _check_greynoise(ip) if ip else {"checked": False}

    total_risk = (
        domain_data.get("risk_contribution", 0)
        + abuse_result.get("risk_contribution", 0)
        + ipinfo_result.get("risk_contribution", 0)
        + greynoise_result.get("risk_contribution", 0)
    )

    all_flags = (
        domain_data.get("flags", [])
        + abuse_result.get("flags", [])
        + ipinfo_result.get("flags", [])
        + greynoise_result.get("flags", [])
    )

    logger.debug(
        "Domain check: %s ip=%s total_risk=%d privacy=%s hosted_platform=%s",
        clean_domain, ip, total_risk,
        domain_data.get("privacy_masked", False),
        domain_data.get("hosted_platform"),
    )

    return {
        "domain_age_days":   domain_data.get("domain_age_days"),
        "registered_date":   domain_data.get("registered_date"),
        "expiry_date":       domain_data.get("expiry_date"),
        "days_until_expiry": domain_data.get("days_until_expiry"),
        "registrar":         domain_data.get("registrar", "Unknown"),
        "privacy_masked":    domain_data.get("privacy_masked", False),
        "whois_source":      domain_data.get("source", "RDAP"),
        "hosted_platform":   domain_data.get("hosted_platform"),
        "ip_address":        ip,
        "abuse_check":       abuse_result     if abuse_result.get("checked")     else None,
        "ipinfo":            ipinfo_result    if ipinfo_result.get("checked")    else None,
        "greynoise":         greynoise_result if greynoise_result.get("checked") else None,
        "risk_contribution": min(40, total_risk),
        "flags":             all_flags,
    }