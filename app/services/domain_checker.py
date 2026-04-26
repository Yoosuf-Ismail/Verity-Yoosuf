import os
import re
import socket
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests

from app.services.config_loader import (
    get_hosting_platform_config,
    get_suspicious_hosting_providers,
    get_suspicious_registrars,
)
from app.utils.logger import get_logger

logger = get_logger(__name__)

ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
IPINFO_TOKEN = os.getenv("IPINFO_TOKEN", "")
GREYNOISE_KEY = os.getenv("GREYNOISE_API_KEY", "")
WHOISXML_KEY = os.getenv("WHOISXML_API_KEY", "")

UNIVERSAL_RDAP = "https://rdap.org/domain/"
TLD_SPECIFIC_RDAP = {
    "com": "https://rdap.verisign.com/com/v1/domain/",
    "net": "https://rdap.verisign.com/net/v1/domain/",
    "org": "https://rdap.publicinterestregistry.org/rdap/domain/",
    "uk": "https://rdap.nominet.uk/uk/domain/",
    "io": "https://rdap.nic.io/domain/",
}

SUSPICIOUS_REGISTRARS = get_suspicious_registrars()
SUSPICIOUS_HOSTING = get_suspicious_hosting_providers()

_hosting_cfg = get_hosting_platform_config()
KNOWN_HOSTING_PLATFORMS = _hosting_cfg.get("platforms", [])
_LOW_SUSPICION_PLATFORMS = set(_hosting_cfg.get("low_suspicion_platforms", []))
_HIGH_RISK_PLATFORM_KEYWORDS = [k.lower() for k in _hosting_cfg.get("high_risk_keywords", [])]
_MEDIUM_RISK_PLATFORM_KEYWORDS = [k.lower() for k in _hosting_cfg.get("medium_risk_keywords", [])]

WHOIS_PRIVACY_INDICATORS = [
    "whoisguard", "privacyprotect", "domainsbyproxy", "domains by proxy",
    "perfect privacy", "contactprivacy", "contact privacy",
    "privacydotlink", "privacy dot link", "registrant redacted",
    "data redacted", "gdpr masked", "redacted for privacy",
    "not disclosed", "withheld for privacy", "identity protection",
    "private registration",
]

RDAP_MAX_RETRIES = 2
RDAP_TIMEOUT = 6
API_MAX_RETRIES = 3
API_TIMEOUT = 6

_rdap_cache: dict[str, tuple[dict, float]] = {}
RDAP_CACHE_TTL_SECONDS = 6 * 3600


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
    d = domain.lower()
    for p in KNOWN_HOSTING_PLATFORMS:
        if d.endswith("." + p) or d == p:
            return p
    return None


def _get_hosted_subdomain_part(domain: str, platform: str) -> str:
    d = domain.lower()
    if d == platform:
        return ""
    suffix = "." + platform
    if d.endswith(suffix):
        return d[: -len(suffix)]
    return ""


def _score_hosted_platform_keywords(domain: str, platform: str) -> tuple[int, list[str]]:
    """
    Stronger analysis for hosted-platform charity/fraud-style subdomains.
    Example patterns:
    donate-gaza-relief.pages.dev
    official-redcross-help.wixsite.com
    """
    subdomain_part = _get_hosted_subdomain_part(domain, platform).strip(".").lower()
    if not subdomain_part:
        return 0, []

    flags: list[str] = []
    risk = 0

    tokens = [t for t in re.split(r"[-._]", subdomain_part) if t]
    token_text = " ".join(tokens)

    high_hits = [kw for kw in _HIGH_RISK_PLATFORM_KEYWORDS if kw in token_text or kw in subdomain_part]
    medium_hits = [kw for kw in _MEDIUM_RISK_PLATFORM_KEYWORDS if kw in token_text or kw in subdomain_part]

    if high_hits:
        risk += 12
        flags.append(
            f"Hosted subdomain on {platform} contains high-risk donation/crisis keywords "
            f"({', '.join(sorted(set(high_hits))[:5])})"
        )

    if medium_hits:
        risk += 5
        flags.append(
            f"Hosted subdomain on {platform} contains trust/branding keywords "
            f"({', '.join(sorted(set(medium_hits))[:5])})"
        )

    if len(tokens) >= 4:
        risk += 3
        flags.append(
            "Hosted subdomain name is unusually long/complex, which is common in scam landing pages"
        )

    return min(15, risk), flags


def _check_whois_privacy(registrar: str, registrant_name: str = "") -> dict:
    combined = (registrar or "").lower() + " " + (registrant_name or "").lower()
    for indicator in WHOIS_PRIVACY_INDICATORS:
        if indicator in combined:
            return {
                "privacy_masked": True,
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
    registered_str = None
    expiry_str = None
    registrar = "Unknown"
    registrant_name = ""

    for event in data.get("events", []):
        action = event.get("eventAction", "")
        date = event.get("eventDate", "")[:10]
        if action == "registration":
            registered_str = date
        elif action in ("expiration", "expiry"):
            expiry_str = date

    for entity in data.get("entities", []):
        roles = entity.get("roles", [])
        vcard = entity.get("vcardArray", [])
        vfields = vcard[1] if len(vcard) > 1 else []
        for field in vfields:
            if field[0] == "fn":
                if "registrar" in roles:
                    registrar = field[3]
                elif "registrant" in roles:
                    registrant_name = field[3]

    privacy = _check_whois_privacy(registrar, registrant_name)

    if not registered_str:
        result: dict = {
            "domain_age_days": None,
            "registered_date": None,
            "expiry_date": expiry_str,
            "registrar": registrar,
            "privacy_masked": privacy["privacy_masked"],
            "risk_contribution": privacy["risk_contribution"],
            "flags": [],
            "source": "RDAP",
        }
        privacy_flag = privacy.get("flag")
        if privacy_flag:
            result["flags"].append(privacy_flag)
        return result

    registered = datetime.strptime(registered_str, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc)
    age_days = (now - registered).days

    days_until_expiry = None
    if expiry_str:
        try:
            expiry = datetime.strptime(expiry_str, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            days_until_expiry = (expiry - now).days
        except ValueError:
            pass

    risk = privacy["risk_contribution"]
    flags: list[str] = []
    privacy_flag = privacy.get("flag")
    if privacy_flag:
        flags.append(privacy_flag)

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
            f"Domain expires in {days_until_expiry} days — established organisations typically renew well in advance"
        )

    if any(sus in registrar.lower() for sus in SUSPICIOUS_REGISTRARS):
        risk += 1
        flags.append(
            f"Registered with a commonly used low-cost registrar ({registrar}) — minor signal only, many legitimate organisations use these"
        )

    return {
        "domain_age_days": age_days,
        "registered_date": registered_str,
        "expiry_date": expiry_str,
        "days_until_expiry": days_until_expiry,
        "registrar": registrar,
        "privacy_masked": privacy["privacy_masked"],
        "risk_contribution": min(35, risk),
        "flags": flags,
        "source": "RDAP",
    }


def _check_rdap(domain: str) -> dict:
    cached = _get_cached_rdap(domain)
    if cached:
        return cached

    platform = _get_hosting_platform(domain)
    if platform:
        logger.debug("RDAP skipped for hosted subdomain %s (platform: %s)", domain, platform)

        platform_keyword_risk, platform_keyword_flags = _score_hosted_platform_keywords(domain, platform)

        if platform in _LOW_SUSPICION_PLATFORMS:
            base_risk = 0
            base_flags: list[str] = []
            privacy_masked = False
        else:
            base_risk = 5
            base_flags = [
                f"This site is hosted on {platform} — the owner's identity is not publicly verifiable. "
                f"Established charities collecting significant donations typically operate their own domain."
            ]
            privacy_masked = True

        result: dict = {
            "domain_age_days": None,
            "registered_date": None,
            "registrar": f"Hosted platform ({platform})",
            "privacy_masked": privacy_masked,
            "risk_contribution": min(20, base_risk + platform_keyword_risk),
            "flags": base_flags + platform_keyword_flags,
            "source": "PLATFORM_SUBDOMAIN",
            "hosted_platform": platform,
        }
        _set_rdap_cache(domain, result)
        return result

    endpoints = _get_rdap_endpoints(domain)
    last_error = None

    for endpoint in endpoints:
        for _ in range(RDAP_MAX_RETRIES):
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
    return {
        "domain_age_days": None,
        "registered_date": None,
        "registrar": "Unknown",
        "privacy_masked": False,
        "risk_contribution": 8,
        "flags": ["Domain registration details are hidden or unavailable — treat with additional caution"],
        "error": str(last_error),
        "source": "RDAP_FAILED",
    }


def _check_whoisxml(domain: str) -> dict | None:
    if not WHOISXML_KEY:
        return None

    for _ in range(API_MAX_RETRIES):
        try:
            response = requests.get(
                "https://www.whoisxmlapi.com/whoisserver/WhoisService",
                params={"apiKey": WHOISXML_KEY, "domainName": domain, "outputFormat": "JSON"},
                timeout=API_TIMEOUT,
            )
            if response.status_code == 200:
                data = response.json()
                record = data.get("WhoisRecord", {})
                created_raw = record.get("createdDate", "")
                expires_raw = record.get("expiresDate", "")
                registrar = record.get("registrarName", "Unknown")
                registrant_name = (
                    record.get("registrant", {}).get("name", "")
                    if isinstance(record.get("registrant"), dict) else ""
                )
                privacy = _check_whois_privacy(registrar, registrant_name)

                if not created_raw:
                    return None

                created_str = created_raw[:10]
                registered = datetime.strptime(created_str, "%Y-%m-%d").replace(tzinfo=timezone.utc)
                age_days = (datetime.now(timezone.utc) - registered).days

                risk = privacy["risk_contribution"]
                flags: list[str] = []
                privacy_flag = privacy.get("flag")
                if privacy_flag:
                    flags.append(privacy_flag)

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

                return {
                    "domain_age_days": age_days,
                    "registered_date": created_str,
                    "expiry_date": expires_raw[:10] if expires_raw else None,
                    "registrar": registrar,
                    "privacy_masked": privacy["privacy_masked"],
                    "risk_contribution": min(35, risk),
                    "flags": flags,
                    "source": "WhoisXML",
                }
        except Exception:
            pass

    return None


def _resolve_ip(domain: str) -> str | None:
    try:
        return socket.gethostbyname(domain)
    except Exception:
        return None


def _check_abuseipdb(ip: str) -> dict:
    if not ABUSEIPDB_KEY or not ip:
        return {"risk_contribution": 0, "flags": [], "checked": False}

    for _ in range(API_MAX_RETRIES):
        try:
            response = requests.get(
                "https://api.abuseipdb.com/api/v2/check",
                headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"},
                params={"ipAddress": ip, "maxAgeInDays": 90},
                timeout=API_TIMEOUT,
            )
            if response.status_code == 200:
                data = response.json().get("data", {})
                abuse_score = data.get("abuseConfidenceScore", 0)
                total_reports = data.get("totalReports", 0)
                risk = 0
                flags: list[str] = []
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
                    "ip": ip,
                    "abuse_score": abuse_score,
                    "total_reports": total_reports,
                    "country": data.get("countryCode", ""),
                    "isp": data.get("isp", ""),
                    "risk_contribution": risk,
                    "flags": flags,
                    "checked": True,
                }
            if response.status_code == 429:
                break
        except Exception:
            pass

    return {"risk_contribution": 0, "flags": [], "checked": False}


def _check_ipinfo(ip: str) -> dict:
    if not IPINFO_TOKEN or not ip:
        return {"checked": False}

    for _ in range(API_MAX_RETRIES):
        try:
            response = requests.get(
                f"https://ipinfo.io/{ip}/json",
                headers={"Authorization": f"Bearer {IPINFO_TOKEN}"},
                timeout=API_TIMEOUT,
            )
            if response.status_code == 200:
                data = response.json()
                org = data.get("org", "")
                risk = 0
                flags: list[str] = []
                if any(s.lower() in org.lower() for s in SUSPICIOUS_HOSTING):
                    risk = 5
                    flags.append(f"Website hosted on {org} — associated with abuse-tolerant hosting")
                return {
                    "ip": ip,
                    "org": org,
                    "country": data.get("country", ""),
                    "city": data.get("city", ""),
                    "risk_contribution": risk,
                    "flags": flags,
                    "checked": True,
                }
        except Exception:
            pass

    return {"checked": False}


def _check_greynoise(ip: str) -> dict:
    if not GREYNOISE_KEY or not ip:
        return {"checked": False}

    for _ in range(API_MAX_RETRIES):
        try:
            response = requests.get(
                f"https://api.greynoise.io/v3/community/{ip}",
                headers={"key": GREYNOISE_KEY},
                timeout=API_TIMEOUT,
            )
            if response.status_code == 200:
                data = response.json()
                noise = data.get("noise", False)
                riot = data.get("riot", False)
                classification = data.get("classification", "unknown")
                name = data.get("name", "")
                risk = 0
                flags: list[str] = []
                if classification == "malicious":
                    risk = 10
                    flags.append(f"Hosting IP classified as malicious by GreyNoise ({name})")
                elif noise and not riot:
                    risk = 5
                    flags.append("Hosting IP is an active internet scanner (GreyNoise)")
                return {
                    "ip": ip,
                    "noise": noise,
                    "riot": riot,
                    "classification": classification,
                    "name": name,
                    "risk_contribution": risk,
                    "flags": flags,
                    "checked": True,
                }
            if response.status_code == 404:
                return {"checked": True, "risk_contribution": 0, "flags": [], "classification": "not_found"}
        except Exception:
            pass

    return {"checked": False}


def check_domain(domain: str) -> dict:
    clean_domain = domain.replace("www.", "").split(":")[0].lower()

    whoisxml_result = _check_whoisxml(clean_domain)
    domain_data = whoisxml_result if whoisxml_result else _check_rdap(clean_domain)

    ip = _resolve_ip(clean_domain)
    abuse_result = _check_abuseipdb(ip) if ip else {"risk_contribution": 0, "flags": [], "checked": False}
    ipinfo_result = _check_ipinfo(ip) if ip else {"checked": False}
    greynoise_result = _check_greynoise(ip) if ip else {"checked": False}

    total_risk = (
        domain_data.get("risk_contribution", 0)
        + abuse_result.get("risk_contribution", 0)
        + (ipinfo_result.get("risk_contribution", 0) if ipinfo_result.get("checked") else 0)
        + (greynoise_result.get("risk_contribution", 0) if greynoise_result.get("checked") else 0)
    )

    all_flags: list[str] = []

    # domain_data flags — always a list[str] from our own functions
    domain_flags = domain_data.get("flags", [])
    if isinstance(domain_flags, list):
        all_flags.extend(domain_flags)

    # abuse_result flags
    if abuse_result.get("checked"):
        abuse_flags = abuse_result.get("flags", [])
        if isinstance(abuse_flags, list):
            all_flags.extend(abuse_flags)

    # ipinfo_result flags
    if ipinfo_result.get("checked"):
        ipinfo_flags = ipinfo_result.get("flags", [])
        if isinstance(ipinfo_flags, list):
            all_flags.extend(ipinfo_flags)

    # greynoise_result flags
    if greynoise_result.get("checked"):
        greynoise_flags = greynoise_result.get("flags", [])
        if isinstance(greynoise_flags, list):
            all_flags.extend(greynoise_flags)

    return {
        "domain_age_days":  domain_data.get("domain_age_days"),
        "registered_date":  domain_data.get("registered_date"),
        "expiry_date":      domain_data.get("expiry_date"),
        "days_until_expiry": domain_data.get("days_until_expiry"),
        "registrar":        domain_data.get("registrar", "Unknown"),
        "privacy_masked":   domain_data.get("privacy_masked", False),
        "whois_source":     domain_data.get("source", "RDAP"),
        "hosted_platform":  domain_data.get("hosted_platform"),
        "ip_address":       ip,
        "abuse_check":      abuse_result if abuse_result.get("checked") else None,
        "ipinfo":           ipinfo_result if ipinfo_result.get("checked") else None,
        "greynoise":        greynoise_result if greynoise_result.get("checked") else None,
        "risk_contribution": min(40, total_risk),
        "flags":            all_flags,
        "error":            domain_data.get("error"),
    }