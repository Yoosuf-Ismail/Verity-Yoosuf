import os
import socket
import requests
from datetime import datetime, timezone

from app.utils.logger import get_logger

logger = get_logger(__name__)

# API keys 
ABUSEIPDB_KEY  = os.getenv("ABUSEIPDB_API_KEY", "")
IPINFO_TOKEN   = os.getenv("IPINFO_TOKEN", "")
GREYNOISE_KEY  = os.getenv("GREYNOISE_API_KEY", "")
WHOISXML_KEY   = os.getenv("WHOISXML_API_KEY", "")

# RDAP endpoints 
UNIVERSAL_RDAP = "https://rdap.org/domain/"
TLD_SPECIFIC_RDAP = {
    "com":  "https://rdap.verisign.com/com/v1/domain/",
    "net":  "https://rdap.verisign.com/net/v1/domain/",
    "org":  "https://rdap.publicinterestregistry.org/rdap/domain/",
    "uk":   "https://rdap.nominet.uk/uk/domain/",
    "io":   "https://rdap.nic.io/domain/",
}

SUSPICIOUS_REGISTRARS = [
    "namecheap", "godaddy", "publicdomainregistry",
    "namebright", "registrar.eu", "enom", "name.com", "dynadot",
]

# Hosting providers associated with abuse-tolerant or bulletproof hosting
SUSPICIOUS_HOSTING = [
    "frantech", "buyvm", "sharktech", "hostkey", "aeza",
    "combahton", "serverius", "quasi", "serverastra",
]

MAX_RETRIES = 3
TIMEOUT     = 10


# RDAP helpers

def _get_rdap_endpoints(domain: str) -> list[str]:
    #Returns ordered RDAP endpoints to try for the given domain TLD.
    endpoints = [UNIVERSAL_RDAP]
    parts = domain.lower().split(".")
    if len(parts) >= 2:
        tld = parts[-1]
        if tld in TLD_SPECIFIC_RDAP:
            endpoints.append(TLD_SPECIFIC_RDAP[tld])
    return endpoints


def _parse_rdap_response(data: dict, domain: str) -> dict:
    # Parses RDAP JSON and scores domain registration age.

    registered_str = None
    expiry_str     = None

    for event in data.get("events", []):
        action = event.get("eventAction", "")
        date   = event.get("eventDate", "")[:10]
        if action == "registration":
            registered_str = date
        elif action in ("expiration", "expiry"):
            expiry_str = date

    registrar = "Unknown"
    for entity in data.get("entities", []):
        if "registrar" in entity.get("roles", []):
            vcard = entity.get("vcardArray", [])
            if len(vcard) > 1:
                for field in vcard[1]:
                    if field[0] == "fn":
                        registrar = field[3]
                        break

    if not registered_str:
        return {
            "domain_age_days":   None,
            "registered_date":   None,
            "expiry_date":       expiry_str,
            "registrar":         registrar,
            "risk_contribution": 0,
            "flags": ["Could not determine domain age from registration data"],
        }

    registered = datetime.strptime(registered_str, "%Y-%m-%d").replace(
        tzinfo=timezone.utc
    )
    now      = datetime.now(timezone.utc)
    age_days = (now - registered).days

    days_until_expiry = None
    if expiry_str:
        try:
            expiry = datetime.strptime(expiry_str, "%Y-%m-%d").replace(
                tzinfo=timezone.utc
            )
            days_until_expiry = (expiry - now).days
        except ValueError:
            pass

    risk  = 0
    flags = []

    if age_days < 30:
        risk = 30
        flags.append(
            f"Domain registered only {age_days} days ago — "
            f"very suspicious for a charity website"
        )
    elif age_days < 90:
        risk = 20
        flags.append(f"Domain registered {age_days} days ago — relatively new")
    elif age_days < 180:
        risk = 10
        flags.append(f"Domain registered {age_days} days ago — under 6 months old")

    if days_until_expiry is not None and days_until_expiry < 90:
        risk += 10
        flags.append(
            f"Domain expires in {days_until_expiry} days — "
            f"unusual for a legitimate charity"
        )

    if any(sus in registrar.lower() for sus in SUSPICIOUS_REGISTRARS):
        risk += 5
        flags.append(f"Registered with a low-cost registrar: {registrar}")

    return {
        "domain_age_days":   age_days,
        "registered_date":   registered_str,
        "expiry_date":       expiry_str,
        "days_until_expiry": days_until_expiry,
        "registrar":         registrar,
        "risk_contribution": min(30, risk),
        "flags":             flags,
        "source":            "RDAP",
    }


def _check_rdap(domain: str) -> dict:
    """Queries RDAP for domain registration info with retry logic."""
    endpoints  = _get_rdap_endpoints(domain)
    last_error = None

    for endpoint in endpoints:
        for attempt in range(MAX_RETRIES):
            try:
                response = requests.get(
                    f"{endpoint}{domain}",
                    timeout=TIMEOUT,
                    headers={"Accept": "application/json"},
                )
                if response.status_code == 200:
                    logger.debug("RDAP success: %s via %s", domain, endpoint)
                    return _parse_rdap_response(response.json(), domain)
                if response.status_code == 404:
                    break
            except requests.exceptions.Timeout:
                last_error = f"Timeout on {endpoint}"
            except Exception as exc:
                last_error = str(exc)

    logger.warning("All RDAP endpoints failed for %s: %s", domain, last_error)
    return {
        "domain_age_days":   None,
        "registered_date":   None,
        "registrar":         "Unknown",
        "risk_contribution": 5,
        "flags": [
            "Domain registration could not be verified — "
            "treat this site with additional caution"
        ],
        "error":  str(last_error),
        "source": "RDAP_FAILED",
    }


def _check_whoisxml(domain: str) -> dict | None:
    # WhoisXML API for richer WHOIS data.

    if not WHOISXML_KEY:
        return None

    for attempt in range(MAX_RETRIES):
        try:
            response = requests.get(
                "https://www.whoisxmlapi.com/whoisserver/WhoisService",
                params={
                    "apiKey":       WHOISXML_KEY,
                    "domainName":   domain,
                    "outputFormat": "JSON",
                },
                timeout=TIMEOUT,
            )
            if response.status_code == 200:
                data        = response.json()
                record      = data.get("WhoisRecord", {})
                created_raw = record.get("createdDate", "")
                expires_raw = record.get("expiresDate", "")
                registrar   = record.get("registrarName", "Unknown")

                if not created_raw:
                    return None

                created_str = created_raw[:10]
                registered  = datetime.strptime(
                    created_str, "%Y-%m-%d"
                ).replace(tzinfo=timezone.utc)
                age_days = (datetime.now(timezone.utc) - registered).days

                risk  = 0
                flags = []
                if age_days < 30:
                    risk = 30
                    flags.append(
                        f"Domain registered only {age_days} days ago — "
                        f"very suspicious for a charity website"
                    )
                elif age_days < 90:
                    risk = 20
                    flags.append(
                        f"Domain registered {age_days} days ago — relatively new"
                    )
                elif age_days < 180:
                    risk = 10
                    flags.append(
                        f"Domain registered {age_days} days ago — under 6 months old"
                    )

                logger.debug("WhoisXML success for %s", domain)
                return {
                    "domain_age_days":   age_days,
                    "registered_date":   created_str,
                    "expiry_date":       expires_raw[:10] if expires_raw else None,
                    "registrar":         registrar,
                    "risk_contribution": min(30, risk),
                    "flags":             flags,
                    "source":            "WhoisXML",
                }
        except Exception as exc:
            logger.debug("WhoisXML attempt %d failed: %s", attempt + 1, exc)

    return None


# IP threat intelligence

def _resolve_ip(domain: str) -> str | None:
    """Resolves a domain to its IP address for threat intelligence lookups."""
    try:
        return socket.gethostbyname(domain)
    except Exception:
        return None


def _check_abuseipdb(ip: str) -> dict:
    # Checks IP reputation via AbuseIPDB.

    if not ABUSEIPDB_KEY or not ip:
        return {"risk_contribution": 0, "flags": [], "checked": False}

    for attempt in range(MAX_RETRIES):
        try:
            response = requests.get(
                "https://api.abuseipdb.com/api/v2/check",
                headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"},
                params={
                    "ipAddress":    ip,
                    "maxAgeInDays": 90,
                },
                timeout=TIMEOUT,
            )
            if response.status_code == 200:
                data          = response.json().get("data", {})
                abuse_score   = data.get("abuseConfidenceScore", 0)
                total_reports = data.get("totalReports", 0)
                isp           = data.get("isp", "Unknown")
                country       = data.get("countryCode", "Unknown")

                risk  = 0
                flags = []
                if abuse_score >= 80:
                    risk = 15
                    flags.append(
                        f"Hosting IP ({ip}) has {abuse_score}% abuse confidence "
                        f"on AbuseIPDB ({total_reports} reports) — "
                        f"highly suspicious hosting"
                    )
                elif abuse_score >= 50:
                    risk = 8
                    flags.append(
                        f"Hosting IP has moderate abuse history "
                        f"({abuse_score}% score, {total_reports} reports)"
                    )
                elif abuse_score >= 20:
                    risk = 3
                    flags.append(
                        f"Hosting IP has some abuse reports ({total_reports})"
                    )

                logger.debug(
                    "AbuseIPDB: ip=%s score=%d isp=%s", ip, abuse_score, isp
                )
                return {
                    "ip":                ip,
                    "abuse_score":       abuse_score,
                    "total_reports":     total_reports,
                    "country":           country,
                    "isp":               isp,
                    "risk_contribution": risk,
                    "flags":             flags,
                    "checked":           True,
                }

            if response.status_code == 429:
                logger.warning("AbuseIPDB rate limited")
                break

        except Exception as exc:
            logger.debug("AbuseIPDB attempt %d: %s", attempt + 1, exc)

    return {"risk_contribution": 0, "flags": [], "checked": False}


def _check_ipinfo(ip: str) -> dict:
   # Gets hosting provider details via IPinfo.

    if not IPINFO_TOKEN or not ip:
        return {"checked": False}

    for attempt in range(MAX_RETRIES):
        try:
            response = requests.get(
                f"https://ipinfo.io/{ip}/json",
                headers={"Authorization": f"Bearer {IPINFO_TOKEN}"},
                timeout=TIMEOUT,
            )
            if response.status_code == 200:
                data    = response.json()
                org     = data.get("org", "")
                country = data.get("country", "")
                city    = data.get("city", "")

                risk  = 0
                flags = []
                if any(s in org.lower() for s in SUSPICIOUS_HOSTING):
                    risk = 5
                    flags.append(
                        f"Website hosted on {org} — "
                        f"a provider associated with abuse-tolerant hosting"
                    )

                logger.debug("IPinfo: ip=%s org=%s", ip, org)
                return {
                    "ip":                ip,
                    "org":               org,
                    "country":           country,
                    "city":              city,
                    "risk_contribution": risk,
                    "flags":             flags,
                    "checked":           True,
                }
        except Exception as exc:
            logger.debug("IPinfo attempt %d: %s", attempt + 1, exc)

    return {"checked": False}


def _check_greynoise(ip: str) -> dict:
    # Checks IP classification via GreyNoise.

    if not GREYNOISE_KEY or not ip:
        return {"checked": False}

    for attempt in range(MAX_RETRIES):
        try:
            response = requests.get(
                f"https://api.greynoise.io/v3/community/{ip}",
                headers={"key": GREYNOISE_KEY},
                timeout=TIMEOUT,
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
                    flags.append(
                        f"Hosting IP classified as MALICIOUS by GreyNoise "
                        f"({name}) — active threat infrastructure"
                    )
                elif noise and not riot:
                    risk = 5
                    flags.append(
                        f"Hosting IP is an active internet scanner (GreyNoise) — "
                        f"unusual for a legitimate charity website"
                    )

                logger.debug(
                    "GreyNoise: ip=%s classification=%s", ip, classification
                )
                return {
                    "ip":                ip,
                    "noise":             noise,
                    "riot":              riot,
                    "classification":    classification,
                    "name":              name,
                    "risk_contribution": risk,
                    "flags":             flags,
                    "checked":           True,
                }

            if response.status_code == 404:
                return {
                    "checked": True, "risk_contribution": 0,
                    "flags": [], "classification": "not_found",
                }

        except Exception as exc:
            logger.debug("GreyNoise attempt %d: %s", attempt + 1, exc)

    return {"checked": False}


# Main public function

def check_domain(domain: str) -> dict:
   # Full domain intelligence check: registration age + IP threat intel.

    clean_domain = domain.replace("www.", "").split(":")[0].lower()

    # Registration info
    whoisxml_result = _check_whoisxml(clean_domain)
    domain_data     = whoisxml_result if whoisxml_result else _check_rdap(clean_domain)

    # IP threat intelligence
    ip               = _resolve_ip(clean_domain)
    abuse_result     = _check_abuseipdb(ip)    if ip else {"risk_contribution": 0, "flags": []}
    ipinfo_result    = _check_ipinfo(ip)        if ip else {"checked": False}
    greynoise_result = _check_greynoise(ip)     if ip else {"checked": False}

    # Combine all contributions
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
        "Domain check complete: %s ip=%s total_risk=%d",
        clean_domain, ip, total_risk,
    )

    return {
        # Registration
        "domain_age_days":   domain_data.get("domain_age_days"),
        "registered_date":   domain_data.get("registered_date"),
        "expiry_date":       domain_data.get("expiry_date"),
        "days_until_expiry": domain_data.get("days_until_expiry"),
        "registrar":         domain_data.get("registrar", "Unknown"),
        "whois_source":      domain_data.get("source", "RDAP"),
        # IP intel
        "ip_address":        ip,
        "abuse_check":       abuse_result  if abuse_result.get("checked")     else None,
        "ipinfo":            ipinfo_result if ipinfo_result.get("checked")    else None,
        "greynoise":         greynoise_result if greynoise_result.get("checked") else None,
        # Combined
        "risk_contribution": min(40, total_risk),
        "flags":             all_flags,
    }