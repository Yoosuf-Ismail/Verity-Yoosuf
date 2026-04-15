import socket
import ssl
from datetime import datetime, timezone
from typing import Any

from app.utils.logger import get_logger

logger = get_logger(__name__)


def _get_ssl_weights() -> dict:
    try:
        from app.services.risk_scoring import _load_weights
        return _load_weights().get("ssl", {})
    except Exception:
        return {}


def _parse_date(date_val: Any) -> datetime | None:
    # cert.get() returns str | tuple | None depending on the field.
    # strptime only accepts str, so we extract the string first.
    if date_val is None:
        return None
    if isinstance(date_val, tuple):
        # Some pyOpenSSL builds return a tuple of strings — take the first element.
        date_str = str(date_val[0]) if date_val else None
    else:
        date_str = str(date_val)
    if not date_str:
        return None
    try:
        return datetime.strptime(date_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def check_ssl(domain: str) -> dict:
    """
    Checks SSL certificate validity, age, issuer, and domain match.
    Scoring thresholds are read from scoring_weights.json so they can
    be tuned without code changes.
    """
    w = _get_ssl_weights()

    SCORE_NO_CERT         = w.get("no_certificate",         25)
    SCORE_UNDER_7_DAYS    = w.get("cert_age_under_7_days",  15)
    SCORE_UNDER_30_DAYS   = w.get("cert_age_under_30_days",  5)
    SCORE_EXPIRY_14_DAYS  = w.get("expiry_under_14_days",   10)
    SCORE_DOMAIN_MISMATCH = w.get("domain_mismatch",        20)
    CAP                   = 25

    try:
        from app.services.risk_scoring import _load_weights
        CAP = _load_weights().get("module_caps", {}).get("ssl", 25)
    except Exception:
        pass

    clean_domain = domain.replace("www.", "").split(":")[0].lower()

    try:
        context  = ssl.create_default_context()
        raw_conn = context.wrap_socket(
            socket.create_connection((clean_domain, 443), timeout=10),
            server_hostname=clean_domain,
        )
        cert: dict[str, Any] = raw_conn.getpeercert() or {}
        raw_conn.close()

    except ssl.SSLCertVerificationError:
        return {
            "has_ssl":           False,
            "risk_contribution": min(CAP, SCORE_NO_CERT),
            "flags":             ["SSL certificate is invalid or could not be verified"],
        }
    except (socket.timeout, ConnectionRefusedError, OSError):
        # Expected for fake or unreachable domains — not a user-facing error
        return {
            "has_ssl":           None,
            "risk_contribution": 0,
            "flags":             [],
            "error":             "SSL check skipped — domain could not be reached",
        }
    except Exception as exc:
        return {
            "has_ssl":           None,
            "risk_contribution": 0,
            "flags":             [],
            "error":             str(exc),
        }

    flags: list[str] = []
    risk:  int       = 0

    # Issuer — cert["issuer"] is a tuple of tuples e.g. (("organizationName", "DigiCert"),)
    issuer = "Unknown"
    for tup in cert.get("issuer", []):
        if isinstance(tup, (list, tuple)) and len(tup) == 2 and tup[0] == "organizationName":
            issuer = str(tup[1])
            break

    # Certificate age
    cert_age_days: int | None = None
    not_before = _parse_date(cert.get("notBefore"))
    if not_before is not None:
        cert_age_days = (datetime.now(timezone.utc) - not_before).days
        if cert_age_days < 7:
            risk += SCORE_UNDER_7_DAYS
            flags.append(f"SSL certificate issued only {cert_age_days} days ago — this site was set up very recently")
        elif cert_age_days < 30:
            risk += SCORE_UNDER_30_DAYS
            flags.append(f"SSL certificate is {cert_age_days} days old — site was set up or renewed recently")
        # 30+ days: no flag — normal renewal cycle

    # Certificate expiry
    days_until_expiry: int | None = None
    not_after = _parse_date(cert.get("notAfter"))
    if not_after is not None:
        days_until_expiry = (not_after - datetime.now(timezone.utc)).days
        if days_until_expiry < 14:
            risk += SCORE_EXPIRY_14_DAYS
            flags.append(f"SSL certificate expires in {days_until_expiry} days")

    # Domain match via Subject Alternative Names
    # cert["subjectAltName"] is a tuple of ("DNS", "example.com") pairs
    san_list: list[tuple[str, str]] = []
    raw_san = cert.get("subjectAltName")
    if isinstance(raw_san, (list, tuple)):
        for entry in raw_san:
            if isinstance(entry, (list, tuple)) and len(entry) == 2:
                san_list.append((str(entry[0]), str(entry[1])))

    cert_domain = san_list[0][1] if san_list else ""

    domain_matches = any(
        clean_domain == san_host.lstrip("*.")
        or clean_domain.endswith("." + san_host.lstrip("*."))
        for san_type, san_host in san_list
        if san_type == "DNS"
    )

    if not domain_matches and san_list:
        risk += SCORE_DOMAIN_MISMATCH
        flags.append("SSL certificate domain does not match the website domain — possible impersonation")

    not_after_str  = str(cert.get("notAfter", ""))
    not_before_str = str(cert.get("notBefore", ""))

    return {
        "has_ssl":             True,
        "issuer":              issuer,
        "cert_domain":         cert_domain,
        "cert_age_days":       cert_age_days,
        "expiry_date":         not_after_str,
        "days_until_expiry":   days_until_expiry,
        "domain_matches_cert": domain_matches,
        "risk_contribution":   min(CAP, risk),
        "flags":               flags,
    }