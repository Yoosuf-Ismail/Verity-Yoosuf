import socket
import ssl
from datetime import datetime, timezone

from app.utils.logger import get_logger

logger = get_logger(__name__)


def _get_ssl_weights() -> dict:
    try:
        from app.services.risk_scoring import _load_weights
        return _load_weights().get("ssl", {})
    except Exception:
        return {}


def check_ssl(domain: str) -> dict:
    """
    Checks SSL certificate validity, age, issuer, and domain match.

    Cert age scoring philosophy:
    - Missing/invalid cert          → 25 pts  genuine red flag
    - Cert under 7 days old         → 15 pts  genuinely suspicious (brand new site)
    - Cert 7-30 days old            →  5 pts  worth noting, not alarming
    - Cert 30+ days old             →  0 pts  normal renewal cycle, no flag
    - Cert expires within 14 days   → 10 pts  poor maintenance signal
    - Free issuer (Let's Encrypt)   →  0 pts  used by millions of legitimate orgs
    - Domain mismatch               → 20 pts  genuine red flag

    Rationale: Major charities renew certs every 90 days via automation.
    The previous threshold of 30 days caused false positives on legitimate
    sites like savethechildren.org. Only certs under 7 days old are
    genuinely suspicious — scam sites spin up right before a crisis appeal.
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
        cert = raw_conn.getpeercert()
        raw_conn.close()

    except ssl.SSLCertVerificationError:
        return {
            "has_ssl":           False,
            "risk_contribution": min(CAP, SCORE_NO_CERT),
            "flags": [
                "SSL certificate is invalid or could not be verified — "
                "this is a significant security risk"
            ],
        }
    except (socket.timeout, ConnectionRefusedError, OSError) as exc:
        return {
            "has_ssl":           None,
            "risk_contribution": 0,
            "flags":             [],
            "error":             str(exc),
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

    # ── Issuer ──────────────────────────────────────────────────────────────
    issuer_dict = {k: v for tup in cert.get("issuer", []) for k, v in tup}
    issuer      = issuer_dict.get("organizationName", "Unknown")

    # ── Certificate age ─────────────────────────────────────────────────────
    not_before_str = cert.get("notBefore", "")
    cert_age_days  = None

    if not_before_str:
        try:
            not_before = datetime.strptime(
                not_before_str, "%b %d %H:%M:%S %Y %Z"
            ).replace(tzinfo=timezone.utc)
            cert_age_days = (datetime.now(timezone.utc) - not_before).days

            if cert_age_days < 7:
                risk += SCORE_UNDER_7_DAYS
                flags.append(
                    f"SSL certificate issued only {cert_age_days} days ago — "
                    f"this site was set up very recently"
                )
            elif cert_age_days < 30:
                risk += SCORE_UNDER_30_DAYS
                flags.append(
                    f"SSL certificate is {cert_age_days} days old — "
                    f"site was set up or renewed recently"
                )
            # 30+ days: no flag — normal operation

        except ValueError:
            pass

    # ── Certificate expiry ──────────────────────────────────────────────────
    not_after_str     = cert.get("notAfter", "")
    days_until_expiry = None

    if not_after_str:
        try:
            not_after = datetime.strptime(
                not_after_str, "%b %d %H:%M:%S %Y %Z"
            ).replace(tzinfo=timezone.utc)
            days_until_expiry = (not_after - datetime.now(timezone.utc)).days

            if days_until_expiry < 14:
                risk += SCORE_EXPIRY_14_DAYS
                flags.append(
                    f"SSL certificate expires in {days_until_expiry} days — "
                    f"legitimate organisations maintain their certificates"
                )
        except ValueError:
            pass

    # ── Domain match ────────────────────────────────────────────────────────
    san_list    = cert.get("subjectAltName", [])
    cert_domain = san_list[0][1] if san_list else ""

    domain_matches = any(
        clean_domain == san[1].lstrip("*.")
        or clean_domain.endswith("." + san[1].lstrip("*."))
        for san in san_list
        if san[0] == "DNS"
    )

    if not domain_matches and san_list:
        risk += SCORE_DOMAIN_MISMATCH
        flags.append(
            "SSL certificate domain does not match the website domain — "
            "possible impersonation"
        )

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