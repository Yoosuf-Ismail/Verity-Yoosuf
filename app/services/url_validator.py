import re
from urllib.parse import urlparse

from app.utils.logger import get_logger

logger = get_logger(__name__)

URL_SHORTENERS = [
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly',
    'short.link', 'rb.gy', 'cutt.ly', 'buff.ly', 'rebrand.ly',
    'tiny.cc', 'is.gd', 'tiny.one', 'shorturl.at',
]

SUSPICIOUS_TLDS = [
    '.cyou', '.xyz', '.top', '.click', '.loan', '.win', '.gq',
    '.ml', '.cf', '.ga', '.tk', '.buzz', '.monster', '.cfd',
    '.sbs', '.beauty', '.hair', '.makeup', '.skin',
    '.download', '.racing', '.review', '.science',
    '.party', '.date', '.trade', '.accountant',
]

SUSPICIOUS_KEYWORDS = [
    'urgent', 'emergency', 'donate-now', 'relief-fund', 'crisis-fund',
    'help-now', 'notice', 'verify', 'secure', 'update', 'confirm',
    'suspended', 'blocked', 'alert', 'donate', 'charity', 'free',
    'winner', 'prize', 'claim', 'bitcoin', 'crypto', 'wallet',
    'paypal', 'bank', 'transfer', 'fund', 'relief',
]

# Valid hostname: letters, digits, hyphens, dots only
# Rejects anything with $, spaces, !, @, etc.
_VALID_HOSTNAME_RE = re.compile(r'^[a-zA-Z0-9.\-]+$')

# Must have at least one dot and a valid TLD portion
_VALID_DOMAIN_RE = re.compile(r'^[a-zA-Z0-9\-]+(\.[a-zA-Z0-9\-]+)+$')


def _get_url_weights() -> dict:
    try:
        from app.services.risk_scoring import _load_weights
        return _load_weights().get("url", {})
    except Exception:
        return {}


def _get_url_cap() -> int:
    try:
        from app.services.risk_scoring import _load_weights
        return _load_weights().get("module_caps", {}).get("url", 30)
    except Exception:
        return 30


def validate_url(url: str) -> dict:
    """
    Validates URL format and analyses structural risk signals.
    Returns valid=False with a clear error for malformed URLs — these
    trigger a 422 response in scan_routes.py rather than proceeding.
    """
    if not url or not isinstance(url, str):
        return {
            'valid': False, 'domain': None, 'url': None,
            'error': 'URL must be a non-empty string',
        }

    url = url.strip()
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url

    try:
        parsed = urlparse(url)
        # Strip port from hostname for validation
        hostname = parsed.hostname or ""

        # ── Strict hostname validation ──────────────────────────────────
        # Reject hostnames containing special characters ($, spaces, !, etc.)
        if not hostname or not _VALID_HOSTNAME_RE.match(hostname):
            return {
                'valid': False, 'domain': None, 'url': None,
                'error': (
                    f'"{hostname or url}" is not a valid web address. '
                    'Please enter a URL like https://example.com'
                ),
            }

        # Must have at least one dot (e.g. "example.com") — rejects bare words
        if '.' not in hostname:
            return {
                'valid': False, 'domain': None, 'url': None,
                'error': (
                    f'"{hostname}" does not look like a valid domain. '
                    'A URL should contain at least one dot, e.g. example.com'
                ),
            }

        # Must match full domain pattern
        if not _VALID_DOMAIN_RE.match(hostname):
            return {
                'valid': False, 'domain': None, 'url': None,
                'error': f'"{hostname}" is not a valid domain name.',
            }

        domain = parsed.netloc  # includes port if present, for display

        w   = _get_url_weights()
        CAP = _get_url_cap()

        SCORE_IP_ADDRESS   = w.get("ip_address",          20)
        SCORE_SHORTENER    = w.get("url_shortener",        15)
        SCORE_SUSP_TLD     = w.get("suspicious_tld",       20)
        SCORE_KEYWORDS     = w.get("suspicious_keywords",  10)
        SCORE_SUBDOMAINS_4 = w.get("subdomains_4_plus",    15)
        SCORE_SUBDOMAINS_3 = w.get("subdomains_3",          8)
        SCORE_URL_150      = w.get("url_over_150_chars",   10)
        SCORE_URL_100      = w.get("url_over_100_chars",    5)
        SCORE_AT_SYMBOL    = w.get("at_symbol",            20)
        SCORE_HYPHENS_4    = w.get("hyphens_4_plus",       10)
        SCORE_HYPHENS_2    = w.get("hyphens_2_plus",        3)
        SCORE_PORT         = w.get("non_standard_port",    10)

        risk         = 0
        flags        = []
        url_lower    = url.lower()
        domain_lower = domain.lower()

        # Check 1: IP address
        uses_ip = bool(re.match(r'\d+\.\d+\.\d+\.\d+', hostname))
        if uses_ip:
            risk += SCORE_IP_ADDRESS
            flags.append('URL uses an IP address instead of a domain name — very suspicious')

        # Check 2: URL shortener
        uses_shortener = any(s in domain_lower for s in URL_SHORTENERS)
        if uses_shortener:
            risk += SCORE_SHORTENER
            flags.append('URL shortener detected — real destination is hidden')

        # Check 3: Suspicious TLD
        suspicious_tld = any(domain_lower.endswith(tld) for tld in SUSPICIOUS_TLDS)
        if suspicious_tld:
            risk += SCORE_SUSP_TLD
            flags.append(
                f'Suspicious domain extension detected: '
                f'.{domain_lower.split(".")[-1]}'
            )

        # Check 4: Subdomain count
        subdomain_count = len(domain_lower.split('.')) - 2
        if subdomain_count >= 4:
            risk += SCORE_SUBDOMAINS_4
            flags.append(f'URL has {subdomain_count} subdomains — extremely unusual')
        elif subdomain_count >= 3:
            risk += SCORE_SUBDOMAINS_3
            flags.append(f'URL has {subdomain_count} subdomains — suspicious')

        # Check 5: URL length
        url_length = len(url)
        if url_length > 150:
            risk += SCORE_URL_150
            flags.append(f'URL is very long ({url_length} characters)')
        elif url_length > 100:
            risk += SCORE_URL_100
            flags.append(f'URL is long ({url_length} characters)')

        # Check 6: @ symbol
        if '@' in domain:
            risk += SCORE_AT_SYMBOL
            flags.append('URL contains @ symbol in domain — common phishing trick')

        # Check 7: Hyphens
        hyphen_count = domain_lower.count('-')
        if hyphen_count >= 4:
            risk += SCORE_HYPHENS_4
            flags.append(f'Domain has {hyphen_count} hyphens — suspicious pattern')
        elif hyphen_count >= 2:
            risk += SCORE_HYPHENS_2

        # Check 8: Suspicious keywords
        found_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in url_lower]
        if len(found_keywords) >= 4:
            risk += SCORE_KEYWORDS
            flags.append(
                f'URL contains {len(found_keywords)} suspicious keywords: '
                f'{", ".join(found_keywords[:5])}'
            )
        elif len(found_keywords) >= 2:
            risk += SCORE_KEYWORDS // 2

        # Check 9: Non-standard port
        if parsed.port and parsed.port not in (80, 443):
            risk += SCORE_PORT
            flags.append(f'URL uses non-standard port: {parsed.port}')

        return {
            'valid':               True,
            'domain':              domain,
            'url':                 url,
            'error':               None,
            'risk_contribution':   min(CAP, risk),
            'flags':               flags,
            'suspicious_tld':      suspicious_tld,
            'uses_shortener':      uses_shortener,
            'uses_ip':             uses_ip,
            'hyphen_count':        hyphen_count,
            'subdomain_count':     max(0, subdomain_count),
            'suspicious_keywords': found_keywords,
            'url_length':          url_length,
        }

    except Exception as exc:
        logger.error("validate_url error for %s: %s", url, exc)
        return {
            'valid': False, 'domain': None, 'url': None,
            'error': f'Could not parse URL: {exc}',
        }