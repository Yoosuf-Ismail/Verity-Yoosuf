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
    'suspended', 'blocked', 'alert', 'free',
    'winner', 'prize', 'claim', 'bitcoin', 'crypto', 'wallet',
    'paypal', 'bank', 'transfer',
]

# Hosted platform base domains — subdomains of these with unusual patterns
# are commonly used by scammers (e.g. en-us-live.wixstudio.com,
# ledger-start-io-com.pages.dev, support-metamask.netlify.app)
HOSTED_PLATFORM_DOMAINS = [
    'wixsite.com', 'wixstudio.com', 'wix.com',
    'pages.dev', 'netlify.app', 'vercel.app',
    'github.io', 'weebly.com', 'godaddysites.com',
    'webflow.io', 'carrd.co', 'strikingly.com',
    'blogspot.com', 'wordpress.com',
]

# Locale-mimicking prefix pattern: e.g. "en-us-live", "fr-fr-support"
# Used to make a scam URL look like an official multi-language subdomain.
_LOCALE_MIMIC_RE = re.compile(
    r'^[a-z]{2}[-_][a-z]{2}[-_]',  # starts with xx-xx- (language-region-)
    re.IGNORECASE,
)

# Brand-impersonation keywords in subdomains of hosted platforms — two tiers.
#
# HIGH-RISK (+12): Specific brand names or actions that essentially only appear
# in phishing contexts on free hosting platforms. "ledger.pages.dev" has no
# legitimate reason to exist. These get the full +12 penalty.
#
# MEDIUM-RISK (+6): Generic words that are suspicious in combination with a
# hosted platform but have legitimate uses (a small charity might host a
# "help" page on wix, an org might have a "support" subdomain). Half penalty.
# The +6 + locale-mimic check can still reach +14, which is meaningful.
_PLATFORM_SUBDOMAIN_HIGH_RISK_KEYWORDS = [
    'ledger', 'metamask', 'coinbase', 'binance', 'trezor',
    'wallet', 'login', 'signin', 'verify', 'secure',
]

_PLATFORM_SUBDOMAIN_MEDIUM_RISK_KEYWORDS = [
    'support', 'account', 'start', 'connect', 'help', 'official',
    'update', 'activate', 'confirm', 'recover',
]

_VALID_HOSTNAME_RE = re.compile(r'^[a-zA-Z0-9.\-]+$')
_VALID_DOMAIN_RE   = re.compile(r'^[a-zA-Z0-9\-]+(\.[a-zA-Z0-9\-]+)+$')


def _get_url_weights() -> dict:
    try:
        from app.services.risk_scoring import _load_weights
        return _load_weights().get("url", {})
    except Exception:
        return {}


def _get_url_cap() -> int:
    try:
        from app.services.risk_scoring import _load_weights
        return _load_weights().get("module_caps", {}).get("url", 25)
    except Exception:
        return 25


def _check_hosted_platform_subdomain(hostname: str) -> tuple[int, list[str]]:
    """
    Detects suspicious subdomain patterns on known hosting platforms.

    Scammers frequently use free hosting platforms to create phishing pages
    because: (a) the domain is free, (b) the HTTPS cert is automatic,
    (c) the platform name adds an air of legitimacy, and (d) RDAP returns
    the platform's registration, not the scammer's identity.

    Common patterns detected:
    1. Locale-mimicking prefix (en-us-live.wixstudio.com) — +8
       Looks like an official international subdomain.
    2. Brand keyword in subdomain (ledger-start.pages.dev) — +12
       Implies official brand presence on a free hosting domain.
    3. Both together — +15 (capped, not additive)
    """
    hostname_lower = hostname.lower()
    risk = 0
    flags = []

    matched_platform = None
    subdomain_part   = None

    for platform in HOSTED_PLATFORM_DOMAINS:
        if hostname_lower.endswith("." + platform):
            # Extract the subdomain (everything before ".platform")
            subdomain_part = hostname_lower[: -(len(platform) + 1)]
            matched_platform = platform
            break

    if not matched_platform or not subdomain_part:
        return 0, []

    has_locale_mimic     = bool(_LOCALE_MIMIC_RE.match(subdomain_part))
    has_high_risk_kw     = any(kw in subdomain_part for kw in _PLATFORM_SUBDOMAIN_HIGH_RISK_KEYWORDS)
    has_medium_risk_kw   = (
        not has_high_risk_kw
        and any(kw in subdomain_part for kw in _PLATFORM_SUBDOMAIN_MEDIUM_RISK_KEYWORDS)
    )
    has_brand_keyword    = has_high_risk_kw or has_medium_risk_kw

    if has_locale_mimic and has_high_risk_kw:
        risk = 15
        matched_kw = next(kw for kw in _PLATFORM_SUBDOMAIN_HIGH_RISK_KEYWORDS if kw in subdomain_part)
        flags.append(
            f"Suspicious hosted subdomain: '{subdomain_part}.{matched_platform}' "
            f"mimics an official locale-specific URL and contains brand keyword '{matched_kw}' — "
            f"official brands do not use free hosting platforms"
        )
    elif has_locale_mimic and has_medium_risk_kw:
        risk = 10
        matched_kw = next(kw for kw in _PLATFORM_SUBDOMAIN_MEDIUM_RISK_KEYWORDS if kw in subdomain_part)
        flags.append(
            f"Suspicious hosted subdomain: '{subdomain_part}.{matched_platform}' "
            f"mimics a locale-specific URL with keyword '{matched_kw}' on a free hosting platform"
        )
    elif has_high_risk_kw:
        risk = 12
        matched_kw = next(kw for kw in _PLATFORM_SUBDOMAIN_HIGH_RISK_KEYWORDS if kw in subdomain_part)
        flags.append(
            f"Brand keyword '{matched_kw}' in subdomain of free hosting platform "
            f"'{matched_platform}' — official brands do not host on free subdomain services"
        )
    elif has_medium_risk_kw:
        risk = 6
        matched_kw = next(kw for kw in _PLATFORM_SUBDOMAIN_MEDIUM_RISK_KEYWORDS if kw in subdomain_part)
        flags.append(
            f"Keyword '{matched_kw}' in subdomain of free hosting platform "
            f"'{matched_platform}' — verify this is an official site"
        )
    elif has_locale_mimic:
        risk = 8
        flags.append(
            f"Subdomain '{subdomain_part}' mimics an official locale/language URL pattern "
            f"on free hosting platform '{matched_platform}' — verify this is an official site"
        )

    return risk, flags


def validate_url(url: str) -> dict:
    if not url or not isinstance(url, str):
        return {'valid': False, 'domain': None, 'url': None,
                'error': 'A URL is required'}

    url = url.strip()
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url

    try:
        parsed   = urlparse(url)
        hostname = parsed.hostname or ""

        if not hostname or not _VALID_HOSTNAME_RE.match(hostname):
            return {'valid': False, 'domain': None, 'url': None,
                    'error': f'{hostname or url!r} is not a valid web address. Please enter a URL like https://example.com'}

        if '.' not in hostname:
            return {'valid': False, 'domain': None, 'url': None,
                    'error': f'{hostname!r} does not look like a valid domain. A URL needs at least one dot, e.g. example.com'}

        if not _VALID_DOMAIN_RE.match(hostname):
            return {'valid': False, 'domain': None, 'url': None,
                    'error': f'{hostname!r} is not a valid domain name'}

        domain = parsed.netloc
        w      = _get_url_weights()
        CAP    = _get_url_cap()

        SCORE_IP_ADDRESS   = w.get("ip_address",          20)
        SCORE_SHORTENER    = w.get("url_shortener",        15)
        SCORE_SUSP_TLD     = w.get("suspicious_tld",       18)
        SCORE_KEYWORDS     = w.get("suspicious_keywords",   8)
        SCORE_SUBDOMAINS_4 = w.get("subdomains_4_plus",    12)
        SCORE_SUBDOMAINS_3 = w.get("subdomains_3",          6)
        SCORE_URL_150      = w.get("url_over_150_chars",    8)
        SCORE_URL_100      = w.get("url_over_100_chars",    4)
        SCORE_AT_SYMBOL    = w.get("at_symbol",            20)
        SCORE_HYPHENS_4    = w.get("hyphens_4_plus",        8)
        SCORE_HYPHENS_2    = w.get("hyphens_2_plus",        2)
        SCORE_PORT         = w.get("non_standard_port",    10)

        risk         = 0
        flags        = []
        url_lower    = url.lower()
        domain_lower = domain.lower()

        uses_ip = bool(re.match(r'\d+\.\d+\.\d+\.\d+', hostname))
        if uses_ip:
            risk += SCORE_IP_ADDRESS
            flags.append('URL uses an IP address instead of a domain name — very suspicious')

        uses_shortener = any(s in domain_lower for s in URL_SHORTENERS)
        if uses_shortener:
            risk += SCORE_SHORTENER
            flags.append('URL shortener detected — real destination is hidden')

        suspicious_tld = any(domain_lower.endswith(tld) for tld in SUSPICIOUS_TLDS)
        if suspicious_tld:
            risk += SCORE_SUSP_TLD
            flags.append(f'Suspicious domain extension detected: .{domain_lower.split(".")[-1]}')

        subdomain_count = len(domain_lower.split('.')) - 2
        if subdomain_count >= 4:
            risk += SCORE_SUBDOMAINS_4
            flags.append(f'URL has {subdomain_count} subdomains — extremely unusual')
        elif subdomain_count >= 3:
            risk += SCORE_SUBDOMAINS_3
            flags.append(f'URL has {subdomain_count} subdomains — suspicious')

        url_length = len(url)
        if url_length > 150:
            risk += SCORE_URL_150
            flags.append(f'URL is very long ({url_length} characters)')
        elif url_length > 100:
            risk += SCORE_URL_100
            flags.append(f'URL is long ({url_length} characters)')

        if '@' in domain:
            risk += SCORE_AT_SYMBOL
            flags.append('URL contains @ symbol in domain — common phishing trick')

        hyphen_count = domain_lower.count('-')
        if hyphen_count >= 4:
            risk += SCORE_HYPHENS_4
            flags.append(f'Domain has {hyphen_count} hyphens — suspicious pattern')
        elif hyphen_count >= 2:
            risk += SCORE_HYPHENS_2

        found_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in url_lower]
        if len(found_keywords) >= 4:
            risk += SCORE_KEYWORDS
            flags.append(f'URL contains {len(found_keywords)} suspicious keywords: {", ".join(found_keywords[:5])}')
        elif len(found_keywords) >= 2:
            risk += SCORE_KEYWORDS // 2

        if parsed.port and parsed.port not in (80, 443):
            risk += SCORE_PORT
            flags.append(f'URL uses non-standard port: {parsed.port}')

        # ── Hosted platform subdomain analysis ────────────────────────────────
        platform_risk, platform_flags = _check_hosted_platform_subdomain(hostname)
        if platform_risk > 0:
            risk += platform_risk
            flags.extend(platform_flags)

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
        return {'valid': False, 'domain': None, 'url': None,
                'error': f'Could not parse URL: {exc}'}