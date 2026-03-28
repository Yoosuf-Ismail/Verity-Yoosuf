import re
from urllib.parse import urlparse

# URL shorteners hide the real destination — suspicious in charity context
URL_SHORTENERS = [
    'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly',
    'short.link', 'buff.ly', 'rebrand.ly', 'tiny.cc', 'is.gd',
    'cutt.ly', 'shorturl.at', 'tiny.one', 'rb.gy'
]

# Suspicious free/cheap TLDs commonly used for scam sites
SUSPICIOUS_TLDS = [
    '.xyz', '.tk', '.ml', '.ga', '.cf', '.gq',
    '.top', '.work', '.click', '.loan', '.win',
    '.download', '.racing', '.review', '.science',
    '.party', '.date', '.trade', '.accountant'
]

# Keywords scammers put in URLs to seem legitimate or urgent
SUSPICIOUS_URL_KEYWORDS = [
    'secure', 'login', 'verify', 'account', 'update', 'confirm',
    'donate', 'charity', 'help', 'urgent', 'emergency', 'free',
    'winner', 'prize', 'claim', 'bitcoin', 'crypto', 'wallet',
    'paypal', 'bank', 'transfer', 'fund', 'relief'
]

def analyze_url(url: str) -> dict:
    risk  = 0
    flags = []

    try:
        parsed   = urlparse(url)
        domain   = parsed.netloc.lower()
        full_url = url.lower()

        # ── Check 1: Is the domain an IP address? ──
        # Real charities NEVER use raw IP addresses
        ip_pattern = r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b'
        if re.search(ip_pattern, domain):
            risk += 20
            flags.append('URL uses an IP address instead of a domain name — very suspicious')

        # ── Check 2: Is it a URL shortener? ──
        # Legitimate charities don't hide their URL behind shorteners
        if any(shortener in domain for shortener in URL_SHORTENERS):
            risk += 15
            flags.append('URL uses a shortener service — real destination is hidden')

        # ── Check 3: Suspicious TLD? ──
        if any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS):
            risk += 10
            flags.append('URL uses a suspicious top-level domain')

        # ── Check 4: How many subdomains? ──
        # Normal: example.com or www.example.com
        # Scam:   verify.secure.donate.example.xyz
        domain_parts   = domain.split('.')
        num_subdomains = len(domain_parts) - 2

        if num_subdomains >= 4:
            risk += 15
            flags.append(f'URL has {num_subdomains} subdomains — extremely unusual')
        elif num_subdomains >= 3:
            risk += 8
            flags.append(f'URL has {num_subdomains} subdomains — suspicious')

        # ── Check 5: How long is the URL? ──
        url_length = len(url)
        if url_length > 150:
            risk += 10
            flags.append(f'URL is very long ({url_length} characters) — unusual for legitimate sites')
        elif url_length > 100:
            risk += 5
            flags.append(f'URL is long ({url_length} characters)')

        # ── Check 6: @ symbol in domain? ──
        # e.g., http://real-bank.com@evil.com — looks safe, goes to evil
        if '@' in domain:
            risk += 20
            flags.append('URL contains @ symbol in domain — common phishing trick')

        # ── Check 7: Too many hyphens? ──
        # e.g., secure-donate-help-now-click-here.com
        hyphen_count = domain.count('-')
        if hyphen_count >= 4:
            risk += 10
            flags.append(f'Domain has {hyphen_count} hyphens — suspicious pattern')
        elif hyphen_count >= 2:
            risk += 3

        # ── Check 8: Suspicious keywords in URL ──
        keywords_found = [kw for kw in SUSPICIOUS_URL_KEYWORDS if kw in full_url]
        if len(keywords_found) >= 4:
            risk += 8
            flags.append(f'URL contains {len(keywords_found)} suspicious keywords: {", ".join(keywords_found[:5])}')
        elif len(keywords_found) >= 2:
            risk += 4

        # ── Check 9: Non-standard port? ──
        # Real sites use port 443. Odd ports = suspicious.
        if parsed.port and parsed.port not in (80, 443):
            risk += 10
            flags.append(f'URL uses non-standard port: {parsed.port}')

        risk = min(20, risk)

        return {
            'url_length': len(url),
            'subdomain_count': max(0, num_subdomains),
            'hyphen_count': hyphen_count,
            'uses_ip': bool(re.search(ip_pattern, domain)),
            'uses_shortener': any(s in domain for s in URL_SHORTENERS),
            'suspicious_tld': any(domain.endswith(t) for t in SUSPICIOUS_TLDS),
            'suspicious_keywords': keywords_found,
            'risk_contribution': risk,
            'flags': flags
        }

    except Exception as e:
        return {
            'risk_contribution': 0,
            'flags': [],
            'error': str(e)
        }