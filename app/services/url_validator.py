# app/services/url_validator.py — URL VALIDATOR
# Checks URL format AND detects suspicious URL patterns

from urllib.parse import urlparse

# TLDs commonly used by scammers (cheap/anonymous domains)
SUSPICIOUS_TLDS = [
    '.cyou', '.xyz', '.top', '.click', '.loan', '.win', '.gq',
    '.ml', '.cf', '.ga', '.tk', '.buzz', '.monster', '.cfd',
    '.sbs', '.beauty', '.hair', '.makeup', '.skin'
]

# Keywords in URLs that suggest impersonation or scams
SUSPICIOUS_KEYWORDS = [
    'urgent', 'emergency', 'donate-now', 'relief-fund', 'crisis-fund',
    'help-now', 'notice', 'verify', 'secure', 'update', 'confirm',
    'suspended', 'blocked', 'alert'
]

# Known URL shorteners (hide real destination)
URL_SHORTENERS = [
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly',
    'short.link', 'rb.gy', 'cutt.ly'
]

def validate_url(url: str) -> dict:
    if not url or not isinstance(url, str):
        return {'valid': False, 'domain': None, 'url': None,
                'error': 'URL must be a non-empty string'}

    url = url.strip()
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url

    try:
        parsed = urlparse(url)
        domain = parsed.netloc
        if not domain:
            return {'valid': False, 'domain': None, 'url': None,
                    'error': 'Could not extract domain'}

        # --- Risk analysis of the URL itself ---
        risk = 0
        flags = []
        url_lower = url.lower()
        domain_lower = domain.lower()

        # Check for suspicious TLD
        suspicious_tld = any(domain_lower.endswith(tld) for tld in SUSPICIOUS_TLDS)
        if suspicious_tld:
            risk += 20
            flags.append(f'Suspicious domain extension detected: {domain.split(".")[-1]}')

        # Check for suspicious keywords in the URL
        found_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in url_lower]
        if found_keywords:
            risk += 10
            flags.append(f'Suspicious keywords in URL: {", ".join(found_keywords)}')

        # Check for URL shortener
        uses_shortener = any(s in domain_lower for s in URL_SHORTENERS)
        if uses_shortener:
            risk += 15
            flags.append('URL shortener detected — real destination is hidden')

        # Check for IP address instead of domain name
        import re
        uses_ip = bool(re.match(r'\d+\.\d+\.\d+\.\d+', domain))
        if uses_ip:
            risk += 20
            flags.append('URL uses an IP address instead of a domain name')

        # Count hyphens (scammers use: evri-delivery-notice-urgent.com)
        hyphen_count = domain_lower.count('-')
        if hyphen_count >= 3:
            risk += 10
            flags.append(f'Unusual number of hyphens in domain ({hyphen_count})')

        # Count subdomains
        subdomain_count = len(domain_lower.split('.')) - 2
        if subdomain_count >= 2:
            risk += 10
            flags.append(f'Multiple subdomains detected ({subdomain_count})')

        return {
            'valid': True,
            'domain': domain,
            'url': url,
            'error': None,
            'risk_contribution': min(risk, 30),
            'flags': flags,
            'suspicious_tld': suspicious_tld,
            'uses_shortener': uses_shortener,
            'uses_ip': uses_ip,
            'hyphen_count': hyphen_count,
            'subdomain_count': subdomain_count,
            'suspicious_keywords': found_keywords,
            'url_length': len(url)
        }

    except Exception as e:
        return {'valid': False, 'domain': None, 'url': None, 'error': str(e)}