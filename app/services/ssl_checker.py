import ssl
import socket
from datetime import datetime

# Free certificate authorities — suspicious when combined with new domain
FREE_CERT_ISSUERS = ["let's encrypt", "zerossl", "buypass"]

# Trusted big issuers — never penalise these for cert age
TRUSTED_ISSUERS = [
    "google", "trust services", "amazon", "digicert", "digicert inc",
    "comodo", "sectigo", "globalsign", "entrust", "verisign",
    "thawte", "geotrust", "cloudflare", "microsoft", "ssl corporation",
    "letsencrypt", "identrust"
]

def check_ssl(domain: str) -> dict:
    try:
        clean_domain = domain.split(':')[0]

        context = ssl.create_default_context()
        with socket.create_connection((clean_domain, 443), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=clean_domain) as ssock:
                cert = ssock.getpeercert()

        issued_str = cert.get('notBefore', '')
        expiry_str = cert.get('notAfter',  '')

        issued = datetime.strptime(issued_str, '%b %d %H:%M:%S %Y %Z')
        expiry = datetime.strptime(expiry_str, '%b %d %H:%M:%S %Y %Z')

        cert_age_days     = (datetime.utcnow() - issued).days
        days_until_expiry = (expiry - datetime.utcnow()).days

        issuer_dict = dict(x[0] for x in cert.get('issuer', []))
        issuer_org  = issuer_dict.get('organizationName', 'Unknown').lower()
        issuer_name = issuer_dict.get('organizationName', 'Unknown')

        subject_dict = dict(x[0] for x in cert.get('subject', []))
        cert_domain  = subject_dict.get('commonName', '')

        san_list = []
        for ext in cert.get('subjectAltName', []):
            if ext[0] == 'DNS':
                san_list.append(ext[1].lower())

        domain_in_cert = (
            clean_domain.lower() in san_list or
            cert_domain.lower() == clean_domain.lower() or
            cert_domain.lower() == '*.' + '.'.join(clean_domain.lower().split('.')[1:])
        )

        risk  = 0
        flags = []

        is_trusted_issuer = any(t in issuer_org for t in TRUSTED_ISSUERS)
        is_free_issuer    = any(f in issuer_org for f in FREE_CERT_ISSUERS)

        if not is_trusted_issuer:
            if cert_age_days < 30:
                risk += 20
                flags.append(f'SSL certificate is only {cert_age_days} days old — very new')
            elif cert_age_days < 90:
                risk += 10
                flags.append(f'SSL certificate is {cert_age_days} days old — relatively new')

        if days_until_expiry < 14:
            risk += 10
            flags.append(f'SSL certificate expires in {days_until_expiry} days')

        if is_free_issuer:
            risk += 5
            flags.append(f'Free SSL certificate from: {issuer_name}')

        if not domain_in_cert:
            risk += 20
            flags.append(
                f'Certificate domain ({cert_domain}) does not match '
                f'scanned domain ({clean_domain})'
            )

        risk = min(25, risk)

        return {
            'has_ssl': True,
            'cert_age_days': cert_age_days,
            'days_until_expiry': days_until_expiry,
            'expiry_date': expiry_str,
            'issuer': issuer_name,
            'cert_domain': cert_domain,
            'domain_matches_cert': domain_in_cert,
            'risk_contribution': risk,
            'flags': flags
        }

    except ssl.SSLError as e:
        return {
            'has_ssl': False,
            'risk_contribution': 25,
            'flags': ['No valid SSL certificate — connection is insecure'],
            'error': str(e)
        }
    except socket.timeout:
        return {
            'has_ssl': None,
            'risk_contribution': 5,
            'flags': ['SSL check timed out — could not verify certificate'],
        }
    except Exception as e:
        return {
            'has_ssl': None,
            'risk_contribution': 0,
            'flags': [],
            'error': str(e)
        }