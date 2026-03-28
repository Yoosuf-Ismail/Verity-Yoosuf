import ssl
import socket
from datetime import datetime

# Free certificate authorities — not bad alone, but suspicious combined with a new domain
FREE_CERT_ISSUERS = ["let's encrypt", "zerossl", "buypass"]

def check_ssl(domain: str) -> dict:
    try:
        # Clean the domain
        clean_domain = domain.split(':')[0]

        # Connect to the website and grab its SSL certificate
        context = ssl.create_default_context()
        with socket.create_connection((clean_domain, 443), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=clean_domain) as ssock:
                cert = ssock.getpeercert()

        # Extract certificate dates
        issued_str = cert.get('notBefore', '')
        expiry_str = cert.get('notAfter',  '')

        issued = datetime.strptime(issued_str, '%b %d %H:%M:%S %Y %Z')
        expiry = datetime.strptime(expiry_str, '%b %d %H:%M:%S %Y %Z')

        cert_age_days     = (datetime.utcnow() - issued).days
        days_until_expiry = (expiry - datetime.utcnow()).days

        # Extract issuer name
        issuer_dict = dict(x[0] for x in cert.get('issuer', []))
        issuer_org  = issuer_dict.get('organizationName', 'Unknown').lower()
        issuer_name = issuer_dict.get('organizationName', 'Unknown')

        # Extract what domain the certificate was issued for
        subject_dict = dict(x[0] for x in cert.get('subject', []))
        cert_domain  = subject_dict.get('commonName', '')

        # Check Subject Alternative Names
        san_list = []
        for ext in cert.get('subjectAltName', []):
            if ext[0] == 'DNS':
                san_list.append(ext[1].lower())

        # Check if the scanned domain is covered by the certificate
        domain_in_cert = (
            clean_domain.lower() in san_list or
            cert_domain.lower() == clean_domain.lower() or
            cert_domain.lower() == '*.' + '.'.join(clean_domain.lower().split('.')[1:])
        )

        # Assign risk scores
        risk  = 0
        flags = []

        if cert_age_days < 30:
            risk += 20
            flags.append(f'SSL certificate is only {cert_age_days} days old — very new')
        elif cert_age_days < 90:
            risk += 10
            flags.append(f'SSL certificate is {cert_age_days} days old — relatively new')

        if days_until_expiry < 14:
            risk += 10
            flags.append(f'SSL certificate expires in {days_until_expiry} days')

        if any(free in issuer_org for free in FREE_CERT_ISSUERS):
            risk += 5
            flags.append(f'Free SSL certificate from: {issuer_name}')

        if not domain_in_cert:
            risk += 20
            flags.append(f'Certificate domain ({cert_domain}) does not match scanned domain ({clean_domain})')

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