import ssl
import socket
from datetime import datetime

def check_ssl(domain: str) -> dict:
    try:
        # Remove port if present
        domain = domain.split(':')[0]
        
        context = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()

        issued_str = cert.get('notBefore', '')
        expiry_str = cert.get('notAfter', '')
        issued = datetime.strptime(issued_str, '%b %d %H:%M:%S %Y %Z')
        expiry = datetime.strptime(expiry_str, '%b %d %H:%M:%S %Y %Z')
        age_days = (datetime.utcnow() - issued).days

        risk = 0
        flags = []
        if age_days < 30:
            risk = 25
            flags.append('SSL certificate less than 30 days old')
        elif age_days < 90:
            risk = 10
            flags.append('SSL certificate less than 90 days old')

        issuer = dict(x[0] for x in cert.get('issuer', []))

        return {
            'has_ssl': True,
            'age_days': age_days,
            'expiry': expiry_str,
            'issuer': issuer.get('organizationName', 'Unknown'),
            'risk_contribution': risk,
            'flags': flags
        }
    except ssl.SSLError:
        return {'has_ssl': False, 'age_days': None, 'risk_contribution': 20, 'flags': ['No valid SSL certificate']}
    except Exception as e:
        return {'has_ssl': None, 'age_days': None, 'risk_contribution': 0, 'flags': [], 'error': str(e)}