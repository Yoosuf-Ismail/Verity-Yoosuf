import requests
from datetime import datetime

SUSPICIOUS_REGISTRARS = [
    'namecheap', 'godaddy', 'publicdomainregistry',
    'namebright', 'registrar.eu', 'hosted-domains',
    'enom', 'name.com', 'dynadot'
]

def check_domain(domain: str) -> dict:
    try:
        clean_domain = domain.replace('www.', '').split(':')[0]

        url = f'https://rdap.org/domain/{clean_domain}'
        response = requests.get(url, timeout=10)

        if response.status_code != 200:
            return {
                'domain_age_days': None,
                'risk_contribution': 0,
                'flags': ['Could not verify domain registration'],
                'registrar': 'Unknown'
            }

        data = response.json()

        registered_str = None
        expiry_str = None

        for event in data.get('events', []):
            action = event.get('eventAction', '')
            date   = event.get('eventDate', '')[:10]
            if action == 'registration':
                registered_str = date
            elif action in ('expiration', 'expiry'):
                expiry_str = date

        registrar = 'Unknown'
        for entity in data.get('entities', []):
            roles = entity.get('roles', [])
            if 'registrar' in roles:
                vcard = entity.get('vcardArray', [])
                if len(vcard) > 1:
                    for field in vcard[1]:
                        if field[0] == 'fn':
                            registrar = field[3]
                            break

        if not registered_str:
            return {
                'domain_age_days': None,
                'registrar': registrar,
                'risk_contribution': 0,
                'flags': ['Could not determine domain age']
            }

        registered = datetime.strptime(registered_str, '%Y-%m-%d')
        age_days   = (datetime.utcnow() - registered).days

        days_until_expiry = None
        if expiry_str:
            expiry = datetime.strptime(expiry_str, '%Y-%m-%d')
            days_until_expiry = (expiry - datetime.utcnow()).days

        risk  = 0
        flags = []

        if age_days < 30:
            risk = 30
            flags.append(f'Domain registered only {age_days} days ago — very suspicious')
        elif age_days < 90:
            risk = 20
            flags.append(f'Domain registered {age_days} days ago — relatively new')
        elif age_days < 180:
            risk = 10
            flags.append(f'Domain registered {age_days} days ago — under 6 months old')

        if days_until_expiry is not None and days_until_expiry < 90:
            risk += 10
            flags.append(f'Domain expires in {days_until_expiry} days — very soon')

        if any(sus in registrar.lower() for sus in SUSPICIOUS_REGISTRARS):
            risk += 5
            flags.append(f'Registered with low-cost registrar: {registrar}')

        risk = min(30, risk)

        return {
            'domain_age_days': age_days,
            'registered_date': registered_str,
            'expiry_date': expiry_str,
            'days_until_expiry': days_until_expiry,
            'registrar': registrar,
            'risk_contribution': risk,
            'flags': flags
        }

    except Exception as e:
        return {
            'domain_age_days': None,
            'registrar': 'Unknown',
            'risk_contribution': 0,
            'flags': [],
            'error': str(e)
        }