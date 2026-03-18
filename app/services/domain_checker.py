import requests
from datetime import datetime

def check_domain(domain: str) -> dict:
    try:
        clean_domain = domain.replace('www.', '').split(':')[0]
        url = f'https://rdap.org/domain/{clean_domain}'
        response = requests.get(url, timeout=10)
        data = response.json()

        registered_str = None
        for event in data.get('events', []):
            if event.get('eventAction') == 'registration':
                registered_str = event.get('eventDate', '')[:10]
                break

        if not registered_str:
            return {'domain_age_days': None, 'risk_contribution': 5, 'flags': ['Could not determine domain age']}

        registered = datetime.strptime(registered_str, '%Y-%m-%d')
        age_days = (datetime.utcnow() - registered).days

        risk = 0
        flags = []
        if age_days < 30:
            risk = 25
            flags.append(f'Domain registered only {age_days} days ago')
        elif age_days < 90:
            risk = 15
            flags.append('Domain registered less than 90 days ago')

        return {
            'domain_age_days': age_days,
            'registered_date': registered_str,
            'risk_contribution': risk,
            'flags': flags
        }
    except Exception as e:
        return {'domain_age_days': None, 'risk_contribution': 0, 'flags': [], 'error': str(e)}