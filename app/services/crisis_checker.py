from datetime import datetime, timezone

CRISIS_KEYWORDS = {
    'gaza':        {'keywords': ['gaza', 'palestine', 'palestinian'], 'start': '2023-10-07'},
    'ukraine':     {'keywords': ['ukraine', 'ukrainian', 'kyiv'],     'start': '2022-02-24'},
    'turkey':      {'keywords': ['turkey', 'turkish', 'earthquake'],  'start': '2023-02-06'},
    'morocco':     {'keywords': ['morocco', 'marrakech', 'atlas'],    'start': '2023-09-08'},
    'libya':       {'keywords': ['libya', 'derna', 'flood'],          'start': '2023-09-10'},
    'sudan':       {'keywords': ['sudan', 'khartoum', 'darfur'],      'start': '2023-04-15'},
    'afghanistan': {'keywords': ['afghanistan', 'kabul', 'afghan'],   'start': '2021-08-15'},
    'haiti':       {'keywords': ['haiti', 'haitian'],                 'start': '2021-08-14'},
    'indonesia':   {'keywords': ['indonesia', 'cianjur', 'java'],     'start': '2022-11-21'},
}

def check_crisis_timeline(domain: str, registered_date: str = None) -> dict:
    domain_lower = domain.lower()
    matched_crisis = None
    matched_data = None

    for key, data in CRISIS_KEYWORDS.items():
        for keyword in data['keywords']:
            if keyword in domain_lower:
                matched_crisis = key
                matched_data = data
                break
        if matched_crisis:
            break

    if not matched_crisis:
        return {
            'matched_crisis': None,
            'risk_contribution': 0,
            'flags': [],
            'note': 'No crisis keywords detected in domain name'
        }

    crisis_name = matched_crisis.replace('-', ' ').title()
    crisis_start_str = matched_data['start']

    if not registered_date:
        return {
            'matched_crisis': crisis_name,
            'crisis_start': crisis_start_str,
            'risk_contribution': 15,
            'flags': [f'Domain references {crisis_name} but registration date could not be verified'],
            'note': f'Domain references {crisis_name}'
        }

    try:
        crisis_start = datetime.strptime(crisis_start_str, '%Y-%m-%d').replace(tzinfo=timezone.utc)
        domain_date = datetime.strptime(registered_date, '%Y-%m-%d').replace(tzinfo=timezone.utc)
        days_after = (domain_date - crisis_start).days

        if days_after > 0:
            return {
                'matched_crisis': crisis_name,
                'crisis_start': crisis_start_str,
                'days_after_crisis': days_after,
                'risk_contribution': 20,
                'flags': [f'Domain registered {days_after} days AFTER {crisis_name} crisis began — major red flag'],
                'note': f'Domain appeared {days_after} days after {crisis_name} started'
            }
        else:
            return {
                'matched_crisis': crisis_name,
                'crisis_start': crisis_start_str,
                'days_after_crisis': days_after,
                'risk_contribution': 0,
                'flags': [],
                'note': f'Domain predates {crisis_name} crisis — timing is fine'
            }
    except Exception:
        return {
            'matched_crisis': crisis_name,
            'risk_contribution': 10,
            'flags': [f'Domain references {crisis_name}'],
            'note': f'Domain references {crisis_name}'
        }
