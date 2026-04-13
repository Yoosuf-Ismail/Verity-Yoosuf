from datetime import datetime, timezone

_crisis_cache = None


def _get_crisis_data() -> list:
    # Loads crisis events from Firestore with simple in-memory cache.
    global _crisis_cache
    if _crisis_cache is not None:
        return _crisis_cache
    try:
        from .database_service import get_all_crisis_events
        events = get_all_crisis_events()
        if events:
            _crisis_cache = events
            return _crisis_cache
    except Exception as e:
        print(f"[DEBUG] crisis_checker could not load from Firestore: {e}")
    return []


def invalidate_crisis_cache():
    # Call this if crisis events are updated at runtime.
    global _crisis_cache
    _crisis_cache = None


def check_crisis_timeline(domain: str, registered_date: str = None) -> dict:
    domain_lower   = domain.lower()
    crisis_events  = _get_crisis_data()
    matched_crisis = None
    matched_event  = None

    for event in crisis_events:
        keywords_raw = event.get('keywords', '')
        keywords = [k.strip().lower() for k in keywords_raw.split(',') if k.strip()]
        for keyword in keywords:
            if keyword in domain_lower:
                matched_crisis = event.get('id')
                matched_event  = event
                break
        if matched_crisis:
            break

    if not matched_crisis or not matched_event:
        return {
            'matched_crisis':    None,
            'matched_crisis_id': None,
            'risk_contribution': 0,
            'flags':             [],
            'note':              'No crisis keywords detected in domain name'
        }

    crisis_name      = matched_event.get('title', matched_crisis)
    crisis_start_str = matched_event.get('start_date', '')

    if not registered_date:
        return {
            'matched_crisis':    crisis_name,
            'matched_crisis_id': matched_crisis,
            'crisis_start':      crisis_start_str,
            'risk_contribution': 15,
            'flags': [
                f'Domain references {crisis_name} but '
                f'registration date could not be verified'
            ],
            'note': f'Domain references {crisis_name}'
        }

    try:
        crisis_start = datetime.strptime(
            crisis_start_str, '%Y-%m-%d'
        ).replace(tzinfo=timezone.utc)

        domain_date = datetime.strptime(
            registered_date, '%Y-%m-%d'
        ).replace(tzinfo=timezone.utc)

        days_after = (domain_date - crisis_start).days

        if days_after > 0:
            return {
                'matched_crisis':    crisis_name,
                'matched_crisis_id': matched_crisis,
                'crisis_start':      crisis_start_str,
                'days_after_crisis': days_after,
                'risk_contribution': 20,
                'flags': [
                    f'Domain registered {days_after} days AFTER '
                    f'{crisis_name} began — major red flag'
                ],
                'note': f'Domain appeared {days_after} days after {crisis_name} started'
            }
        else:
            return {
                'matched_crisis':    crisis_name,
                'matched_crisis_id': matched_crisis,
                'crisis_start':      crisis_start_str,
                'days_after_crisis': days_after,
                'risk_contribution': 0,
                'flags':             [],
                'note':              f'Domain predates {crisis_name} — timing is fine'
            }

    except Exception:
        return {
            'matched_crisis':    crisis_name,
            'matched_crisis_id': matched_crisis,
            'risk_contribution': 10,
            'flags':             [f'Domain references {crisis_name}'],
            'note':              f'Domain references {crisis_name}'
        }