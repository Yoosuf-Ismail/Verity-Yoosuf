from rapidfuzz import fuzz

TRUSTED_CHARITIES = [
    'unicef.org', 'icrc.org', 'ifrc.org', 'msf.org',
    'oxfam.org', 'savethechildren.org', 'wfp.org',
    'rescue.org', 'mercycorps.org', 'unrwa.org',
    'islamic-relief.org', 'pcrf.net', 'palestinercs.org',
    'mecaforpeace.org', 'irusa.org', 'worldvision.org',
    'redcross.org.uk', 'redcross.org', 'dec.org.uk',
    'unhcr.org', 'actionaid.org', 'care.org',
    'directrelief.org', 'internationalmedicalcorps.org',
    'globalgiving.org', 'concern.net', 'nrc.no',
    'humanappeal.org.uk', 'map.org.uk', 'anera.org',
    'actionagainsthunger.org'
]

def check_domain_similarity(domain: str) -> dict:
    domain_clean = domain.replace('www.', '').lower().split('.')[0]
    best_score = 0
    best_match = None

    for trusted in TRUSTED_CHARITIES:
        trusted_clean = trusted.split('.')[0].lower()
        score = max(
            fuzz.ratio(domain_clean, trusted_clean),
            fuzz.partial_ratio(domain_clean, trusted_clean),
            fuzz.token_sort_ratio(domain_clean, trusted_clean)
        )
        if score > best_score:
            best_score = score
            best_match = trusted

    if best_score >= 95:
        return {
            'similarity_percent': best_score,
            'best_match': best_match,
            'risk_contribution': 0,
            'flags': [],
            'note': f'Matches legitimate charity {best_match}'
        }
    elif best_score >= 75:
        return {
            'similarity_percent': best_score,
            'best_match': best_match,
            'risk_contribution': 20,
            'flags': [f'Domain is {best_score}% similar to {best_match} — possible impersonation'],
            'note': f'{best_score}% similar to {best_match}'
        }
    elif best_score >= 55:
        return {
            'similarity_percent': best_score,
            'best_match': best_match,
            'risk_contribution': 10,
            'flags': [f'Domain name resembles {best_match}'],
            'note': f'{best_score}% similarity with {best_match}'
        }
    else:
        return {
            'similarity_percent': best_score,
            'best_match': best_match,
            'risk_contribution': 0,
            'flags': [],
            'note': 'No significant similarity to known charities'
        }