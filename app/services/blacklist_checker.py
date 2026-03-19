import requests
import os

# Your Google Safe Browsing API key — add this to your .env file:
# GOOGLE_SAFE_BROWSING_KEY=your_key_here
GOOGLE_API_KEY = os.getenv('GOOGLE_SAFE_BROWSING_KEY', '')
GOOGLE_SB_URL  = 'https://safebrowsing.googleapis.com/v4/threatMatches:find'

# Your VirusTotal API key (optional) — add to .env file:
# VIRUSTOTAL_API_KEY=your_key_here
VIRUSTOTAL_API_KEY = os.getenv('VIRUSTOTAL_API_KEY', '')
VIRUSTOTAL_URL     = 'https://www.virustotal.com/api/v3/urls'

def check_blacklists(url: str) -> dict:
    flags           = []
    risk            = 0
    sources_checked = []
    sources_flagged = []

    # ── Check 1: Google Safe Browsing ──
    if GOOGLE_API_KEY:
        google_result = _check_google_safe_browsing(url)
        sources_checked.append('Google Safe Browsing')

        if google_result.get('flagged'):
            risk = 60
            threat_type = google_result.get('threat_type', 'dangerous content')
            flags.append(f'FLAGGED by Google Safe Browsing: {threat_type}')
            sources_flagged.append('Google Safe Browsing')
    else:
        flags.append('Google Safe Browsing check skipped — add GOOGLE_SAFE_BROWSING_KEY to .env')

    # ── Check 2: VirusTotal (optional) ──
    if VIRUSTOTAL_API_KEY and risk < 60:
        vt_result = _check_virustotal(url)
        sources_checked.append('VirusTotal')

        if vt_result.get('flagged'):
            malicious = vt_result.get('malicious_count', 0)
            risk      = min(60, risk + (malicious * 5))
            flags.append(f'Flagged by {malicious} security engines on VirusTotal')
            sources_flagged.append('VirusTotal')

    return {
        'risk_contribution': risk,
        'flags': flags,
        'sources_checked': sources_checked,
        'sources_flagged': sources_flagged,
        'is_blacklisted': len(sources_flagged) > 0
    }


def _check_google_safe_browsing(url: str) -> dict:
    try:
        payload = {
            "client": {
                "clientId": "verity-scanner",
                "clientVersion": "1.0"
            },
            "threatInfo": {
                "threatTypes": [
                    "MALWARE",
                    "SOCIAL_ENGINEERING",
                    "UNWANTED_SOFTWARE",
                    "POTENTIALLY_HARMFUL_APPLICATION"
                ],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}]
            }
        }

        response = requests.post(
            f'{GOOGLE_SB_URL}?key={GOOGLE_API_KEY}',
            json=payload,
            timeout=10
        )

        data = response.json()

        if 'matches' in data and data['matches']:
            threat_type = data['matches'][0].get('threatType', 'Unknown threat')
            return {'flagged': True, 'threat_type': threat_type}

        return {'flagged': False}

    except Exception as e:
        return {'flagged': False, 'error': str(e)}


def _check_virustotal(url: str) -> dict:
    try:
        import base64

        url_id  = base64.urlsafe_b64encode(url.encode()).decode().strip('=')
        headers = {'x-apikey': VIRUSTOTAL_API_KEY}

        response = requests.get(
            f'{VIRUSTOTAL_URL}/{url_id}',
            headers=headers,
            timeout=15
        )

        if response.status_code != 200:
            return {'flagged': False}

        data             = response.json()
        stats            = data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
        malicious_count  = stats.get('malicious', 0)
        suspicious_count = stats.get('suspicious', 0)
        total_flags      = malicious_count + suspicious_count

        return {
            'flagged': total_flags >= 3,
            'malicious_count': malicious_count,
            'suspicious_count': suspicious_count
        }

    except Exception as e:
        return {'flagged': False, 'error': str(e)}