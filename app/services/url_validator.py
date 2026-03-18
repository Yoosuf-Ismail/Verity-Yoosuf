from urllib.parse import urlparse

def validate_url(url: str) -> dict:
    if not url or not isinstance(url, str):
        return {'valid': False, 'domain': None, 'url': None, 'error': 'URL must be a non-empty string'}
    
    url = url.strip()
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url
    
    try:
        parsed = urlparse(url)
        domain = parsed.netloc
        if not domain:
            return {'valid': False, 'domain': None, 'url': None, 'error': 'Could not extract domain'}
        return {'valid': True, 'domain': domain, 'url': url, 'error': None}
    except Exception as e:
        return {'valid': False, 'domain': None, 'url': None, 'error': str(e)}