import requests
from bs4 import BeautifulSoup

HEADERS = {'User-Agent': 'Mozilla/5.0 (compatible; VerityBot/1.0)'}

def scrape_webpage(url: str) -> dict:
    try:
        response = requests.get(url, headers=HEADERS, timeout=10)
        response.raise_for_status()
        soup = BeautifulSoup(response.text, 'html.parser')

        title = soup.title.string.strip() if soup.title else ''
        for tag in soup(['script', 'style', 'nav', 'footer']):
            tag.decompose()
        text = ' '.join(soup.get_text().split())
        links = [a.get('href', '') for a in soup.find_all('a', href=True)]

        return {'success': True, 'title': title, 'text': text, 'links': links, 'error': None}
    except requests.exceptions.Timeout:
        return {'success': False, 'title': '', 'text': '', 'links': [], 'error': 'Request timed out'}
    except Exception as e:
        return {'success': False, 'title': '', 'text': '', 'links': [], 'error': str(e)}