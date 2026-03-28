import requests
import urllib3
from bs4 import BeautifulSoup

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

HEADERS = {
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8',
    'Accept-Language': 'en-US,en;q=0.5',
    'Connection': 'keep-alive',
}

def scrape_webpage(url: str) -> dict:
    try:
        response = requests.get(
            url,
            headers=HEADERS,
            timeout=15,
            allow_redirects=True,
            verify=False
        )
        response.raise_for_status()
        soup = BeautifulSoup(response.text, 'html.parser')

        title = soup.title.string.strip() if soup.title else ''
        for tag in soup(['script', 'style', 'nav', 'footer', 'header']):
            tag.decompose()
        text = ' '.join(soup.get_text().split())
        links = [a.get('href', '') for a in soup.find_all('a', href=True)]

        return {'success': True, 'title': title, 'text': text, 'links': links, 'error': None}
    except requests.exceptions.Timeout:
        return {'success': False, 'title': '', 'text': '', 'links': [], 'error': 'Request timed out'}
    except requests.exceptions.SSLError:
        return {'success': False, 'title': '', 'text': '', 'links': [], 'error': 'SSL error'}
    except requests.exceptions.ConnectionError:
        return {'success': False, 'title': '', 'text': '', 'links': [], 'error': 'Could not connect to website'}
    except Exception as e:
        return {'success': False, 'title': '', 'text': '', 'links': [], 'error': str(e)}