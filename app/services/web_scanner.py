import os

import requests
import urllib3
from bs4 import BeautifulSoup

from app.utils.logger import get_logger

logger = get_logger(__name__)

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

ENABLE_JS_RENDERING = os.getenv("ENABLE_JS_RENDERING", "false").lower() == "true"

JS_UPGRADE_THRESHOLD = 200
BASIC_TIMEOUT = 10          # Reduced from 20 — keeps total scan within 20s NFR
BASIC_RETRIES = 2

USER_AGENTS = [
    (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/122.0.0.0 Safari/537.36"
    ),
    (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:124.0) "
        "Gecko/20100101 Firefox/124.0"
    ),
]

BASE_HEADERS = {
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Connection": "keep-alive",
    "Upgrade-Insecure-Requests": "1",
}


def _parse_html(html: str, url: str) -> dict:
    """
    Extracts title, clean text, and links from raw HTML.

    Args:
        html: Raw HTML string.
        url:  Source URL (used for logging).

    Returns:
        dict with title, text, links.
    """
    soup = BeautifulSoup(html, "html.parser")
    title = soup.title.string.strip() if soup.title and soup.title.string else ""

    for tag in soup(["script", "style", "nav", "footer", "header", "noscript"]):
        tag.decompose()

    text = " ".join(soup.get_text().split())
    links = [a.get("href", "") for a in soup.find_all("a", href=True)]

    return {"title": title, "text": text, "links": links}


def _scrape_basic(url: str) -> dict:
    """
    Basic scrape with lightweight retry/fallback behavior.

    Tries twice with slightly different browser-like headers.
    Retries once for common temporary/blocking HTTP statuses.
    """
    session = requests.Session()
    last_error = "Scraping failed"

    for attempt in range(BASIC_RETRIES):
        headers = {
            **BASE_HEADERS,
            "User-Agent": USER_AGENTS[attempt % len(USER_AGENTS)],
            "Referer": "https://www.google.com/",
        }

        try:
            response = session.get(
                url,
                headers=headers,
                timeout=BASIC_TIMEOUT,
                allow_redirects=True,
                verify=False,
            )
            response.raise_for_status()
            parsed = _parse_html(response.text, url)

            return {
                "success": True,
                "title": parsed["title"],
                "text": parsed["text"],
                "links": parsed["links"],
                "error": None,
                "method": "basic",
            }

        except requests.exceptions.Timeout:
            last_error = "Request timed out"

        except requests.exceptions.SSLError:
            last_error = "SSL error — site has certificate issues"

        except requests.exceptions.ConnectionError:
            last_error = "Could not connect to website"

        except requests.exceptions.HTTPError as exc:
            status = exc.response.status_code if exc.response is not None else "unknown"
            last_error = f"HTTP {status}"

            # Retry only for temporary/blocking style errors
            if status not in (403, 429, 500, 502, 503, 504):
                break

        except Exception as exc:
            last_error = str(exc)
            break

    return {
        "success": False,
        "title": "",
        "text": "",
        "links": [],
        "error": last_error,
        "method": "basic",
    }


def _scrape_with_js(url: str) -> dict:
    try:
        from requests_html import HTMLSession  # type: ignore[import]

        session = HTMLSession()
        response = session.get(
            url,
            headers={
                **BASE_HEADERS,
                "User-Agent": USER_AGENTS[0],
                "Referer": "https://www.google.com/",
            },
            timeout=BASIC_TIMEOUT,
            verify=False,
        )

        response.html.render(timeout=10, sleep=1)

        parsed = _parse_html(response.html.html, url)
        session.close()

        return {
            "success": True,
            "title": parsed["title"],
            "text": parsed["text"],
            "links": parsed["links"],
            "error": None,
            "method": "js_rendered",
        }

    except ImportError:
        logger.warning(
            "requests-html not installed — JS rendering unavailable. "
            "Install with: pip install requests-html"
        )
        return {
            "success": False,
            "title": "",
            "text": "",
            "links": [],
            "error": "JS rendering not available",
            "method": "js_rendered",
        }

    except Exception as exc:
        logger.warning("JS rendering failed for %s: %s", url, exc)
        return {
            "success": False,
            "title": "",
            "text": "",
            "links": [],
            "error": f"JS rendering failed: {str(exc)}",
            "method": "js_rendered",
        }


def scrape_webpage(url: str) -> dict:
    basic_result = _scrape_basic(url)

    basic_text_length = len(basic_result.get("text", ""))
    logger.debug(
        "Basic scrape for %s: success=%s text_length=%d",
        url, basic_result["success"], basic_text_length,
    )

    should_try_js = (
        ENABLE_JS_RENDERING
        and (
            not basic_result["success"]
            or basic_text_length < JS_UPGRADE_THRESHOLD
        )
    )

    js_result = None

    if should_try_js:
        logger.debug(
            "Upgrading to JS rendering for %s "
            "(basic text length: %d, threshold: %d)",
            url, basic_text_length, JS_UPGRADE_THRESHOLD,
        )

        js_result = _scrape_with_js(url)
        js_text_length = len(js_result.get("text", ""))

        logger.debug(
            "JS render for %s: success=%s text_length=%d",
            url, js_result["success"], js_text_length,
        )

        if js_result["success"] and js_text_length > basic_text_length:
            logger.info(
                "Using JS-rendered content for %s "
                "(js=%d chars > basic=%d chars)",
                url, js_text_length, basic_text_length,
            )
            return js_result

    if basic_result["success"]:
        return basic_result

    error_msg = basic_result.get("error", "Scraping failed")
    if js_result is not None:
        js_error = js_result.get("error", "")
        if js_error:
            error_msg = f"{error_msg}; JS render: {js_error}"

    logger.warning("All scraping methods failed for %s: %s", url, error_msg)
    return {
        "success": False,
        "title": "",
        "text": "",
        "links": [],
        "error": error_msg,
        "method": "both_failed",
    }