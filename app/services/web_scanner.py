import os

import requests
import urllib3
from bs4 import BeautifulSoup

from app.utils.logger import get_logger

logger = get_logger(__name__)

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Configuration
ENABLE_JS_RENDERING = os.getenv("ENABLE_JS_RENDERING", "true").lower() == "true"

# Minimum text length from Tier 1 before upgrading to JS rendering.
JS_UPGRADE_THRESHOLD = 200

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/120.0.0.0 Safari/537.36"
    ),
    "Accept":          "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.5",
    "Connection":      "keep-alive",
}

# JS errors that are purely internal config issues — never shown to users
_JS_INTERNAL_ERRORS = (
    "not available",
    "not installed",
    "js rendering not available",
    "importerror",
)


def _parse_html(html: str, url: str) -> dict:
    # Extracts title, clean text, and links from raw HTML.

    soup  = BeautifulSoup(html, "html.parser")
    title = soup.title.string.strip() if soup.title else ""

    for tag in soup(["script", "style", "nav", "footer", "header", "noscript"]):
        tag.decompose()

    text  = " ".join(soup.get_text().split())
    links = [a.get("href", "") for a in soup.find_all("a", href=True)]

    return {"title": title, "text": text, "links": links}


def _scrape_basic(url: str) -> dict:
    # Tier 1: Plain HTTP request + BeautifulSoup parsing.

    try:
        response = requests.get(
            url,
            headers=HEADERS,
            timeout=15,
            allow_redirects=True,
            verify=False,
        )
        response.raise_for_status()
        parsed = _parse_html(response.text, url)

        return {
            "success": True,
            "title":   parsed["title"],
            "text":    parsed["text"],
            "links":   parsed["links"],
            "error":   None,
            "method":  "basic",
        }

    except requests.exceptions.Timeout:
        return {"success": False, "title": "", "text": "", "links": [],
                "error": "Request timed out", "method": "basic"}
    except requests.exceptions.SSLError:
        return {"success": False, "title": "", "text": "", "links": [],
                "error": "SSL error — site has certificate issues", "method": "basic"}
    except requests.exceptions.ConnectionError:
        return {"success": False, "title": "", "text": "", "links": [],
                "error": "Could not connect to website", "method": "basic"}
    except Exception as exc:
        return {"success": False, "title": "", "text": "", "links": [],
                "error": str(exc), "method": "basic"}


def _scrape_with_js(url: str) -> dict:
    # Tier 2: JavaScript rendering using requests-html + Chromium.

    try:
        from requests_html import HTMLSession

        session  = HTMLSession()
        response = session.get(url, headers=HEADERS, timeout=20, verify=False)
        response.html.render(timeout=10, sleep=2)

        parsed = _parse_html(response.html.html, url)
        session.close()

        return {
            "success": True,
            "title":   parsed["title"],
            "text":    parsed["text"],
            "links":   parsed["links"],
            "error":   None,
            "method":  "js_rendered",
        }

    except ImportError:
        # requests-html not installed gets logged internally
        logger.debug(
            "requests-html not installed — JS rendering unavailable. "
            "Install with: pip install requests-html --break-system-packages"
        )
        return {"success": False, "title": "", "text": "", "links": [],
                "error": "JS rendering not available", "method": "js_rendered"}
    except Exception as exc:
        logger.warning("JS rendering failed for %s: %s", url, exc)
        return {"success": False, "title": "", "text": "", "links": [],
                "error": f"JS rendering failed: {str(exc)}", "method": "js_rendered"}


def _is_internal_js_error(error: str) -> bool:
    # Returns True if the JS rendering error is a pure config/install issue
    # that should never be shown to users.

    if not error:
        return False
    error_lower = error.lower()
    return any(marker in error_lower for marker in _JS_INTERNAL_ERRORS)


def scrape_webpage(url: str) -> dict:
    # Main scraper function called by scan_routes.py.


    # Tier 1: Basic scrape
    basic_result = _scrape_basic(url)

    basic_text_length = len(basic_result.get("text", ""))
    logger.debug(
        "Basic scrape for %s: success=%s text_length=%d",
        url, basic_result["success"], basic_text_length,
    )

    # Decide whether to upgrade to JS rendering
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

    # Return basic result if it worked
    if basic_result["success"]:
        return basic_result

    # If both tiers failed then build a clean user-facing error message. 
    error_msg = basic_result.get("error", "Could not retrieve page content")

    if js_result is not None:
        js_error = js_result.get("error", "")
        # Only append JS error if it's a genuine failure, not a config issue
        if js_error and not _is_internal_js_error(js_error):
            error_msg = f"{error_msg}; {js_error}"
        else:
            logger.debug(
                "JS render error suppressed from user output for %s: %s",
                url, js_error,
            )

    logger.warning("All scraping methods failed for %s: %s", url, error_msg)
    return {
        "success": False,
        "title":   "",
        "text":    "",
        "links":   [],
        "error":   error_msg,
        "method":  "both_failed",
    }