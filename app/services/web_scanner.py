import os

import requests
import urllib3
from bs4 import BeautifulSoup

from app.utils.logger import get_logger

logger = get_logger(__name__)

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

ENABLE_JS_RENDERING = os.getenv("ENABLE_JS_RENDERING", "false").lower() == "true"

JS_UPGRADE_THRESHOLD = 200
BASIC_TIMEOUT = 10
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
    Extracts title, clean body text, contact text, and links from raw HTML.

    Why we preserve footer/header text separately
    ----------------------------------------------
    The original scraper stripped <footer>, <header>, and <nav> tags before
    extracting text.  This is correct for the urgency/crypto/scam-language
    analysis — those tags contain repeated navigation labels and boilerplate
    that would pollute phrase matching.

    However, charity sites almost always put their contact details (address,
    phone, email, charity registration number) inside the <footer>.  Stripping
    it before org_info ran meant we never found legitimacy signals, which caused
    established charities to be penalised with a no-info penalty (+5 pts) even
    when their contact info was visible on the page.

    Fix: extract footer/header/nav text separately as `contact_text` and return
    it alongside the main body `text`.  org_info_checker runs on
    `text + " " + contact_text` so it sees everything.  Urgency and crypto
    checkers continue to run on `text` only (no footer/header) so the scam
    phrase analysis stays clean.

    Returns
    -------
    dict with keys: title, text, contact_text, links
    """
    soup = BeautifulSoup(html, "html.parser")
    title = soup.title.string.strip() if soup.title and soup.title.string else ""

    # ── Extract contact-bearing regions BEFORE stripping them ────────────────
    # footer, header, and address tags are the most common locations for
    # contact details on charity websites.
    contact_parts: list[str] = []
    for tag_name in ("footer", "header", "address"):
        for tag in soup.find_all(tag_name):
            tag_text = " ".join(tag.get_text().split())
            if tag_text:
                contact_parts.append(tag_text)

    contact_text = " ".join(contact_parts)

    # ── Strip structural/chrome tags for main body text ──────────────────────
    for tag in soup(["script", "style", "nav", "footer", "header", "noscript"]):
        tag.decompose()

    text = " ".join(soup.get_text().split())
    links = [a.get("href", "") for a in soup.find_all("a", href=True)]

    return {
        "title":        title,
        "text":         text,
        "contact_text": contact_text,
        "links":        links,
    }


def _scrape_basic(url: str) -> dict:
    """
    Basic scrape with lightweight retry/fallback behaviour.

    Tries twice with slightly different browser-like headers.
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
                "success":      True,
                "title":        parsed["title"],
                "text":         parsed["text"],
                "contact_text": parsed["contact_text"],
                "links":        parsed["links"],
                "error":        None,
                "method":       "basic",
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
            if status not in (403, 429, 500, 502, 503, 504):
                break

        except Exception as exc:
            last_error = str(exc)
            break

    return {
        "success":      False,
        "title":        "",
        "text":         "",
        "contact_text": "",
        "links":        [],
        "error":        last_error,
        "method":       "basic",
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
            "success":      True,
            "title":        parsed["title"],
            "text":         parsed["text"],
            "contact_text": parsed["contact_text"],
            "links":        parsed["links"],
            "error":        None,
            "method":       "js_rendered",
        }

    except ImportError:
        logger.warning(
            "requests-html not installed — JS rendering unavailable. "
            "Install with: pip install requests-html"
        )
        return {
            "success":      False,
            "title":        "",
            "text":         "",
            "contact_text": "",
            "links":        [],
            "error":        "JS rendering not available",
            "method":       "js_rendered",
        }

    except Exception as exc:
        logger.warning("JS rendering failed for %s: %s", url, exc)
        return {
            "success":      False,
            "title":        "",
            "text":         "",
            "contact_text": "",
            "links":        [],
            "error":        f"JS rendering failed: {str(exc)}",
            "method":       "js_rendered",
        }


def scrape_webpage(url: str) -> dict:
    """
    Scrapes a URL and returns structured content for downstream analysis.

    Returns a dict with:
        text         — main body text (nav/footer/header stripped)
        contact_text — text from footer/header/address tags only
        title        — page <title>
        links        — all href values
        error        — error message if scraping failed, else None

    Callers that need combined text for org_info should use:
        full_text = result["text"] + " " + result.get("contact_text", "")

    Callers that analyse scam language (urgency, crypto) should use:
        result["text"]  (footer-free, avoids boilerplate pollution)
    """
    basic_result = _scrape_basic(url)

    basic_text_length = len(basic_result.get("text", ""))
    logger.debug(
        "Basic scrape for %s: success=%s text_length=%d contact_text_length=%d",
        url,
        basic_result["success"],
        basic_text_length,
        len(basic_result.get("contact_text", "")),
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
        "success":      False,
        "title":        "",
        "text":         "",
        "contact_text": "",
        "links":        [],
        "error":        error_msg,
        "method":       "both_failed",
    }