import os
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urljoin, urlparse

import requests
import urllib3
from bs4 import BeautifulSoup

from app.utils.logger import get_logger

logger = get_logger(__name__)

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

ENABLE_JS_RENDERING = os.getenv("ENABLE_JS_RENDERING", "false").lower() == "true"

JS_UPGRADE_THRESHOLD = 200

BASIC_TIMEOUT = 10
BASIC_MAX_RETRIES = 3

_HIGH_VALUE_PATHS: list[list[str]] = [
    ["/contact", "/contact-us", "/contact_us", "/reach-us", "/get-in-touch"],
    ["/about", "/about-us", "/about_us", "/who-we-are", "/our-story"],
    ["/what-we-do", "/what_we_do", "/our-work", "/our-programs", "/our-programmes", "/our-mission"],
]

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
    (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
        "AppleWebKit/605.1.15 (KHTML, like Gecko) "
        "Version/17.0 Safari/605.1.15"
    ),
]

BASE_HEADERS = {
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Connection": "keep-alive",
    "Upgrade-Insecure-Requests": "1",
}

_TITLE_BRAND_CHECKS: list[tuple[str, str]] = [
    ("ledger", "ledger.com"),
    ("metamask", "metamask.io"),
    ("coinbase", "coinbase.com"),
    ("binance", "binance.com"),
    ("trezor", "trezor.io"),
    ("kraken", "kraken.com"),
    ("exodus", "exodus.com"),
    ("paypal", "paypal.com"),
    ("stripe", "stripe.com"),
    ("amazon", "amazon."),
    ("apple", "apple.com"),
    ("microsoft", "microsoft.com"),
    ("google", "google.com"),
    ("unicef", "unicef."),
    ("red cross", "redcross"),
    ("red crescent", "redcrescent"),
    ("oxfam", "oxfam."),
    ("save the children", "savethechildren"),
    ("doctors without borders", "msf.org"),
    ("world food programme", "wfp.org"),
    ("unhcr", "unhcr.org"),
    ("mercy corps", "mercycorps.org"),
]


def _check_title_impersonation(title: str, domain: str) -> dict:
    if not title or not domain:
        return {}

    parsed = urlparse(domain if "://" in domain else f"https://{domain}")
    domain_lower = parsed.netloc.lower().replace("www.", "") or domain.lower().replace("www.", "")

    title_lower = title.lower()

    for brand_keyword, canonical_fragment in _TITLE_BRAND_CHECKS:
        if brand_keyword not in title_lower:
            continue
        if canonical_fragment in domain_lower:
            continue

        logger.warning(
            "Title impersonation: title claims '%s' but domain is '%s'",
            brand_keyword,
            domain_lower,
        )
        return {
            "risk_contribution": 20,
            "impersonation_brand": brand_keyword,
            "flags": [
                f"Page title claims to be '{brand_keyword}' but the domain "
                f"'{domain_lower}' does not match — strong impersonation signal"
            ],
        }

    return {}


def _detect_payment_or_donation_signals(html: str, links: Sequence[str], text: str) -> dict:
    combined = " ".join([
        html.lower() if html else "",
        text.lower() if text else "",
        " ".join(str(link).lower() for link in links),
    ])

    hits: list[str] = []
    for keyword in ("stripe", "donate", "donation", "paypal", "checkout", "payment", "give now", "contribute"):
        if keyword in combined:
            hits.append(keyword)

    deduped = sorted(set(hits))
    return {
        "has_donation_signals": bool(deduped),
        "signals": deduped,
    }


def _parse_html(html: str, base_url: str) -> dict:
    soup = BeautifulSoup(html, "html.parser")
    title = soup.title.string.strip() if soup.title and soup.title.string else ""

    contact_parts: list[str] = []
    for tag_name in ("footer", "header", "address"):
        for tag in soup.find_all(tag_name):
            tag_text = " ".join(tag.get_text().split())
            if tag_text:
                contact_parts.append(tag_text)
    contact_text = " ".join(contact_parts)

    links: list[str] = [str(a.get("href", "")) for a in soup.find_all("a", href=True)]

    for tag in soup(["script", "style", "nav", "footer", "header", "noscript"]):
        tag.decompose()

    text = " ".join(soup.get_text().split())
    payment_signals = _detect_payment_or_donation_signals(html, links, text)

    return {
        "title": title,
        "text": text,
        "contact_text": contact_text,
        "links": links,
        "payment_signals": payment_signals,
    }


def _scrape_single(url: str, attempt_user_agent_idx: int = 0) -> dict:
    headers = {
        **BASE_HEADERS,
        "User-Agent": USER_AGENTS[attempt_user_agent_idx % len(USER_AGENTS)],
        "Referer": "https://www.google.com/",
    }
    session = requests.Session()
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
        return {"success": True, "error": None, **parsed}
    except requests.exceptions.Timeout:
        return {"success": False, "error": "Request timed out"}
    except requests.exceptions.SSLError:
        return {"success": False, "error": "SSL error"}
    except requests.exceptions.ConnectionError:
        return {"success": False, "error": "Could not connect"}
    except requests.exceptions.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "unknown"
        return {"success": False, "error": f"HTTP {status}", "status_code": status}
    except Exception as exc:
        return {"success": False, "error": str(exc)}


def _scrape_basic(url: str, domain: str = "") -> dict:
    if not domain:
        parsed_url = urlparse(url)
        domain = parsed_url.netloc.replace("www.", "").lower()

    last_error = "Scraping failed"

    for attempt in range(BASIC_MAX_RETRIES):
        result = _scrape_single(url, attempt_user_agent_idx=attempt)

        if result["success"]:
            title_check = _check_title_impersonation(result.get("title", ""), domain)
            return {
                "success": True,
                "title": result["title"],
                "text": result["text"],
                "contact_text": result["contact_text"],
                "links": result["links"],
                "error": None,
                "method": "basic",
                "title_impersonation": title_check,
                "payment_signals": result.get("payment_signals", {"has_donation_signals": False, "signals": []}),
            }

        error = result.get("error", "")
        status = result.get("status_code")
        last_error = error

        if status == 403:
            logger.debug("Scraper: 403 on %s — not retrying (bot detection)", url)
            break

        if "ssl" in error.lower():
            break

        if isinstance(status, int) and 400 <= status < 500:
            break

        logger.debug(
            "Scraper: attempt %d/%d failed for %s: %s",
            attempt + 1,
            BASIC_MAX_RETRIES,
            url,
            error,
        )

    return {
        "success": False,
        "title": "",
        "text": "",
        "contact_text": "",
        "links": [],
        "error": last_error,
        "method": "basic",
        "title_impersonation": {},
        "payment_signals": {"has_donation_signals": False, "signals": []},
    }


def _extract_internal_links(links: list[str], base_url: str) -> list[str]:
    parsed_base = urlparse(base_url)
    base_domain = parsed_base.netloc.lower()
    seen: set[str] = set()
    result: list[str] = []

    for href in links:
        if not href or href.startswith(("#", "mailto:", "tel:", "javascript:")):
            continue

        absolute = urljoin(base_url, href)
        parsed = urlparse(absolute)

        if parsed.scheme not in ("http", "https"):
            continue
        if parsed.netloc.lower() != base_domain:
            continue

        clean = f"{parsed.scheme}://{parsed.netloc}{parsed.path}".rstrip("/")
        if clean and clean not in seen and clean != base_url.rstrip("/"):
            seen.add(clean)
            result.append(clean)

    return result


def _find_secondary_pages(internal_links: list[str], base_url: str) -> list[str]:
    parsed_base = urlparse(base_url)
    base_root = f"{parsed_base.scheme}://{parsed_base.netloc}"

    path_map: dict[str, str] = {}
    for link in internal_links:
        parsed = urlparse(link)
        path_map[parsed.path.lower().rstrip("/")] = link

    selected: list[str] = []

    for path_group in _HIGH_VALUE_PATHS:
        if len(selected) >= 3:
            break

        found = None
        for path in path_group:
            normalised = path.lower().rstrip("/")
            if normalised in path_map:
                found = path_map[normalised]
                break

        if not found:
            found = base_root + path_group[0]

        if found not in selected:
            selected.append(found)

    return selected


def _merge_page_results(pages: list[dict]) -> tuple[str, str, list[str], dict]:
    all_text: list[str] = []
    all_contact: list[str] = []
    all_links: list[str] = []
    seen_links: set[str] = set()
    signal_hits: set[str] = set()

    for page in pages:
        if page.get("text"):
            all_text.append(page["text"])
        if page.get("contact_text"):
            all_contact.append(page["contact_text"])
        for link in page.get("links", []):
            if link not in seen_links:
                seen_links.add(link)
                all_links.append(link)

        payment_signals = page.get("payment_signals", {})
        if isinstance(payment_signals, dict):
            for item in payment_signals.get("signals", []):
                signal_hits.add(str(item))

    return (
        " ".join(all_text),
        " ".join(all_contact),
        all_links,
        {
            "has_donation_signals": bool(signal_hits),
            "signals": sorted(signal_hits),
        },
    )


def _scrape_with_js(url: str, domain: str = "") -> dict:
    if not domain:
        parsed_url = urlparse(url)
        domain = parsed_url.netloc.replace("www.", "").lower()

    try:
        from requests_html import HTMLSession  # type: ignore[import]

        session = HTMLSession()
        response = session.get(
            url,
            headers={**BASE_HEADERS, "User-Agent": USER_AGENTS[0], "Referer": "https://www.google.com/"},
            timeout=BASIC_TIMEOUT,
            verify=False,
        )
        response.html.render(timeout=BASIC_TIMEOUT, sleep=1)
        parsed = _parse_html(response.html.html, url)
        session.close()

        return {
            "success": True,
            "title": parsed["title"],
            "text": parsed["text"],
            "contact_text": parsed["contact_text"],
            "links": parsed["links"],
            "error": None,
            "method": "js_rendered",
            "title_impersonation": _check_title_impersonation(parsed["title"], domain),
            "payment_signals": parsed.get("payment_signals", {"has_donation_signals": False, "signals": []}),
            "js_available": True,
        }

    except ImportError:
        logger.warning("requests-html not installed — JS rendering unavailable.")
        return {
            "success": False,
            "title": "",
            "text": "",
            "contact_text": "",
            "links": [],
            "error": "JS rendering not available",
            "method": "js_rendered",
            "title_impersonation": {},
            "payment_signals": {"has_donation_signals": False, "signals": []},
            "js_available": False,
        }
    except Exception as exc:
        logger.warning("JS rendering failed for %s: %s", url, exc)
        return {
            "success": False,
            "title": "",
            "text": "",
            "contact_text": "",
            "links": [],
            "error": f"JS rendering failed: {str(exc)}",
            "method": "js_rendered",
            "title_impersonation": {},
            "payment_signals": {"has_donation_signals": False, "signals": []},
            "js_available": True,
        }


def scrape_webpage(url: str, domain: str = "") -> dict:
    if not domain:
        parsed_url = urlparse(url)
        domain = parsed_url.netloc.replace("www.", "").lower()

    homepage = _scrape_basic(url, domain=domain)
    homepage_text_length = len(homepage.get("text", ""))

    logger.debug(
        "Homepage scrape for %s: success=%s text=%d contact=%d",
        url,
        homepage["success"],
        homepage_text_length,
        len(homepage.get("contact_text", "")),
    )

    should_try_js = (
        ENABLE_JS_RENDERING
        and (
            not homepage["success"]
            or homepage_text_length < JS_UPGRADE_THRESHOLD
        )
    )
    if should_try_js:
        js_result = _scrape_with_js(url, domain=domain)
        if js_result["success"] and len(js_result.get("text", "")) > homepage_text_length:
            homepage = js_result

    if not homepage["success"]:
        error_msg = homepage.get("error", "Scraping failed")
        logger.warning("Homepage scrape failed for %s: %s", url, error_msg)
        return {
            "success": False,
            "title": "",
            "text": "",
            "contact_text": "",
            "links": [],
            "error": error_msg,
            "method": "both_failed",
            "title_impersonation": {},
            "payment_signals": {"has_donation_signals": False, "signals": []},
            "pages_scraped": 0,
        }

    internal_links = _extract_internal_links(homepage.get("links", []), url)
    secondary_urls = _find_secondary_pages(internal_links, url)

    logger.debug(
        "Multi-page scrape for %s: %d internal links, %d secondary pages: %s",
        url,
        len(internal_links),
        len(secondary_urls),
        secondary_urls,
    )

    secondary_results: list[dict] = []

    if secondary_urls:
        with ThreadPoolExecutor(max_workers=3) as executor:
            futures = {
                executor.submit(_scrape_basic, sec_url, domain): sec_url
                for sec_url in secondary_urls
            }
            for future in as_completed(futures):
                sec_url = futures[future]
                try:
                    result = future.result()
                    if result.get("success"):
                        secondary_results.append(result)
                        logger.debug(
                            "Secondary page scraped: %s (text=%d)",
                            sec_url,
                            len(result.get("text", "")),
                        )
                    else:
                        logger.debug(
                            "Secondary page failed: %s — %s",
                            sec_url,
                            result.get("error", "unknown"),
                        )
                except Exception as exc:
                    logger.debug("Secondary page exception for %s: %s", sec_url, exc)

    all_pages = [homepage] + secondary_results
    combined_text, combined_contact, all_links, combined_payment_signals = _merge_page_results(all_pages)
    pages_scraped = sum(1 for p in all_pages if p.get("success"))

    logger.debug(
        "Multi-page scrape complete for %s: %d/%d pages, text=%d, contact=%d",
        url,
        pages_scraped,
        1 + len(secondary_urls),
        len(combined_text),
        len(combined_contact),
    )

    return {
        "success": True,
        "title": homepage.get("title", ""),
        "text": combined_text,
        "contact_text": combined_contact,
        "links": all_links,
        "error": None,
        "method": homepage.get("method", "basic"),
        "title_impersonation": homepage.get("title_impersonation", {}),
        "payment_signals": combined_payment_signals,
        "pages_scraped": pages_scraped,
    }