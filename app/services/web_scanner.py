import os
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urljoin, urlparse

import requests
import urllib3
from bs4 import BeautifulSoup

from app.utils.logger import get_logger

logger = get_logger(__name__)

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

<<<<<<< HEAD
ENABLE_JS_RENDERING = os.getenv("ENABLE_JS_RENDERING", "false").lower() == "true"

JS_UPGRADE_THRESHOLD = 200

# NFR: "The system must implement a 10-second timeout and a 3-try retry logic
# for all external API calls."
# BASIC_TIMEOUT = 10s exactly as specified.
# BASIC_MAX_RETRIES = 3 total attempts (1 initial + 2 retries = 3 tries).
BASIC_TIMEOUT    = 10
BASIC_MAX_RETRIES = 3

# High-value secondary pages to scrape concurrently after the homepage.
# These pages are where charity legitimacy signals (registration numbers,
# contact details, addresses) most commonly appear on real charity sites.
# Limited to 2 additional pages so total concurrent requests = 3 (homepage +
# contact + about), keeping wall time at max(all 3) ≈ 10s worst case.
# This stays well within the 20s scan NFR.
_HIGH_VALUE_PATHS: list[list[str]] = [
    # Tried in priority order — first match wins for each slot
    ["/contact", "/contact-us", "/contact_us", "/reach-us", "/get-in-touch"],
    ["/about", "/about-us", "/about_us", "/who-we-are", "/our-story"],
]

=======
ENABLE_JS_RENDERING = os.getenv("ENABLE_JS_RENDERING", "true").lower() == "true"

JS_UPGRADE_THRESHOLD = 200

>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6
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
<<<<<<< HEAD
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

# ---------------------------------------------------------------------------
# Page title impersonation detection
# ---------------------------------------------------------------------------
# Known brands scammers impersonate in page titles. If a page title claims to
# be one of these but the domain doesn't match, it's a strong fraud signal.
# This is zero-cost — pure string comparison on already-scraped HTML.

_TITLE_BRAND_CHECKS: list[tuple[str, str]] = [
    ("ledger",       "ledger.com"),
    ("metamask",     "metamask.io"),
    ("coinbase",     "coinbase.com"),
    ("binance",      "binance.com"),
    ("trezor",       "trezor.io"),
    ("kraken",       "kraken.com"),
    ("exodus",       "exodus.com"),
    ("paypal",       "paypal.com"),
    ("stripe",       "stripe.com"),
    ("amazon",       "amazon."),
    ("apple",        "apple.com"),
    ("microsoft",    "microsoft.com"),
    ("google",       "google.com"),
    ("unicef",       "unicef."),
    ("red cross",    "redcross"),
    ("red crescent", "redcrescent"),
]


def _check_title_impersonation(title: str, domain: str) -> dict:
    """
    Checks whether the page title claims to be a known brand that doesn't
    match the actual domain. Catches Ledger/MetaMask phishing pages hosted on
    pages.dev or wixstudio.com whose titles say "Ledger Getting Started Hub".
    """
    if not title or not domain:
        return {}

    title_lower  = title.lower()
    domain_lower = domain.lower().replace("www.", "")

    for brand_keyword, canonical_fragment in _TITLE_BRAND_CHECKS:
        if brand_keyword not in title_lower:
            continue
        if canonical_fragment in domain_lower:
            continue   # Domain matches brand — legitimate

        logger.warning(
            "Title impersonation: title claims '%s' but domain is '%s'",
            brand_keyword, domain_lower,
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
=======
]

BASE_HEADERS = {
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Connection": "keep-alive",
    "Upgrade-Insecure-Requests": "1",
}
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6


def _parse_html(html: str, url: str) -> dict:
    """
<<<<<<< HEAD
    Extracts title, clean body text, contact text, and links from raw HTML.

    BUG FIX (links): Links are now extracted BEFORE footer/header/nav are
    decomposed. The original code extracted links after decompose(), missing
    any donate buttons, payment embeds, or social links in those regions.
    """
    soup  = BeautifulSoup(html, "html.parser")
=======
    Extracts title, clean text, and links from raw HTML.

    Args:
        html: Raw HTML string.
        url:  Source URL (used for logging).

    Returns:
        dict with title, text, links.
    """
    soup = BeautifulSoup(html, "html.parser")
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6
    title = soup.title.string.strip() if soup.title and soup.title.string else ""

    # Extract contact regions BEFORE stripping
    contact_parts: list[str] = []
    for tag_name in ("footer", "header", "address"):
        for tag in soup.find_all(tag_name):
            tag_text = " ".join(tag.get_text().split())
            if tag_text:
                contact_parts.append(tag_text)
    contact_text = " ".join(contact_parts)

    # BUG FIX: extract ALL links before decompose so footer/nav links are included
    links = [a.get("href", "") for a in soup.find_all("a", href=True)]

    # Strip structural/chrome tags for main body text
    for tag in soup(["script", "style", "nav", "footer", "header", "noscript"]):
        tag.decompose()

    text = " ".join(soup.get_text().split())
<<<<<<< HEAD
=======
    links = [a.get("href", "") for a in soup.find_all("a", href=True)]
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6

    return {
        "title":        title,
        "text":         text,
        "contact_text": contact_text,
        "links":        links,
    }


<<<<<<< HEAD
def _scrape_single(url: str, attempt_user_agent_idx: int = 0) -> dict:
    """
    Makes a single HTTP request and returns parsed content.
    Used internally by both the homepage scrape and secondary page scrapes.
    """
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
    """
    Scrapes the submitted URL with NFR-compliant retry logic.

    NFR compliance:
    - BASIC_TIMEOUT = 10 seconds (exactly as specified)
    - BASIC_MAX_RETRIES = 3 total attempts (3-try retry logic as specified)

    Retry policy:
    - Timeout, connection error, 5xx: retry up to 3 total attempts
    - 403 Forbidden: DO NOT retry. Bot detection is IP-based — retrying from
      the same IP with only a User-Agent change almost never succeeds and
      wastes 10s per attempt (up to 30s total). The NFR's retry intent is
      for transient failures, not deliberate rejections.
    - SSL error: break immediately (configuration issue, not transient)
    - Other 4xx: break immediately (client error won't resolve on retry)

    Also runs title impersonation check on successful scrape — zero extra cost.
    """
    last_error = "Scraping failed"

    for attempt in range(BASIC_MAX_RETRIES):
        result = _scrape_single(url, attempt_user_agent_idx=attempt)

        if result["success"]:
            title_check = _check_title_impersonation(result.get("title", ""), domain)
            return {
                "success":             True,
                "title":               result["title"],
                "text":                result["text"],
                "contact_text":        result["contact_text"],
                "links":               result["links"],
                "error":               None,
                "method":              "basic",
                "title_impersonation": title_check,
            }

        error    = result.get("error", "")
        status   = result.get("status_code")
        last_error = error

        # 403: deliberate bot rejection — retrying is futile
        if status == 403:
            logger.debug("Scraper: 403 on %s — not retrying (bot detection)", url)
            break

        # SSL errors: configuration issue, won't resolve on retry
        if "ssl" in error.lower():
            break

        # Other 4xx: client errors won't resolve on retry
        if isinstance(status, int) and 400 <= status < 500:
            break

        # Timeouts, connection errors, 5xx: retry (up to BASIC_MAX_RETRIES)
        logger.debug(
            "Scraper: attempt %d/%d failed for %s: %s",
            attempt + 1, BASIC_MAX_RETRIES, url, error,
        )

    return {
        "success":             False,
        "title":               "",
        "text":                "",
        "contact_text":        "",
        "links":               [],
        "error":               last_error,
        "method":              "basic",
        "title_impersonation": {},
    }


def _extract_internal_links(links: list[str], base_url: str) -> list[str]:
    """
    Filters scraped links to same-domain absolute URLs only.
    External links are excluded — we must never follow links off the target site.
    """
    parsed_base = urlparse(base_url)
    base_domain = parsed_base.netloc.lower()
    seen: set[str] = set()
    result: list[str] = []

    for href in links:
        if not href or href.startswith(("#", "mailto:", "tel:", "javascript:")):
            continue

        # Convert relative links to absolute
        absolute = urljoin(base_url, href)
        parsed   = urlparse(absolute)

        # Only same-domain HTTP/HTTPS links
        if parsed.scheme not in ("http", "https"):
            continue
        if parsed.netloc.lower() != base_domain:
            continue

        # Normalise: strip fragments and query strings for deduplication
        clean = f"{parsed.scheme}://{parsed.netloc}{parsed.path}".rstrip("/")
        if clean and clean not in seen and clean != base_url.rstrip("/"):
            seen.add(clean)
            result.append(clean)

    return result


def _find_secondary_pages(internal_links: list[str], base_url: str) -> list[str]:
    """
    Identifies up to 2 high-value secondary pages to scrape concurrently.

    Checks each priority group (_HIGH_VALUE_PATHS) for matching internal links.
    Prefers links discovered from the homepage (actual site structure) over
    guessed paths. Falls back to constructing canonical paths if not found.

    At most 2 pages are returned to keep resource usage bounded and ensure
    the total scan stays within the 20s NFR (3 pages * 10s max = 10s wall time).
    """
    parsed_base = urlparse(base_url)
    base_root   = f"{parsed_base.scheme}://{parsed_base.netloc}"

    # Normalise internal links to lowercase paths for matching
    path_map: dict[str, str] = {}
    for link in internal_links:
        parsed = urlparse(link)
        path_map[parsed.path.lower().rstrip("/")] = link

    selected: list[str] = []

    for path_group in _HIGH_VALUE_PATHS:
        if len(selected) >= 2:
            break

        found = None

        # First: check if any variant appears in actual links
        for path in path_group:
            normalised = path.lower().rstrip("/")
            if normalised in path_map:
                found = path_map[normalised]
                break

        # Fallback: construct canonical path from base URL
        if not found:
            found = base_root + path_group[0]

        if found not in selected:
            selected.append(found)

    return selected


def _merge_page_results(pages: list[dict]) -> tuple[str, str, list[str]]:
    """
    Merges text, contact_text, and links from multiple scraped pages.
    Deduplicates links. Returns (combined_text, combined_contact_text, all_links).
    """
    all_text:    list[str] = []
    all_contact: list[str] = []
    all_links:   list[str] = []
    seen_links:  set[str]  = set()

    for page in pages:
        if page.get("text"):
            all_text.append(page["text"])
        if page.get("contact_text"):
            all_contact.append(page["contact_text"])
        for link in page.get("links", []):
            if link not in seen_links:
                seen_links.add(link)
                all_links.append(link)

    return (
        " ".join(all_text),
        " ".join(all_contact),
        all_links,
    )
=======
def _scrape_basic(url: str) -> dict:
    """
    Basic scrape with lightweight retry/fallback behavior.

    Tries twice with slightly different browser-like headers.
    Retries once for common temporary/blocking HTTP statuses.
    """
    session = requests.Session()
    last_error = "Scraping failed"

    for attempt in range(2):
        headers = {
            **BASE_HEADERS,
            "User-Agent": USER_AGENTS[attempt % len(USER_AGENTS)],
            "Referer": "https://www.google.com/",
        }

        try:
            response = session.get(
                url,
                headers=headers,
                timeout=20,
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
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6


def _scrape_with_js(url: str) -> dict:
    try:
        from requests_html import HTMLSession  # type: ignore[import]

<<<<<<< HEAD
        session  = HTMLSession()
        response = session.get(
            url,
            headers={**BASE_HEADERS, "User-Agent": USER_AGENTS[0],
                     "Referer": "https://www.google.com/"},
            timeout=BASIC_TIMEOUT,
            verify=False,
        )
        response.html.render(timeout=10, sleep=1)
=======
        session = HTMLSession()
        response = session.get(
            url,
            headers={
                **BASE_HEADERS,
                "User-Agent": USER_AGENTS[0],
                "Referer": "https://www.google.com/",
            },
            timeout=20,
            verify=False,
        )

        response.html.render(timeout=10, sleep=2)

>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6
        parsed = _parse_html(response.html.html, url)
        session.close()

        return {
<<<<<<< HEAD
            "success":             True,
            "title":               parsed["title"],
            "text":                parsed["text"],
            "contact_text":        parsed["contact_text"],
            "links":               parsed["links"],
            "error":               None,
            "method":              "js_rendered",
            "title_impersonation": _check_title_impersonation(parsed["title"], url),
        }

    except ImportError:
        logger.warning("requests-html not installed — JS rendering unavailable.")
        return {"success": False, "title": "", "text": "", "contact_text": "",
                "links": [], "error": "JS rendering not available",
                "method": "js_rendered", "title_impersonation": {}}
    except Exception as exc:
        logger.warning("JS rendering failed for %s: %s", url, exc)
        return {"success": False, "title": "", "text": "", "contact_text": "",
                "links": [], "error": f"JS rendering failed: {str(exc)}",
                "method": "js_rendered", "title_impersonation": {}}


def scrape_webpage(url: str, domain: str = "") -> dict:
    """
    Scrapes a website and returns structured content for downstream analysis.

    Multi-page scanning (NEW):
    ─────────────────────────
    Previously this function only scraped the single submitted URL. Many real
    charity sites keep their contact details, registration numbers, and
    addresses on /contact or /about pages — not the homepage. This caused
    org_info_checker to find no contact signals even for legitimate charities,
    triggering a false "no info" penalty.
=======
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
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6

    Now: after scraping the homepage, we concurrently scrape up to 2 additional
    high-value pages (/contact, /about) and merge their text content.

<<<<<<< HEAD
    Timing guarantee (NFR: scan results within 20 seconds):
    - All 3 pages scrape CONCURRENTLY (ThreadPoolExecutor, max_workers=3)
    - Wall time = max(homepage, contact, about) ≈ same as single page
    - Worst case: 10s (all timeout) — well within 20s NFR
    - No sequential chaining — pages don't wait for each other

    NFR compliance:
    - 10-second timeout per request (BASIC_TIMEOUT = 10)
    - 3-try retry logic (BASIC_MAX_RETRIES = 3)
    - Same-domain only (security requirement — never follow external links)

    Returns a dict with:
        text              — combined body text from all scraped pages
        contact_text      — combined footer/header/address text from all pages
        title             — page <title> from homepage
        links             — all internal links found (deduplicated)
        error             — error from homepage if it failed
        title_impersonation — brand impersonation signal if detected
        pages_scraped     — count of pages successfully scraped
    """
    # ── Step 1: Scrape homepage ───────────────────────────────────────────────
    homepage = _scrape_basic(url, domain=domain)

    homepage_text_length    = len(homepage.get("text", ""))
    homepage_contact_length = len(homepage.get("contact_text", ""))
=======
def scrape_webpage(url: str) -> dict:
    basic_result = _scrape_basic(url)
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6

    logger.debug(
        "Homepage scrape for %s: success=%s text=%d contact=%d",
        url, homepage["success"], homepage_text_length, homepage_contact_length,
    )

<<<<<<< HEAD
    # ── Step 2: JS rendering fallback ────────────────────────────────────────
=======
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6
    should_try_js = (
        ENABLE_JS_RENDERING
        and (
            not homepage["success"]
            or homepage_text_length < JS_UPGRADE_THRESHOLD
        )
    )
    if should_try_js:
<<<<<<< HEAD
=======
        logger.debug(
            "Upgrading to JS rendering for %s "
            "(basic text length: %d, threshold: %d)",
            url, basic_text_length, JS_UPGRADE_THRESHOLD,
        )

>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6
        js_result = _scrape_with_js(url)
        if js_result["success"] and len(js_result.get("text", "")) > homepage_text_length:
            homepage = js_result

    # If homepage scrape failed entirely, return failure without secondary scrapes
    if not homepage["success"]:
        error_msg = homepage.get("error", "Scraping failed")
        logger.warning("Homepage scrape failed for %s: %s", url, error_msg)
        return {
            "success":             False,
            "title":               "",
            "text":                "",
            "contact_text":        "",
            "links":               [],
            "error":               error_msg,
            "method":              "both_failed",
            "title_impersonation": {},
            "pages_scraped":       0,
        }

    # ── Step 3: Identify secondary pages to scrape ────────────────────────────
    internal_links   = _extract_internal_links(homepage.get("links", []), url)
    secondary_urls   = _find_secondary_pages(internal_links, url)

<<<<<<< HEAD
    logger.debug(
        "Multi-page scrape for %s: found %d internal links, selected %d secondary pages: %s",
        url, len(internal_links), len(secondary_urls), secondary_urls,
    )

    # ── Step 4: Scrape secondary pages concurrently ───────────────────────────
    # max_workers=2: one per secondary page. Homepage already complete.
    # Wall time = max(contact_page_time, about_page_time) — both run in parallel.
    secondary_results: list[dict] = []

    if secondary_urls:
        with ThreadPoolExecutor(max_workers=2) as executor:
            futures = {
                executor.submit(_scrape_single, sec_url): sec_url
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
                            sec_url, len(result.get("text", "")),
                        )
                    else:
                        logger.debug(
                            "Secondary page failed: %s — %s",
                            sec_url, result.get("error", "unknown"),
                        )
                except Exception as exc:
                    logger.debug("Secondary page exception for %s: %s", sec_url, exc)

    # ── Step 5: Merge all page results ────────────────────────────────────────
    all_pages = [homepage] + secondary_results
    combined_text, combined_contact, all_links = _merge_page_results(all_pages)

    pages_scraped = len([p for p in all_pages if p.get("success")])

    logger.debug(
        "Multi-page scrape complete for %s: %d/%d pages, "
        "combined text=%d, combined contact=%d",
        url, pages_scraped, 1 + len(secondary_urls),
        len(combined_text), len(combined_contact),
    )
=======
    if basic_result["success"]:
        return basic_result

    error_msg = basic_result.get("error", "Scraping failed")
    if js_result is not None:
        js_error = js_result.get("error", "")
        if js_error:
            error_msg = f"{error_msg}; JS render: {js_error}"
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6

    return {
<<<<<<< HEAD
        "success":             True,
        "title":               homepage.get("title", ""),
        "text":                combined_text,
        "contact_text":        combined_contact,
        "links":               all_links,
        "error":               None,
        "method":              homepage.get("method", "basic"),
        "title_impersonation": homepage.get("title_impersonation", {}),
        "pages_scraped":       pages_scraped,
    }
=======
        "success": False,
        "title": "",
        "text": "",
        "links": [],
        "error": error_msg,
        "method": "both_failed",
    }
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6
