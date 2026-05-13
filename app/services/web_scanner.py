import os
import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urljoin, urlparse

import requests
import urllib3
from bs4 import BeautifulSoup

from app.services.config_loader import get_title_brand_checks
from app.utils.logger import get_logger

logger = get_logger(__name__)

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

ENABLE_JS_RENDERING = os.getenv("ENABLE_JS_RENDERING", "false").lower() == "true"
JS_UPGRADE_THRESHOLD = 200

BASIC_TIMEOUT = 12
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

# More complete browser-like headers to avoid bot detection
BASE_HEADERS = {
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Accept-Encoding": "gzip, deflate, br",
    "Connection": "keep-alive",
    "Upgrade-Insecure-Requests": "1",
    "Sec-Fetch-Dest": "document",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Site": "none",
    "Sec-Fetch-User": "?1",
    "Cache-Control": "max-age=0",
    "DNT": "1",
}

_TITLE_BRAND_CHECKS: list[tuple[str, str]] = [
    (item["keyword"], item["canonical_domain"])
    for item in get_title_brand_checks()
]

_CONTACT_SECTION_SELECTORS = [
    "footer",
    "header",
    "address",
    "[class*='contact']",
    "[id*='contact']",
    "[class*='about']",
    "[id*='about']",
]

_SOFT_404_PATTERNS = [
    r"\b404\b",
    r"\bpage not found\b",
    r"\boops\b",
    r"\bthe page you(?:'|')re looking for\b",
    r"\bseems to have wandered off\b",
    r"\bwe can help you find your way back\b",
    r"\bnot found\b",
    r"\berror 404\b",
    r"\bthis page does not exist\b",
    r"\bthe page you requested could not be found\b",
]

_LOW_VALUE_PAGE_PATTERNS = [
    r"\bcoming soon\b",
    r"\bunder construction\b",
    r"\btemporarily unavailable\b",
    r"\bservice unavailable\b",
]


def _normalise_text_blocks(blocks: list[str]) -> str:
    cleaned: list[str] = []
    for block in blocks:
        if not block:
            continue
        normalised = re.sub(r"[ \t]+", " ", block)
        normalised = re.sub(r"\n{3,}", "\n\n", normalised)
        normalised = normalised.strip()
        if normalised:
            cleaned.append(normalised)
    return "\n\n".join(cleaned)


def _extract_visible_text_with_boundaries(soup: BeautifulSoup) -> str:
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()

    blocks: list[str] = []

    containers = soup.find_all(["main", "article", "section", "div", "p", "li", "h1", "h2", "h3", "h4"])
    if not containers:
        containers = [soup]

    for tag in containers:
        text = tag.get_text(separator=" ", strip=True)
        if text and len(text) >= 2:
            blocks.append(text)

    seen: set[str] = set()
    unique_blocks: list[str] = []
    for block in blocks:
        if block not in seen:
            seen.add(block)
            unique_blocks.append(block)

    return _normalise_text_blocks(unique_blocks)


def _extract_contact_sections(soup: BeautifulSoup) -> str:
    blocks: list[str] = []

    for selector in _CONTACT_SECTION_SELECTORS:
        try:
            for tag in soup.select(selector):
                text = tag.get_text(separator=" ", strip=True)
                if text:
                    blocks.append(text)
        except Exception:
            continue

    for a in soup.find_all("a", href=True):
        href = str(a.get("href", ""))
        if href.startswith("mailto:") or href.startswith("tel:"):
            blocks.append(href)

    seen: set[str] = set()
    unique_blocks: list[str] = []
    for block in blocks:
        if block not in seen:
            seen.add(block)
            unique_blocks.append(block)

    return _normalise_text_blocks(unique_blocks)


def _extract_links(soup: BeautifulSoup) -> list[str]:
    links: list[str] = []
    for a in soup.find_all("a", href=True):
        href = str(a.get("href", "")).strip()
        if href:
            links.append(href)
    return links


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


def _detect_page_anomaly(title: str, text: str, contact_text: str) -> dict:
    title_lower = (title or "").lower()
    text_lower = (text or "").lower()
    contact_lower = (contact_text or "").lower()

    combined = " ".join([title_lower, text_lower[:4000], contact_lower[:1000]])

    matched_404 = [p for p in _SOFT_404_PATTERNS if re.search(p, combined)]
    matched_low_value = [p for p in _LOW_VALUE_PAGE_PATTERNS if re.search(p, combined)]

    meaningful_len = len(re.sub(r"\s+", " ", text_lower).strip())

    flags: list[str] = []
    risk = 0
    anomaly_type = None

    if matched_404:
        anomaly_type = "soft_404"
        risk = 10
        flags.append(
            "Page content strongly resembles a 'page not found' or broken-page message"
        )
    elif matched_low_value and meaningful_len < 400:
        anomaly_type = "low_value_page"
        risk = 5
        flags.append(
            "Page content appears incomplete or low-value (for example 'coming soon' or temporarily unavailable)"
        )
    elif meaningful_len < 120 and not contact_text:
        anomaly_type = "thin_page"
        risk = 4
        flags.append(
            "Page has very little meaningful content and no clear contact information"
        )

    return {
        "anomaly_type": anomaly_type,
        "risk_contribution": risk,
        "flags": flags,
        "matched_soft_404_patterns": matched_404[:5],
        "matched_low_value_patterns": matched_low_value[:5],
    }


def _extract_ml_reasoning(text: str) -> list[str]:
    if not text:
        return []

    text_lower = text.lower()
    reasons: list[str] = []

    reasoning_groups = {
        "urgency language": [
            "urgent", "act now", "immediately", "before it's too late", "right now"
        ],
        "payment language": [
            "donate now", "send money", "bank transfer", "wire transfer",
            "crypto", "bitcoin", "wallet"
        ],
        "emotional pressure": [
            "save lives", "children suffering", "victims", "families need you"
        ],
        "trust claims": [
            "official donation", "verified charity", "trusted", "100% safe"
        ],
    }

    for label, phrases in reasoning_groups.items():
        for phrase in phrases:
            if phrase in text_lower:
                reasons.append(f"Detected {label}: '{phrase}'")
                break

    return reasons[:5]


def _parse_html(html: str, base_url: str) -> dict:
    soup = BeautifulSoup(html, "html.parser")
    title = soup.title.string.strip() if soup.title and soup.title.string else ""

    links = _extract_links(soup)
    contact_text = _extract_contact_sections(soup)

    for tag in soup(["nav", "footer", "header"]):
        tag.decompose()

    text = _extract_visible_text_with_boundaries(soup)
    page_anomaly = _detect_page_anomaly(title, text, contact_text)
    ml_reasoning_hints = _extract_ml_reasoning(text)

    return {
        "title": title,
        "text": text,
        "contact_text": contact_text,
        "links": links,
        "page_anomaly": page_anomaly,
        "ml_reasoning_hints": ml_reasoning_hints,
    }


def _scrape_single(url: str, attempt_user_agent_idx: int = 0) -> dict:
    ua = USER_AGENTS[attempt_user_agent_idx % len(USER_AGENTS)]
    headers = {
        **BASE_HEADERS,
        "User-Agent": ua,
        "Referer": "https://www.google.com/",
    }
    session = requests.Session()
    # Make the session look more like a real browser
    session.max_redirects = 5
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
                "page_anomaly": result.get("page_anomaly", {
                    "anomaly_type": None,
                    "risk_contribution": 0,
                    "flags": [],
                    "matched_soft_404_patterns": [],
                    "matched_low_value_patterns": [],
                }),
                "ml_reasoning_hints": result.get("ml_reasoning_hints", []),
            }

        error = result.get("error", "")
        status = result.get("status_code")
        last_error = error

        # FIX: on 403 try all user agents before giving up — 
        # previously it broke immediately, wasting the other 2 UA slots
        if status == 403:
            if attempt < BASIC_MAX_RETRIES - 1:
                logger.debug(
                    "Scraper: 403 on %s (attempt %d/%d) — retrying with different user agent",
                    url, attempt + 1, BASIC_MAX_RETRIES,
                )
                time.sleep(1)
                continue
            else:
                logger.debug("Scraper: 403 on %s — all user agents exhausted", url)
                break

        if "ssl" in error.lower():
            break
        if isinstance(status, int) and 400 <= status < 500 and status != 403:
            break

        # Small delay between retries to avoid rate limiting
        if attempt < BASIC_MAX_RETRIES - 1:
            time.sleep(0.5)

    return {
        "success": False,
        "title": "",
        "text": "",
        "contact_text": "",
        "links": [],
        "error": last_error,
        "method": "basic",
        "title_impersonation": {},
        "page_anomaly": {
            "anomaly_type": None,
            "risk_contribution": 0,
            "flags": [],
            "matched_soft_404_patterns": [],
            "matched_low_value_patterns": [],
        },
        "ml_reasoning_hints": [],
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


def _merge_page_results(pages: list[dict]) -> tuple[str, str, list[str], dict, list[str]]:
    all_text: list[str] = []
    all_contact: list[str] = []
    all_links: list[str] = []
    seen_links: set[str] = set()

    anomaly_risk = 0
    anomaly_flags: list[str] = []
    anomaly_type = None
    soft_404_hits: list[str] = []
    low_value_hits: list[str] = []

    reasoning_hints: list[str] = []

    for page in pages:
        if page.get("text"):
            all_text.append(page["text"])
        if page.get("contact_text"):
            all_contact.append(page["contact_text"])
        for link in page.get("links", []):
            if link not in seen_links:
                seen_links.add(link)
                all_links.append(link)

        anomaly = page.get("page_anomaly", {})
        if isinstance(anomaly, dict):
            risk = int(anomaly.get("risk_contribution", 0) or 0)
            if risk > anomaly_risk:
                anomaly_risk = risk
                anomaly_type = anomaly.get("anomaly_type")
            anomaly_flags.extend(anomaly.get("flags", []))
            soft_404_hits.extend(anomaly.get("matched_soft_404_patterns", []))
            low_value_hits.extend(anomaly.get("matched_low_value_patterns", []))

        reasoning_hints.extend(page.get("ml_reasoning_hints", []))

    seen_flags: set[str] = set()
    deduped_flags: list[str] = []
    for flag in anomaly_flags:
        if flag not in seen_flags:
            seen_flags.add(flag)
            deduped_flags.append(flag)

    seen_reasons: set[str] = set()
    deduped_reasons: list[str] = []
    for reason in reasoning_hints:
        if reason not in seen_reasons:
            seen_reasons.add(reason)
            deduped_reasons.append(reason)

    return (
        _normalise_text_blocks(all_text),
        _normalise_text_blocks(all_contact),
        all_links,
        {
            "anomaly_type": anomaly_type,
            "risk_contribution": anomaly_risk,
            "flags": deduped_flags,
            "matched_soft_404_patterns": sorted(set(soft_404_hits))[:5],
            "matched_low_value_patterns": sorted(set(low_value_hits))[:5],
        },
        deduped_reasons[:5],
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
            "page_anomaly": parsed.get("page_anomaly", {
                "anomaly_type": None,
                "risk_contribution": 0,
                "flags": [],
                "matched_soft_404_patterns": [],
                "matched_low_value_patterns": [],
            }),
            "ml_reasoning_hints": parsed.get("ml_reasoning_hints", []),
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
            "page_anomaly": {
                "anomaly_type": None,
                "risk_contribution": 0,
                "flags": [],
                "matched_soft_404_patterns": [],
                "matched_low_value_patterns": [],
            },
            "ml_reasoning_hints": [],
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
            "page_anomaly": {
                "anomaly_type": None,
                "risk_contribution": 0,
                "flags": [],
                "matched_soft_404_patterns": [],
                "matched_low_value_patterns": [],
            },
            "ml_reasoning_hints": [],
            "js_available": True,
        }

def _extract_crisis_keywords_from_text(text: str, domain: str) -> list[str]:
    # Scans page text for crisis-related keywords and returns matched ones.
    
    if not text:
        return []
    
    # Get all crisis events and their keywords
    try:
        from app.services.database_service import get_all_crisis_events
        crisis_events = get_all_crisis_events()
    except Exception:
        return []
    
    text_lower = text.lower()
    domain_lower = domain.lower()
    matched_keywords = set()
    
    for event in crisis_events:
        keywords_raw = event.get("keywords", "")
        
        # Parse keywords (can be list or comma-separated string)
        if isinstance(keywords_raw, list):
            keywords = [str(k).strip().lower() for k in keywords_raw if str(k).strip()]
        elif isinstance(keywords_raw, str) and keywords_raw:
            keywords = [k.strip().lower() for k in keywords_raw.split(",") if k.strip()]
        else:
            continue
        
        # Check each keyword in page text AND domain
        for keyword in keywords:
            if keyword and (keyword in text_lower or keyword in domain_lower):
                matched_keywords.add(keyword)
    
    return sorted(list(matched_keywords))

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
            "page_anomaly": {
                "anomaly_type": None,
                "risk_contribution": 0,
                "flags": [],
                "matched_soft_404_patterns": [],
                "matched_low_value_patterns": [],
            },
            "ml_reasoning_hints": [],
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
    combined_text, combined_contact, all_links, combined_page_anomaly, combined_ml_reasoning_hints = _merge_page_results(all_pages)
    pages_scraped = sum(1 for p in all_pages if p.get("success"))

    logger.debug(
        "Multi-page scrape complete for %s: %d/%d pages, text=%d, contact=%d anomaly=%s",
        url,
        pages_scraped,
        1 + len(secondary_urls),
        len(combined_text),
        len(combined_contact),
        combined_page_anomaly.get("anomaly_type"),
    )

    crisis_keywords_found = _extract_crisis_keywords_from_text(combined_text, domain)

    return {
        "success": True,
        "title": homepage.get("title", ""),
        "text": combined_text,
        "contact_text": combined_contact,
        "links": all_links,
        "error": None,
        "method": homepage.get("method", "basic"),
        "title_impersonation": homepage.get("title_impersonation", {}),
        "page_anomaly": combined_page_anomaly,
        "ml_reasoning_hints": combined_ml_reasoning_hints,
        "pages_scraped": pages_scraped,
    }