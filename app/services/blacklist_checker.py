import os
import time
import requests
from concurrent.futures import ThreadPoolExecutor, as_completed

from app.utils.logger import get_logger

logger = get_logger(__name__)

GOOGLE_API_KEY     = os.getenv("GOOGLE_SAFE_BROWSING_KEY", "")
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")

GOOGLE_SB_URL  = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
VIRUSTOTAL_URL = "https://www.virustotal.com/api/v3/urls"
PHISHTANK_URL  = "https://checkurl.phishtank.com/checkurl/"

MAX_RETRIES       = 3
TIMEOUT           = 8
CONFIRMED_HIT_RISK = 75   # high enough that confirmed phishing → HIGH_RISK floor (80)


def check_blacklists(url: str) -> dict:
    """
    Checks a URL against PhishTank, Google Safe Browsing, and VirusTotal.

    Speed improvement: all three sources now run CONCURRENTLY using a
    ThreadPoolExecutor. Previously they ran sequentially — PhishTank first,
    then (if no hit) Google SB, then VT. That could take up to 12s total.
    Running them in parallel reduces wall time to ~max(2-4s) for any one source.

    All three sources always run regardless of early hits, so:
    - sources_skipped accurately reflects missing API keys only
    - corroborating signals from multiple sources are always captured
    """
    flags:           list[str] = []
    risk:            int       = 0
    sources_checked: list[str] = []
    sources_flagged: list[str] = []
    sources_skipped: list[str] = []
    is_blacklisted               = False

    def _run_phishtank():
        return "PhishTank", _check_phishtank(url)

    def _run_google():
        if not GOOGLE_API_KEY:
            return "Google Safe Browsing", None  # None = skipped
        return "Google Safe Browsing", _check_google_safe_browsing(url)

    def _run_virustotal():
        if not VIRUSTOTAL_API_KEY:
            return "VirusTotal", None  # None = skipped
        return "VirusTotal", _check_virustotal(url)

    with ThreadPoolExecutor(max_workers=3) as executor:
        futures = [
            executor.submit(_run_phishtank),
            executor.submit(_run_google),
            executor.submit(_run_virustotal),
        ]
        results = {name: result for name, result in (f.result() for f in futures)}

    # Process PhishTank
    pt = results.get("PhishTank", {})
    sources_checked.append("PhishTank")
    if pt and pt.get("flagged"):
        risk = max(risk, CONFIRMED_HIT_RISK)
        is_blacklisted = True
        flags.append(
            "CONFIRMED PHISHING URL in PhishTank database — "
            "do not visit or donate to this website"
        )
        sources_flagged.append("PhishTank")
        logger.warning("PhishTank confirmed phishing: %s", url)
    elif pt and pt.get("error"):
        logger.debug("PhishTank check failed: %s", pt["error"])

    # Process Google Safe Browsing
    gsb = results.get("Google Safe Browsing")
    if gsb is None:
        sources_skipped.append("Google Safe Browsing (API key not configured)")
        logger.debug("Google Safe Browsing skipped — key not set")
    else:
        sources_checked.append("Google Safe Browsing")
        if gsb.get("flagged"):
            threat = gsb.get("threat_type", "dangerous content")
            risk = max(risk, CONFIRMED_HIT_RISK)
            is_blacklisted = True
            flags.append(f"Flagged by Google Safe Browsing: {threat}")
            sources_flagged.append("Google Safe Browsing")
        elif gsb.get("error"):
            logger.warning("Google Safe Browsing failed for %s: %s", url, gsb["error"])

    # Process VirusTotal
    vt = results.get("VirusTotal")
    if vt is None:
        sources_skipped.append("VirusTotal (API key not configured)")
        logger.debug("VirusTotal skipped — key not set")
    else:
        sources_checked.append("VirusTotal")
        if vt.get("flagged"):
            malicious = vt.get("malicious_count", 0)
            vt_risk = min(CONFIRMED_HIT_RISK, malicious * 5)
            risk = max(risk, vt_risk)
            is_blacklisted = True
            flags.append(f"Flagged by {malicious} security engines on VirusTotal")
            sources_flagged.append("VirusTotal")
        elif vt.get("error"):
            logger.warning("VirusTotal failed for %s: %s", url, vt["error"])

    return {
        "risk_contribution": risk,
        "flags":             flags,
        "sources_checked":   sources_checked,
        "sources_flagged":   sources_flagged,
        "sources_skipped":   sources_skipped,
        "is_blacklisted":    is_blacklisted,
    }


def _check_phishtank(url: str) -> dict:
    for attempt in range(MAX_RETRIES):
        try:
            response = requests.post(
                PHISHTANK_URL,
                data={"url": url, "format": "json"},
                headers={"User-Agent": "phishtank/verity-scanner"},
                timeout=TIMEOUT,
            )
            if response.status_code == 200:
                results = response.json().get("results", {})
                return {"flagged": results.get("in_database", False) and results.get("valid", False)}
            if response.status_code == 509:
                logger.warning("PhishTank rate limited (attempt %d/%d)", attempt + 1, MAX_RETRIES)
                time.sleep(2 ** attempt)
                continue
        except requests.exceptions.Timeout:
            if attempt < MAX_RETRIES - 1:
                time.sleep(1)
        except Exception as exc:
            return {"flagged": False, "error": str(exc)}
    return {"flagged": False, "error": f"PhishTank failed after {MAX_RETRIES} attempts"}


def _check_google_safe_browsing(url: str) -> dict:
    for attempt in range(MAX_RETRIES):
        try:
            payload = {
                "client": {"clientId": "verity-scanner", "clientVersion": "1.0"},
                "threatInfo": {
                    "threatTypes":      ["MALWARE", "SOCIAL_ENGINEERING",
                                         "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                    "platformTypes":    ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries":    [{"url": url}],
                },
            }
            response = requests.post(
                f"{GOOGLE_SB_URL}?key={GOOGLE_API_KEY}",
                json=payload, timeout=TIMEOUT,
            )
            if response.status_code == 200:
                data = response.json()
                if "matches" in data and data["matches"]:
                    return {"flagged": True,
                            "threat_type": data["matches"][0].get("threatType", "Unknown threat")}
                return {"flagged": False}
            return {"flagged": False, "error": f"HTTP {response.status_code}"}
        except requests.exceptions.Timeout:
            if attempt < MAX_RETRIES - 1:
                time.sleep(1)
        except Exception as exc:
            return {"flagged": False, "error": str(exc)}
    return {"flagged": False, "error": f"Google Safe Browsing failed after {MAX_RETRIES} attempts"}


def _check_virustotal(url: str) -> dict:
    import base64
    for attempt in range(MAX_RETRIES):
        try:
            url_id   = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
            response = requests.get(
                f"{VIRUSTOTAL_URL}/{url_id}",
                headers={"x-apikey": VIRUSTOTAL_API_KEY},
                timeout=TIMEOUT,
            )
            if response.status_code == 200:
                stats     = (response.json().get("data", {})
                             .get("attributes", {}).get("last_analysis_stats", {}))
                malicious = stats.get("malicious", 0)
                suspicious = stats.get("suspicious", 0)
                return {
                    "flagged": (malicious + suspicious) >= 3,
                    "malicious_count": malicious, "suspicious_count": suspicious,
                }
            if response.status_code == 404:
                return {"flagged": False, "malicious_count": 0, "suspicious_count": 0}
        except requests.exceptions.Timeout:
            if attempt < MAX_RETRIES - 1:
                time.sleep(1)
        except Exception as exc:
            return {"flagged": False, "error": str(exc)}
    return {"flagged": False, "error": f"VirusTotal failed after {MAX_RETRIES} attempts"}