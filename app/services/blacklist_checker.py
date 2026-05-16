import os
import time
import requests
from concurrent.futures import ThreadPoolExecutor, as_completed

from app.utils.logger import get_logger

# module-level logger for all blacklist check events
logger = get_logger(__name__)

# Google Safe Browsing API key loaded from environment
GOOGLE_SAFE_BROWSING_KEY = os.getenv("GOOGLE_SAFE_BROWSING_KEY", "")

# log whether the key was found so misconfiguration is easy to spot in logs
logger.info(f"Safe Browsing key loaded: {bool(GOOGLE_SAFE_BROWSING_KEY)}")

if GOOGLE_SAFE_BROWSING_KEY:
    # log the key length to help verify the correct key was loaded
    logger.info(f"Safe Browsing key length: {len(GOOGLE_SAFE_BROWSING_KEY)}")

# VirusTotal API key loaded from environment
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")

# external API endpoint URLs for each blacklist source
GOOGLE_SB_URL  = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
VIRUSTOTAL_URL = "https://www.virustotal.com/api/v3/urls"
PHISHTANK_URL  = "https://checkurl.phishtank.com/checkurl/"

# maximum number of retry attempts for each external API call
MAX_RETRIES       = 3
# seconds to wait before aborting an unresponsive API request
TIMEOUT           = 8
# risk score applied when any source confirms the URL as a known threat
CONFIRMED_HIT_RISK = 75


def check_blacklists(url: str) -> dict:
    # checks the URL against PhishTank, Google Safe Browsing and VirusTotal concurrently
    flags:           list[str] = []
    risk:            int       = 0
    sources_checked: list[str] = []
    sources_flagged: list[str] = []
    sources_skipped: list[str] = []
    is_blacklisted               = False

    def _run_phishtank():
        # PhishTank always runs as it requires no API key
        return "PhishTank", _check_phishtank(url)

    def _run_google():
        if not GOOGLE_SAFE_BROWSING_KEY:
            # skip Google Safe Browsing and return None if key is not configured
            logger.warning("GOOGLE_SAFE_BROWSING_KEY not set — Google Safe Browsing will be skipped")
            return "Google Safe Browsing", None
        logger.debug("Google Safe Browsing key configured (length=%d)", len(GOOGLE_SAFE_BROWSING_KEY))
        return "Google Safe Browsing", _check_google_safe_browsing(url)

    def _run_virustotal():
        if not VIRUSTOTAL_API_KEY:
            # skip VirusTotal and return None if key is not configured
            return "VirusTotal", None
        return "VirusTotal", _check_virustotal(url)

    # run all three source checks simultaneously to minimise total wait time
    with ThreadPoolExecutor(max_workers=3) as executor:
        futures = [
            executor.submit(_run_phishtank),
            executor.submit(_run_google),
            executor.submit(_run_virustotal),
        ]
        # collect results into a dict keyed by source name
        results = {name: result for name, result in (f.result() for f in futures)}

    # process PhishTank result
    pt = results.get("PhishTank", {})
    sources_checked.append("PhishTank")
    if pt and pt.get("flagged"):
        # confirmed phishing — apply maximum risk score and mark as blacklisted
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

    # process Google Safe Browsing result
    gsb = results.get("Google Safe Browsing")
    if gsb is None:
        # None means the source was skipped due to missing API key
        sources_skipped.append("Google Safe Browsing (API key not configured)")
        logger.debug("Google Safe Browsing skipped — key not set")
    else:
        sources_checked.append("Google Safe Browsing")
        if gsb.get("flagged"):
            # include the specific threat type in the flag message
            threat = gsb.get("threat_type", "dangerous content")
            risk = max(risk, CONFIRMED_HIT_RISK)
            is_blacklisted = True
            flags.append(f"Flagged by Google Safe Browsing: {threat}")
            sources_flagged.append("Google Safe Browsing")
        elif gsb.get("error"):
            logger.warning("Google Safe Browsing failed for %s: %s", url, gsb["error"])

    # process VirusTotal result
    vt = results.get("VirusTotal")
    if vt is None:
        # None means the source was skipped due to missing API key
        sources_skipped.append("VirusTotal (API key not configured)")
        logger.debug("VirusTotal skipped — key not set")
    else:
        sources_checked.append("VirusTotal")
        if vt.get("flagged"):
            malicious = vt.get("malicious_count", 0)
            # scale the VirusTotal risk score by number of engines that flagged it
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
    # submits the URL to PhishTank and returns whether it is a known phishing site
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
                # only flag if the URL is both in the database and marked as valid
                return {"flagged": results.get("in_database", False) and results.get("valid", False)}
            if response.status_code == 509:
                # rate limited — wait with exponential backoff before retrying
                logger.warning("PhishTank rate limited (attempt %d/%d)", attempt + 1, MAX_RETRIES)
                time.sleep(2 ** attempt)
                continue
        except requests.exceptions.Timeout:
            # wait briefly before retrying on timeout
            if attempt < MAX_RETRIES - 1:
                time.sleep(1)
        except Exception as exc:
            return {"flagged": False, "error": str(exc)}
    return {"flagged": False, "error": f"PhishTank failed after {MAX_RETRIES} attempts"}


def _check_google_safe_browsing(url: str) -> dict:
    # submits the URL to Google Safe Browsing and returns the threat type if flagged
    for attempt in range(MAX_RETRIES):
        try:
            # build the Safe Browsing API v4 threat lookup payload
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
                f"{GOOGLE_SB_URL}?key={GOOGLE_SAFE_BROWSING_KEY}",
                json=payload, timeout=TIMEOUT,
            )
            if response.status_code == 200:
                data = response.json()
                if "matches" in data and data["matches"]:
                    # return the first match's threat type for the flag message
                    return {"flagged": True,
                            "threat_type": data["matches"][0].get("threatType", "Unknown threat")}
                return {"flagged": False}
            return {"flagged": False, "error": f"HTTP {response.status_code}"}
        except requests.exceptions.Timeout:
            # wait briefly before retrying on timeout
            if attempt < MAX_RETRIES - 1:
                time.sleep(1)
        except Exception as exc:
            return {"flagged": False, "error": str(exc)}
    return {"flagged": False, "error": f"Google Safe Browsing failed after {MAX_RETRIES} attempts"}


def _check_virustotal(url: str) -> dict:
    # submits the URL to VirusTotal and returns the number of engines that flagged it
    import base64
    for attempt in range(MAX_RETRIES):
        try:
            # VirusTotal requires the URL as a base64-encoded ID with padding stripped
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
                # flag if three or more engines combined report malicious or suspicious
                return {
                    "flagged": (malicious + suspicious) >= 3,
                    "malicious_count": malicious, "suspicious_count": suspicious,
                }
            if response.status_code == 404:
                # URL not in VirusTotal database — treat as clean
                return {"flagged": False, "malicious_count": 0, "suspicious_count": 0}
        except requests.exceptions.Timeout:
            # wait briefly before retrying on timeout
            if attempt < MAX_RETRIES - 1:
                time.sleep(1)
        except Exception as exc:
            return {"flagged": False, "error": str(exc)}
    return {"flagged": False, "error": f"VirusTotal failed after {MAX_RETRIES} attempts"}