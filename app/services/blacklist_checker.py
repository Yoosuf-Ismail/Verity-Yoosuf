import os
import time
import requests

from app.utils.logger import get_logger

logger = get_logger(__name__)

GOOGLE_API_KEY = os.getenv("GOOGLE_SAFE_BROWSING_KEY", "")
logger.info(f"Safe Browsing key loaded: {bool(GOOGLE_API_KEY)}")
logger.info(f"Key length: {len(GOOGLE_API_KEY)}")

VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")

GOOGLE_SB_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
VIRUSTOTAL_URL = "https://www.virustotal.com/api/v3/urls"
PHISHTANK_URL = "https://checkurl.phishtank.com/checkurl/"

MAX_RETRIES = 3
TIMEOUT = 10


def check_blacklists(url: str) -> dict:
    """
    Checks a URL against PhishTank (free), Google Safe Browsing, and VirusTotal.
    The latter two only run if API keys are configured in .env.
    sources_skipped is an internal diagnostic field — not shown to users.
    """
    flags: list[str] = []
    risk: int = 0
    sources_checked: list[str] = []
    sources_flagged: list[str] = []
    sources_skipped: list[str] = []

    # PhishTank — free, no key needed
    phish_result = _check_phishtank(url)
    sources_checked.append("PhishTank")

    if phish_result.get("flagged"):
        risk = 60
        flags.append("CONFIRMED PHISHING URL in PhishTank database — do not visit or donate to this website")
        sources_flagged.append("PhishTank")
        logger.warning("PhishTank confirmed phishing: %s", url)
    elif phish_result.get("error"):
        logger.debug("PhishTank check failed: %s", phish_result["error"])

    # Google Safe Browsing — optional, requires API key
    if GOOGLE_API_KEY and risk < 60:
        google_result = _check_google_safe_browsing(url)
        sources_checked.append("Google Safe Browsing")
        if google_result.get("flagged"):
            risk = 60
            flags.append(f"FLAGGED by Google Safe Browsing: {google_result.get('threat_type', 'dangerous content')}")
            sources_flagged.append("Google Safe Browsing")
        elif google_result.get("error"):
            logger.warning("Google Safe Browsing failed for %s: %s", url, google_result["error"])
    elif not GOOGLE_API_KEY:
        logger.debug("Google Safe Browsing skipped — key not set")
        sources_skipped.append("Google Safe Browsing (no API key configured)")

    # VirusTotal — optional, requires API key
    if VIRUSTOTAL_API_KEY and risk < 60:
        vt_result = _check_virustotal(url)
        sources_checked.append("VirusTotal")
        if vt_result.get("flagged"):
            malicious = vt_result.get("malicious_count", 0)
            risk = min(60, risk + (malicious * 5))
            flags.append(f"Flagged by {malicious} security engines on VirusTotal")
            sources_flagged.append("VirusTotal")
        elif vt_result.get("error"):
            logger.warning("VirusTotal failed for %s: %s", url, vt_result["error"])
    elif not VIRUSTOTAL_API_KEY:
        logger.debug("VirusTotal skipped — key not set")
        sources_skipped.append("VirusTotal (no API key configured)")

    return {
        "risk_contribution": risk,
        "flags": flags,
        "sources_checked": sources_checked,
        "sources_flagged": sources_flagged,
        "sources_skipped": sources_skipped,
        "is_blacklisted": len(sources_flagged) > 0,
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
            continue
        except Exception as exc:
            return {"flagged": False, "error": str(exc)}
    return {"flagged": False, "error": f"PhishTank failed after {MAX_RETRIES} attempts"}


def _check_google_safe_browsing(url: str) -> dict:
    for attempt in range(MAX_RETRIES):
        try:
            payload = {
                "client": {"clientId": "verity-scanner", "clientVersion": "1.0"},
                "threatInfo": {
                    "threatTypes": [
                        "MALWARE",
                        "SOCIAL_ENGINEERING",
                        "UNWANTED_SOFTWARE",
                        "POTENTIALLY_HARMFUL_APPLICATION",
                    ],
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [{"url": url}],
                },
            }

            response = requests.post(
                f"{GOOGLE_SB_URL}?key={GOOGLE_API_KEY}",
                json=payload,
                timeout=TIMEOUT,
            )

            logger.warning("Safe Browsing status: %s", response.status_code)
            logger.warning("Safe Browsing body: %s", response.text)

            if response.status_code == 200:
                data = response.json()
                if "matches" in data and data["matches"]:
                    return {
                        "flagged": True,
                        "threat_type": data["matches"][0].get("threatType", "Unknown threat"),
                    }
                return {"flagged": False}

            return {
                "flagged": False,
                "error": f"HTTP {response.status_code}: {response.text}",
            }

        except requests.exceptions.Timeout:
            if attempt < MAX_RETRIES - 1:
                time.sleep(1)
            continue
        except Exception as exc:
            return {"flagged": False, "error": str(exc)}

    return {"flagged": False, "error": f"Google Safe Browsing failed after {MAX_RETRIES} attempts"}


def _check_virustotal(url: str) -> dict:
    import base64

    for attempt in range(MAX_RETRIES):
        try:
            url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
            response = requests.get(
                f"{VIRUSTOTAL_URL}/{url_id}",
                headers={"x-apikey": VIRUSTOTAL_API_KEY},
                timeout=TIMEOUT,
            )
            if response.status_code == 200:
                stats = response.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                malicious = stats.get("malicious", 0)
                suspicious = stats.get("suspicious", 0)
                return {
                    "flagged": (malicious + suspicious) >= 3,
                    "malicious_count": malicious,
                    "suspicious_count": suspicious,
                }
            if response.status_code == 404:
                return {"flagged": False, "malicious_count": 0, "suspicious_count": 0}
        except requests.exceptions.Timeout:
            if attempt < MAX_RETRIES - 1:
                time.sleep(1)
            continue
        except Exception as exc:
            return {"flagged": False, "error": str(exc)}

    return {"flagged": False, "error": f"VirusTotal failed after {MAX_RETRIES} attempts"}