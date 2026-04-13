import os
import time
import requests

from app.utils.logger import get_logger

logger = get_logger(__name__)

# API configuration

GOOGLE_API_KEY     = os.getenv("GOOGLE_SAFE_BROWSING_KEY", "")
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")

# API endpoint URLs 
GOOGLE_SB_URL    = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
VIRUSTOTAL_URL   = "https://www.virustotal.com/api/v3/urls"
PHISHTANK_URL    = "https://checkurl.phishtank.com/checkurl/"

#Retry configuration
MAX_RETRIES = 3
TIMEOUT     = 10  # seconds per request


def check_blacklists(url: str) -> dict:
   #Checks a URL against multiple threat intelligence sources.

    flags:           list[str] = []
    risk:            int       = 0
    sources_checked: list[str] = []
    sources_flagged: list[str] = []
    sources_skipped: list[str] = []

    # Check 1: PhishTank
    phish_result = _check_phishtank(url)
    sources_checked.append("PhishTank")

    if phish_result.get("flagged"):
        risk = 60
        flags.append(
            "CONFIRMED PHISHING URL in PhishTank database — "
            "do not visit or donate to this website"
        )
        sources_flagged.append("PhishTank")
        logger.warning("PhishTank confirmed phishing URL: %s", url)
    elif phish_result.get("error"):
        flags.append(
            f"PhishTank check could not be completed: {phish_result['error']}"
        )
        logger.debug("PhishTank check failed: %s", phish_result["error"])

    # Check 2: Google Safe Browsing
    if GOOGLE_API_KEY and risk < 60:
        google_result = _check_google_safe_browsing(url)
        sources_checked.append("Google Safe Browsing")

        if google_result.get("flagged"):
            risk = 60
            threat_type = google_result.get("threat_type", "dangerous content")
            flags.append(f"FLAGGED by Google Safe Browsing: {threat_type}")
            sources_flagged.append("Google Safe Browsing")
        elif google_result.get("error"):
            # Internal error gets logged only, don't display to user
            logger.warning(
                "Google Safe Browsing check failed for %s: %s",
                url, google_result["error"],
            )
    else:
        if not GOOGLE_API_KEY:
            # Internal config detail gets logged only, never add to user-facing flags
            logger.debug(
                "Google Safe Browsing skipped for %s — "
                "GOOGLE_SAFE_BROWSING_KEY not set", url
            )
            sources_skipped.append("Google Safe Browsing (no API key configured)")

    # Check 3: VirusTotal
    if VIRUSTOTAL_API_KEY and risk < 60:
        vt_result = _check_virustotal(url)
        sources_checked.append("VirusTotal")

        if vt_result.get("flagged"):
            malicious = vt_result.get("malicious_count", 0)
            risk      = min(60, risk + (malicious * 5))
            flags.append(
                f"Flagged by {malicious} security engines on VirusTotal"
            )
            sources_flagged.append("VirusTotal")
        elif vt_result.get("error"):
            logger.warning(
                "VirusTotal check failed for %s: %s", url, vt_result["error"]
            )
    else:
        if not VIRUSTOTAL_API_KEY:
            logger.debug(
                "VirusTotal skipped for %s — VIRUSTOTAL_API_KEY not set", url
            )
            sources_skipped.append("VirusTotal (no API key configured)")

    return {
        "risk_contribution": risk,
        "flags":             flags,
        "sources_checked":   sources_checked,
        "sources_flagged":   sources_flagged,
        "sources_skipped":   sources_skipped,
        "is_blacklisted":    len(sources_flagged) > 0,
    }


def _check_phishtank(url: str) -> dict:
   # Checks a URL against the PhishTank phishing database.

    for attempt in range(MAX_RETRIES):
        try:
            response = requests.post(
                PHISHTANK_URL,
                data={
                    "url":    url,
                    "format": "json",
                },
                headers={
                    "User-Agent": "phishtank/verity-scanner",
                },
                timeout=TIMEOUT,
            )

            if response.status_code == 200:
                data        = response.json()
                results     = data.get("results", {})
                in_database = results.get("in_database", False)
                valid       = results.get("valid", False)
                return {"flagged": in_database and valid}

            if response.status_code == 509:
                logger.warning(
                    "PhishTank rate limited (attempt %d/%d)",
                    attempt + 1, MAX_RETRIES,
                )
                time.sleep(2 ** attempt)
                continue

        except requests.exceptions.Timeout:
            logger.debug(
                "PhishTank timeout (attempt %d/%d)", attempt + 1, MAX_RETRIES
            )
            if attempt < MAX_RETRIES - 1:
                time.sleep(1)
            continue
        except Exception as exc:
            logger.debug("PhishTank error: %s", exc)
            return {"flagged": False, "error": str(exc)}

    return {
        "flagged": False,
        "error":   f"PhishTank check failed after {MAX_RETRIES} attempts",
    }


def _check_google_safe_browsing(url: str) -> dict:
    # Checks a URL against Google Safe Browsing v4 API.

    for attempt in range(MAX_RETRIES):
        try:
            payload = {
                "client": {
                    "clientId":      "verity-scanner",
                    "clientVersion": "1.0",
                },
                "threatInfo": {
                    "threatTypes": [
                        "MALWARE",
                        "SOCIAL_ENGINEERING",
                        "UNWANTED_SOFTWARE",
                        "POTENTIALLY_HARMFUL_APPLICATION",
                    ],
                    "platformTypes":     ["ANY_PLATFORM"],
                    "threatEntryTypes":  ["URL"],
                    "threatEntries":     [{"url": url}],
                },
            }

            response = requests.post(
                f"{GOOGLE_SB_URL}?key={GOOGLE_API_KEY}",
                json=payload,
                timeout=TIMEOUT,
            )

            if response.status_code == 200:
                data = response.json()
                if "matches" in data and data["matches"]:
                    threat_type = data["matches"][0].get(
                        "threatType", "Unknown threat"
                    )
                    return {"flagged": True, "threat_type": threat_type}
                return {"flagged": False}

            if response.status_code == 400:
                logger.error(
                    "Google Safe Browsing API key may be invalid: %s",
                    response.text,
                )
                return {"flagged": False, "error": "Invalid API key or request"}

        except requests.exceptions.Timeout:
            logger.debug(
                "Google Safe Browsing timeout (attempt %d/%d)",
                attempt + 1, MAX_RETRIES,
            )
            if attempt < MAX_RETRIES - 1:
                time.sleep(1)
            continue
        except Exception as exc:
            logger.debug("Google Safe Browsing error: %s", exc)
            return {"flagged": False, "error": str(exc)}

    return {
        "flagged": False,
        "error":   f"Google Safe Browsing failed after {MAX_RETRIES} attempts",
    }


def _check_virustotal(url: str) -> dict:
    # Checks a URL against VirusTotal's aggregated engine database.

    import base64

    for attempt in range(MAX_RETRIES):
        try:
            url_id   = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
            headers  = {"x-apikey": VIRUSTOTAL_API_KEY}

            response = requests.get(
                f"{VIRUSTOTAL_URL}/{url_id}",
                headers=headers,
                timeout=TIMEOUT,
            )

            if response.status_code == 200:
                data     = response.json()
                stats    = (
                    data.get("data", {})
                    .get("attributes", {})
                    .get("last_analysis_stats", {})
                )
                malicious  = stats.get("malicious", 0)
                suspicious = stats.get("suspicious", 0)
                total      = malicious + suspicious

                return {
                    "flagged":          total >= 3,
                    "malicious_count":  malicious,
                    "suspicious_count": suspicious,
                }

            if response.status_code == 404:
                return {"flagged": False, "malicious_count": 0, "suspicious_count": 0}

        except requests.exceptions.Timeout:
            logger.debug(
                "VirusTotal timeout (attempt %d/%d)", attempt + 1, MAX_RETRIES
            )
            if attempt < MAX_RETRIES - 1:
                time.sleep(1)
            continue
        except Exception as exc:
            logger.debug("VirusTotal error: %s", exc)
            return {"flagged": False, "error": str(exc)}

    return {
        "flagged": False,
        "error":   f"VirusTotal check failed after {MAX_RETRIES} attempts",
    }