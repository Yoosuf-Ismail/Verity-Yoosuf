import re

from app.services.database_service import get_known_scam_wallet_docs
from app.utils.logger import get_logger

logger = get_logger(__name__)

# Regex patterns for each supported cryptocurrency 
# These cover the most commonly abused cryptocurrencies in donation scams.
WALLET_PATTERNS = {
    "bitcoin":  r"\b(1|3|bc1)[a-zA-HJ-NP-Z0-9]{25,62}\b",
    "ethereum": r"\b0x[a-fA-F0-9]{40}\b",
    "tron":     r"\bT[a-zA-HJ-NP-Z0-9]{33}\b",
}

# Risk level multipliers
# A wallet flagged as 'Critical' should penalise the score more than 'Low'.
RISK_LEVEL_MULTIPLIERS = {
    "critical": 1.5,
    "high":     1.0,
    "medium":   0.7,
    "low":      0.4,
}


def check_crypto_wallets(text: str) -> dict:
    # Scans page text for cryptocurrency wallet addresses and checks them
    # against the known scam wallet database in Firestore.

    if not text:
        return {
            "wallets_found":     [],
            "known_scam":        False,
            "risk_contribution": 0,
            "flags":             [],
        }

    # Step 1: Extract all wallet addresses from page text
    wallets_found: list[dict] = []
    for currency, pattern in WALLET_PATTERNS.items():
        matches = re.findall(pattern, text)
        for match in matches:
            wallets_found.append({"currency": currency, "address": match})

    if not wallets_found:
        return {
            "wallets_found":     [],
            "known_scam":        False,
            "risk_contribution": 0,
            "flags":             [],
        }

    logger.debug(
        "crypto_checker found %d wallet address(es) on page", len(wallets_found)
    )

    # Step 2: Load scam wallet database from Firestore
    try:
        scam_docs = get_known_scam_wallet_docs()
        # Build a lookup map keyed on lowercase wallet address
        known_map: dict[str, dict] = {
            doc.get("wallet_address", "").lower(): doc
            for doc in scam_docs
            if doc.get("wallet_address")
        }
    except Exception as exc:
        logger.error("crypto_checker could not load scam wallet docs: %s", exc)
        known_map = {}

    # Step 3: Check each found wallet against the scam database
    flags: list[str] = []
    risk: int = 0
    known_scam: bool = False

    for wallet in wallets_found:
        scam_doc = known_map.get(wallet["address"].lower())

        if scam_doc:
            known_scam = True

            # Extract all enrichment fields from the Firestore document
            reported_count = scam_doc.get("reported_count", 1)
            risk_level     = scam_doc.get("risk_level", "High").lower()
            source         = scam_doc.get("source", "Unknown")
            currency_name  = scam_doc.get("currency", wallet["currency"]).upper()
            blockchain     = scam_doc.get("blockchain", "Unknown")

            # Base score scaled by how many times this wallet was reported
            if reported_count > 100:
                base_score = 60
            elif reported_count > 20:
                base_score = 45
            else:
                base_score = 30

            # Multiply by risk_level weight
            multiplier = RISK_LEVEL_MULTIPLIERS.get(risk_level, 1.0)
            wallet_risk = int(base_score * multiplier)
            risk = max(risk, wallet_risk)  # Use the highest single wallet score

            flags.append(
                f"KNOWN SCAM {currency_name} ({blockchain}) wallet detected — "
                f"reported {reported_count} times via {source} "
                f"(risk level: {risk_level.title()}): "
                f"{wallet['address'][:12]}..."
            )
            logger.warning(
                "Scam wallet match: address=%s... currency=%s reported=%d source=%s",
                wallet["address"][:12], currency_name, reported_count, source,
            )

    # Step 4: Handle wallets found but not in scam database
    if not known_scam:
        # Not confirmed scam, but unverified crypto requests are still suspicious.
        # Legitimate charities do not typically request crypto donations.
        risk = 15
        flags.append(
            f"Unverified cryptocurrency wallet found on page "
            f"({len(wallets_found)} address(es) detected — legitimate charities "
            f"rarely request cryptocurrency donations directly on their website)"
        )

    return {
        "wallets_found":     wallets_found,
        "known_scam":        known_scam,
        "risk_contribution": min(60, risk),
        "flags":             flags,
    }