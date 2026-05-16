import re

from app.services.database_service import get_known_scam_wallet_docs
from app.utils.logger import get_logger

# module-level logger for all crypto checker events
logger = get_logger(__name__)

# regex patterns for detecting Bitcoin, Ethereum and Tron wallet addresses in page text
WALLET_PATTERNS = {
    "bitcoin":  r"\b(1|3|bc1)[a-zA-HJ-NP-Z0-9]{25,62}\b",
    "ethereum": r"\b0x[a-fA-F0-9]{40}\b",
    "tron":     r"\bT[a-zA-HJ-NP-Z0-9]{33}\b",
}

# multipliers applied to the base risk score based on the wallet's risk level in the database
RISK_LEVEL_MULTIPLIERS = {
    "critical": 1.5,
    "high":     1.0,
    "medium":   0.7,
    "low":      0.4,
}


def check_crypto_wallets(text: str) -> dict:
    # scans page text for cryptocurrency wallet addresses and checks them against the known scam wallet database
    if not text:
        return {"wallets_found": [], "known_scam": False, "risk_contribution": 0, "flags": []}

    wallets_found: list[dict] = []
    for currency, pattern in WALLET_PATTERNS.items():
        for match in re.findall(pattern, text):
            # record the currency type and matched address for downstream checks
            wallets_found.append({"currency": currency, "address": match})

    # return early with zero risk if no wallet addresses were found on the page
    if not wallets_found:
        return {"wallets_found": [], "known_scam": False, "risk_contribution": 0, "flags": []}

    logger.debug("crypto_checker found %d wallet address(es)", len(wallets_found))

    try:
        # load all known scam wallet documents from Firestore for comparison
        scam_docs = get_known_scam_wallet_docs()
        # build a lowercase lookup dict keyed by wallet address for fast matching
        known_map: dict[str, dict] = {
            doc.get("wallet_address", "").lower(): doc
            for doc in scam_docs
            if doc.get("wallet_address")
        }
    except Exception as exc:
        # if the database is unavailable continue with an empty map rather than crashing
        logger.error("crypto_checker could not load scam wallet docs: %s", exc)
        known_map = {}

    flags: list[str] = []
    risk: int = 0
    known_scam: bool = False

    for wallet in wallets_found:
        # check if this wallet address appears in the known scam database
        scam_doc = known_map.get(wallet["address"].lower())

        if scam_doc:
            known_scam     = True
            reported_count = scam_doc.get("reported_count", 1)
            risk_level     = scam_doc.get("risk_level", "High").lower()
            source         = scam_doc.get("source", "Unknown")
            currency_name  = scam_doc.get("currency", wallet["currency"]).upper()
            blockchain     = scam_doc.get("blockchain", "Unknown")

            # assign a higher base score to wallets reported more frequently
            if reported_count > 100:
                base_score = 60
            elif reported_count > 20:
                base_score = 45
            else:
                base_score = 30

            # apply the risk level multiplier to the base score
            multiplier  = RISK_LEVEL_MULTIPLIERS.get(risk_level, 1.0)
            wallet_risk = int(base_score * multiplier)
            # keep the highest risk score across all matched wallets
            risk = max(risk, wallet_risk)

            # include wallet details in the flag but truncate the address for readability
            flags.append(
                f"Known scam {currency_name} ({blockchain}) wallet detected — "
                f"reported {reported_count} times via {source} "
                f"(risk level: {risk_level.title()}): {wallet['address'][:12]}..."
            )
            logger.warning(
                "Scam wallet match: %s... currency=%s reported=%d",
                wallet["address"][:12], currency_name, reported_count,
            )

    if not known_scam:
        # apply a lower risk score for unverified wallets not in the scam database
        risk = 20
        # flag unverified wallets as suspicious since legitimate charities rarely use direct wallet donations
        flags.append(
            f"Unverified cryptocurrency wallet found on this page "
            f"({len(wallets_found)} address(es) — legitimate charities rarely "
            f"request cryptocurrency donations directly via a wallet address)"
        )

    return {
        "wallets_found":     wallets_found,
        "known_scam":        known_scam,
        # cap the total crypto risk contribution at 60 regardless of wallet count
        "risk_contribution": min(60, risk),
        "flags":             flags,
    }