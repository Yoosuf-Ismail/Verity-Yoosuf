from functools import lru_cache
import json
from pathlib import Path
from typing import Any

CONFIG_DIR = Path(__file__).resolve().parents[2] / "config_data"


# Safe fallback defaults so the app does not crash if a config file is missing
_FALLBACKS: dict[str, Any] = {
    "suspicious_tlds.json": {
        "items": [
            ".xyz", ".top", ".click", ".site", ".online", ".live",
            ".buzz", ".monster", ".work", ".support", ".help",
            ".charity", ".rest", ".fit", ".tokyo", ".icu"
        ]
    },
    "suspicious_registrars.json": {
        "items": [
            "namecheap", "godaddy", "publicdomainregistry",
            "namebright", "registrar.eu", "enom", "name.com", "dynadot"
        ]
    },
    "suspicious_hosting_providers.json": {
        "items": [
            "000webhost", "infinityfree", "awardspace", "byethost",
            "freehosting", "x10hosting", "weebly", "wix",
            "wordpress", "blogspot", "github.io", "pages.dev",
            "vercel.app", "netlify.app"
        ]
    },
    "hosting_platforms.json": {
        "platforms": [
            "wixsite.com", "wixstudio.com", "wix.com",
            "squarespace.com", "webflow.io", "webflow.com",
            "wordpress.com", "blogger.com", "blogspot.com",
            "weebly.com", "godaddysites.com", "sites.google.com",
            "github.io", "netlify.app", "vercel.app",
            "carrd.co", "strikingly.com", "jimdo.com", "pages.dev"
        ],
        "low_suspicion_platforms": [
            "github.io", "netlify.app", "vercel.app", "pages.dev"
        ],
        "high_risk_keywords": [
            "donate", "donation", "relief", "aid", "fund", "charity",
            "support", "emergency", "appeal", "help", "rescue",
            "victims", "gaza", "ukraine", "palestine",
            "earthquake", "flood"
        ],
        "medium_risk_keywords": [
            "official", "global", "international",
            "community", "project", "mission", "campaign"
        ]
    },
    "title_brand_checks.json": {
        "items": [
            {"keyword": "ledger", "canonical_domain": "ledger.com"},
            {"keyword": "metamask", "canonical_domain": "metamask.io"},
            {"keyword": "coinbase", "canonical_domain": "coinbase.com"},
            {"keyword": "paypal", "canonical_domain": "paypal.com"},
            {"keyword": "stripe", "canonical_domain": "stripe.com"},
            {"keyword": "unicef", "canonical_domain": "unicef.org"},
            {"keyword": "red cross", "canonical_domain": "redcross.org"},
            {"keyword": "oxfam", "canonical_domain": "oxfam.org"},
            {"keyword": "save the children", "canonical_domain": "savethechildren.org"}
        ]
    },
    "transparency_terms.json": {
        "items": [
            "annual report", "financial statements", "audited accounts",
            "independent auditor", "safeguarding policy", "complaints procedure",
            "gift aid", "fundraising regulator", "board of directors",
            "trustees", "tax exempt", "charity registration", "registered charity"
        ]
    },
    "urgency_phrases.json": {
        "urgency": [
            "urgent", "act now", "immediately", "right now", "limited time",
            "before it's too late", "today only", "last chance"
        ],
        "payment_pressure": [
            "send money now", "wire transfer", "bank transfer", "gift card",
            "crypto donation", "bitcoin donation", "pay immediately"
        ],
        "emotional": [
            "save lives", "children are suffering", "they will die",
            "families need you", "innocent victims"
        ],
        "false_legitimacy": [
            "official donation page", "verified charity", "government approved",
            "100% trusted", "fully certified"
        ]
    },
}


def _load_json(filename: str) -> Any:
    path = CONFIG_DIR / filename

    if not path.exists():
        fallback = _FALLBACKS.get(filename)
        if fallback is not None:
            print(f"[WARNING] Missing config file: {path} — using built-in fallback.")
            return fallback
        raise FileNotFoundError(
            f"Missing config file: {path}. "
            f"Create '{filename}' inside the project-root config_data folder."
        )

    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def reload_all_configs() -> None:
    _get.cache_clear()


@lru_cache(maxsize=None)
def _get(filename: str) -> Any:
    return _load_json(filename)


def _as_list(data: Any) -> list:
    """
    Supports either:
    1. {"items": [...]}
    2. [...]
    """
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        items = data.get("items")
        if isinstance(items, list):
            return items
    return []


def get_suspicious_tlds() -> list[str]:
    return _as_list(_get("suspicious_tlds.json"))


def get_suspicious_registrars() -> list[str]:
    return _as_list(_get("suspicious_registrars.json"))


def get_suspicious_hosting_providers() -> list[str]:
    return _as_list(_get("suspicious_hosting_providers.json"))


def get_hosting_platform_config() -> dict:
    data = _get("hosting_platforms.json")
    return data if isinstance(data, dict) else _FALLBACKS["hosting_platforms.json"]


def get_title_brand_checks() -> list[dict]:
    data = _get("title_brand_checks.json")
    return _as_list(data)


def get_transparency_terms() -> list[str]:
    return _as_list(_get("transparency_terms.json"))


def get_urgency_phrases() -> dict:
    data = _get("urgency_phrases.json")
    return data if isinstance(data, dict) else _FALLBACKS["urgency_phrases.json"]