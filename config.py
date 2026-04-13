
import os
from dotenv import load_dotenv

load_dotenv()


class Config:
    """Base configuration shared by all environments."""

    # ── Flask ──────────────────────────────────────────────────────────────
    SECRET_KEY: str = os.getenv("SECRET_KEY", "change-me-in-production")
    DEBUG: bool = False
    TESTING: bool = False

    # ── Firebase ───────────────────────────────────────────────────────────
    FIREBASE_CREDENTIALS_PATH: str = os.getenv("FIREBASE_CREDENTIALS_PATH", "")

    # ── External API Keys ──────────────────────────────────────────────────
    GOOGLE_SAFE_BROWSING_KEY: str = os.getenv("GOOGLE_SAFE_BROWSING_KEY", "")
    VIRUSTOTAL_API_KEY: str = os.getenv("VIRUSTOTAL_API_KEY", "")
    OPENAI_API_KEY: str = os.getenv("OPENAI_API_KEY", "")

    # ── Rate Limiting ──────────────────────────────────────────────────────
    # Satisfies: "rate limiting of no more than 60 scan requests per user per hour"
    RATE_LIMIT_SCANS_PER_HOUR: int = int(os.getenv("RATE_LIMIT_SCANS_PER_HOUR", "60"))

    # ── Request Timeouts ───────────────────────────────────────────────────
    # Satisfies: "10-second timeout and 3-try retry logic for external API calls"
    REQUEST_TIMEOUT_SECONDS: int = int(os.getenv("REQUEST_TIMEOUT_SECONDS", "10"))
    REQUEST_RETRY_ATTEMPTS: int = int(os.getenv("REQUEST_RETRY_ATTEMPTS", "3"))

    # ── Scan Performance ───────────────────────────────────────────────────
    # Satisfies: "scan results within 20 seconds under normal network conditions"
    SCRAPE_TIMEOUT_SECONDS: int = int(os.getenv("SCRAPE_TIMEOUT_SECONDS", "15"))

    # ── Risk Score Thresholds ──────────────────────────────────────────────
    # Satisfies: "allow detection scoring weights to be configurable"
    RISK_THRESHOLD_HIGH: int = int(os.getenv("RISK_THRESHOLD_HIGH", "40"))
    RISK_THRESHOLD_SUSPICIOUS: int = int(os.getenv("RISK_THRESHOLD_SUSPICIOUS", "20"))

    # ── Domain Age Thresholds (days) ───────────────────────────────────────
    # Satisfies: "domains registered after 30 days being flagged as suspicious"
    DOMAIN_AGE_HIGH_RISK_DAYS: int = int(os.getenv("DOMAIN_AGE_HIGH_RISK_DAYS", "30"))
    DOMAIN_AGE_SUSPICIOUS_DAYS: int = int(os.getenv("DOMAIN_AGE_SUSPICIOUS_DAYS", "90"))
    DOMAIN_AGE_CAUTION_DAYS: int = int(os.getenv("DOMAIN_AGE_CAUTION_DAYS", "180"))

    # ── Scoring Weights (max contribution per module) ──────────────────────
    MAX_SSL_SCORE: int = int(os.getenv("MAX_SSL_SCORE", "25"))
    MAX_DOMAIN_SCORE: int = int(os.getenv("MAX_DOMAIN_SCORE", "30"))
    MAX_CRYPTO_SCORE: int = int(os.getenv("MAX_CRYPTO_SCORE", "60"))
    MAX_URGENCY_SCORE: int = int(os.getenv("MAX_URGENCY_SCORE", "30"))
    MAX_URL_SCORE: int = int(os.getenv("MAX_URL_SCORE", "30"))
    MAX_BLACKLIST_SCORE: int = int(os.getenv("MAX_BLACKLIST_SCORE", "60"))
    MAX_ORG_INFO_SCORE: int = int(os.getenv("MAX_ORG_INFO_SCORE", "15"))

    # ── Domain Similarity Thresholds ───────────────────────────────────────
    SIMILARITY_HIGH_RISK: int = int(os.getenv("SIMILARITY_HIGH_RISK", "95"))
    SIMILARITY_SUSPICIOUS: int = int(os.getenv("SIMILARITY_SUSPICIOUS", "75"))
    SIMILARITY_CAUTION: int = int(os.getenv("SIMILARITY_CAUTION", "55"))

    # ── Crisis Timeline (days after crisis = suspicious) ───────────────────
    CRISIS_REGISTRATION_WINDOW_DAYS: int = int(
        os.getenv("CRISIS_REGISTRATION_WINDOW_DAYS", "0")
    )


class DevelopmentConfig(Config):
    """Development environment — verbose logging, debug mode on."""
    DEBUG = True


class ProductionConfig(Config):
    """Production environment — debug off, stricter settings."""
    DEBUG = False


class TestingConfig(Config):
    """Testing environment — used by pytest."""
    TESTING = True
    DEBUG = True


# Map string names to config classes — used by create_app()
config_map = {
    "development": DevelopmentConfig,
    "production": ProductionConfig,
    "testing": TestingConfig,
    "default": DevelopmentConfig,
}