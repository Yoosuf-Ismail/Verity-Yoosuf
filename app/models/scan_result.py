from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass
class ScanResult:

    # ── Core identity ─────────────────────────────────────────────────────────
    url: str
    domain: str

    # ── Verdict ───────────────────────────────────────────────────────────────
    score: int
    verdict: str
    verdict_message: str
    confidence: str

    # ── Risk detail ───────────────────────────────────────────────────────────
    flags: list[str] = field(default_factory=list)
    breakdown: dict[str, int] = field(default_factory=dict)

    # ── Ownership ─────────────────────────────────────────────────────────────
    user_id: str = "guest"
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    # ── Scan metadata ─────────────────────────────────────────────────────────
    scan_id: str | None = None
    scan_status: str = "complete"
    warning_codes: list[str] = field(default_factory=list)
    cross_module_notes: list[str] = field(default_factory=list)
    user_report_warning: str | None = None

    # ── Crisis context ────────────────────────────────────────────────────────
    matched_crisis: str | None = None
    matched_crisis_id: str | None = None

    # ── Charity context ───────────────────────────────────────────────────────
    is_verified_charity: Any = None
    show_charities: bool = False
    charity_context: str = "none"
    verified_charities: list[dict] = field(default_factory=list)

    # ── Display helpers ───────────────────────────────────────────────────────
    disclaimer: str = ""
    page_title: str = ""
    scrape_error: str | None = None

    # ── Nested detail block ───────────────────────────────────────────────────
    details: dict = field(default_factory=dict)

    # ── Surfaced SSL fields (previously buried in ssl_result) ─────────────────
    # ssl_issuer: the Certificate Authority that issued the cert, e.g.
    #   "Let's Encrypt", "DigiCert Inc", "Google Trust Services".
    #   Shown in the SSL card sub-line so users see who issued the cert,
    #   not just whether it's valid.
    ssl_issuer: str | None = None

    # cert_age_days: how many days ago the certificate was issued.
    #   A cert issued 2 days ago on a charity domain is a strong signal
    #   the site was just created.  Previously only used for scoring;
    #   now surfaced so the frontend can display "Cert 2d old".
    cert_age_days: int | None = None

    # ── Surfaced similarity fields (previously buried in similarity_result) ───
    # similarity_percent: 0–100 fuzzy match against the nearest trusted charity
    #   domain. Previously the frontend only had risk_contribution (a score),
    #   with no way to show "85% match". Now surfaced directly.
    similarity_percent: float = 0.0

    # similarity_best_match: the domain that produced the highest similarity
    #   score, e.g. "unicef.org". Lets the frontend say "Similar to unicef.org"
    #   instead of a generic flag string.
    similarity_best_match: str | None = None

    # ── Surfaced crypto fields (previously buried in crypto_result) ───────────
    # wallet_count: number of cryptocurrency wallet addresses found on the page.
    #   Previously the frontend could only show "NONE" or a generic flag;
    #   now it can show "2 wallets" with the count from the backend.
    wallet_count: int = 0

    # ─────────────────────────────────────────────────────────────────────────

    @staticmethod
    def from_dict(data: dict) -> "ScanResult":
        """
        Creates a ScanResult from a raw Firestore document dictionary.

        Normalises the legacy "SAFE" verdict to "VERY_LOW_RISK" on read so
        callers never encounter the old 2-tier string.

        Also reads the five new surfaced fields.  Defaults are safe: None /
        0.0 / 0 so documents written before the scan_routes update (which
        won't have these keys) still deserialise cleanly.
        """
        raw_verdict = data.get("verdict", "VERY_LOW_RISK")
        if raw_verdict == "SAFE":
            raw_verdict = "VERY_LOW_RISK"

        return ScanResult(
            url=data.get("url", ""),
            domain=data.get("domain", ""),
            score=data.get("score", 0),
            verdict=raw_verdict,
            verdict_message=data.get("verdict_message", ""),
            confidence=data.get("confidence", "low"),
            flags=data.get("flags", []),
            breakdown=data.get("breakdown", {}),
            user_id=data.get("user_id", "guest"),
            timestamp=data.get("timestamp", ""),
            scan_id=data.get("scan_id"),
            scan_status=data.get("scan_status", "complete"),
            warning_codes=data.get("warning_codes", []),
            cross_module_notes=data.get("cross_module_notes", []),
            user_report_warning=data.get("user_report_warning"),
            matched_crisis=data.get("matched_crisis"),
            matched_crisis_id=data.get("matched_crisis_id"),
            is_verified_charity=data.get("is_verified_charity"),
            show_charities=data.get("show_charities", False),
            charity_context=data.get("charity_context", "none"),
            verified_charities=data.get("verified_charities", []),
            disclaimer=data.get("disclaimer", ""),
            page_title=data.get("page_title", ""),
            scrape_error=data.get("scrape_error"),
            details=data.get("details", {}),
            # ── New surfaced fields ──────────────────────────────────────────
            ssl_issuer=data.get("ssl_issuer"),
            cert_age_days=data.get("cert_age_days"),
            similarity_percent=float(data.get("similarity_percent") or 0.0),
            similarity_best_match=data.get("similarity_best_match"),
            wallet_count=int(data.get("wallet_count") or 0),
        )

    def to_dict(self) -> dict:
        """
        Serialises this ScanResult to a plain dictionary for Firestore storage.

        All five new fields are included so a read-modify-write cycle never
        drops them from the stored document.
        """
        return {
            "url":                  self.url,
            "domain":               self.domain,
            "score":                self.score,
            "verdict":              self.verdict,
            "verdict_message":      self.verdict_message,
            "confidence":           self.confidence,
            "flags":                self.flags,
            "breakdown":            self.breakdown,
            "user_id":              self.user_id,
            "timestamp":            self.timestamp,
            "scan_id":              self.scan_id,
            "scan_status":          self.scan_status,
            "warning_codes":        self.warning_codes,
            "cross_module_notes":   self.cross_module_notes,
            "user_report_warning":  self.user_report_warning,
            "matched_crisis":       self.matched_crisis,
            "matched_crisis_id":    self.matched_crisis_id,
            "is_verified_charity":  self.is_verified_charity,
            "show_charities":       self.show_charities,
            "charity_context":      self.charity_context,
            "verified_charities":   self.verified_charities,
            "disclaimer":           self.disclaimer,
            "page_title":           self.page_title,
            "scrape_error":         self.scrape_error,
            "details":              self.details,
            # ── New surfaced fields ──────────────────────────────────────────
            "ssl_issuer":           self.ssl_issuer,
            "cert_age_days":        self.cert_age_days,
            "similarity_percent":   self.similarity_percent,
            "similarity_best_match": self.similarity_best_match,
            "wallet_count":         self.wallet_count,
        }