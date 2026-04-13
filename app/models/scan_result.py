from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

@dataclass
class ScanResult:
    #Represents a completed scan result stored in Firestore.

    url: str
    domain: str
    score: int
    verdict: str
    verdict_message: str
    confidence: str
    flags: list[str] = field(default_factory=list)
    breakdown: dict[str, int] = field(default_factory=dict)
    user_id: str = "guest"
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    scan_id: str | None = None
    matched_crisis: str | None = None
    matched_crisis_id: str | None = None
    is_verified_charity: Any = None
    show_charities: bool = False
    charity_context: str = "none"
    verified_charities: list[dict] = field(default_factory=list)
    disclaimer: str = ""
    page_title: str = ""
    scrape_error: str | None = None
    details: dict = field(default_factory=dict)

    @staticmethod
    def from_dict(data: dict) -> "ScanResult":
        #Creates a ScanResult from a raw Firestore document dictionary.

        return ScanResult(
            url=data.get("url", ""),
            domain=data.get("domain", ""),
            score=data.get("score", 0),
            verdict=data.get("verdict", "SAFE"),
            verdict_message=data.get("verdict_message", ""),
            confidence=data.get("confidence", "low"),
            flags=data.get("flags", []),
            breakdown=data.get("breakdown", {}),
            user_id=data.get("user_id", "guest"),
            timestamp=data.get("timestamp", ""),
            scan_id=data.get("scan_id"),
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
        )

    def to_dict(self) -> dict:
        #Serialises this ScanResult to a plain dictionary for Firestore storage.
        
        return {
            "url":               self.url,
            "domain":            self.domain,
            "score":             self.score,
            "verdict":           self.verdict,
            "verdict_message":   self.verdict_message,
            "confidence":        self.confidence,
            "flags":             self.flags,
            "breakdown":         self.breakdown,
            "user_id":           self.user_id,
            "timestamp":         self.timestamp,
            "scan_id":           self.scan_id,
            "matched_crisis":    self.matched_crisis,
            "matched_crisis_id": self.matched_crisis_id,
            "is_verified_charity": self.is_verified_charity,
            "show_charities":    self.show_charities,
            "charity_context":   self.charity_context,
            "verified_charities": self.verified_charities,
            "disclaimer":        self.disclaimer,
            "page_title":        self.page_title,
            "scrape_error":      self.scrape_error,
            "details":           self.details,
        }