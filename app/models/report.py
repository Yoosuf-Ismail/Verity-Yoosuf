# Community report model
# Users can submit reports about suspicious websites

from dataclasses import dataclass
from datetime import datetime

@dataclass
class Report:
    id: int
    user_id: int
    url: str
    report_text: str
    upvotes: int
    timestamp: datetime