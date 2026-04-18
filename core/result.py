from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional


@dataclass
class ReconResult:
    host: str
    source: str
    ips: list[str]            = field(default_factory=list)
    record_type: Optional[str] = None   # A, CNAME, MX, PTR …
    metadata: dict            = field(default_factory=dict)
    found_at: datetime        = field(default_factory=datetime.utcnow)

    def __hash__(self):
        return hash((self.host.lower(), self.source))

    def __eq__(self, other):
        return self.host.lower() == other.host.lower() and self.source == other.source
