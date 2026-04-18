from abc import ABC, abstractmethod
from core.target import Target
from core.result import ReconResult


class BaseModule(ABC):
    name: str            = "base"
    description: str     = ""
    category: str        = "passive"   # passive | active | search
    supports_domains: bool = True
    supports_ips: bool     = False

    def supports_target(self, target: Target) -> bool:
        if target.is_ip:
            return self.supports_ips
        return self.supports_domains

    @abstractmethod
    async def run(self, target: Target) -> list[ReconResult]:
        ...
