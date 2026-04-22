import ipaddress
import re


class Target:
    def __init__(self, value: str):
        self.raw = self._normalize(value.strip().lower())
        self._is_ip = self._detect_ip()

    def _normalize(self, value: str) -> str:
        value = re.sub(r'^https?://', '', value)
        value = value.split('/')[0]
        value = re.sub(r'^www\.', '', value)
        return value

    def _detect_ip(self) -> bool:
        try:
            ipaddress.ip_address(self.raw)
            return True
        except ValueError:
            return False

    @property
    def is_ip(self) -> bool:
        return self._is_ip

    @property
    def is_domain(self) -> bool:
        return not self._is_ip

    @property
    def value(self) -> str:
        return self.raw

    @property
    def apex_domain(self) -> str:
        if self.is_ip:
            return self.raw
        parts = self.raw.split(".")
        return ".".join(parts[-2:]) if len(parts) >= 2 else self.raw

    def __str__(self) -> str:
        return self.raw

    def __repr__(self) -> str:
        kind = "IP" if self.is_ip else "Domain"
        return f"Target({kind}: {self.raw})"
