import socket
import httpx
from core.base_module import BaseModule
from core.target import Target
from core.result import ReconResult
from config.settings import settings

_BASE = "https://api.platform.censys.io/v3/global"


class CensysModule(BaseModule):
    name             = "Censys"
    description      = "Host data via Censys v3 (lookup by IP)"
    category         = "passive"
    supports_domains = True
    supports_ips     = True

    async def run(self, target: Target) -> list[ReconResult]:
        token = settings.censys_api_id or settings.censys_api_secret
        if not token:
            return []

        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
        }
        results: list[ReconResult] = []

        # Para dominios, resolvemos a IP primero
        if target.is_domain:
            try:
                ip = socket.gethostbyname(target.value)
            except socket.gaierror:
                return []
        else:
            ip = target.value

        async with httpx.AsyncClient(timeout=20, headers=headers) as client:
            resp = await client.get(f"{_BASE}/asset/host/{ip}")
            if resp.status_code != 200:
                return []

            data  = resp.json().get("result", {}).get("resource", {})
            names = data.get("dns", {}).get("names", [])

            for name in names:
                if target.is_domain and target.apex_domain not in name:
                    continue
                results.append(ReconResult(
                    host=name,
                    source=self.name,
                    ips=[ip],
                    record_type="A",
                ))

        return results
