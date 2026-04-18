import httpx
from core.base_module import BaseModule
from core.target import Target
from core.result import ReconResult
from config.settings import settings

_BASE = "https://otx.alienvault.com/api/v1/indicators"


class AlienVaultModule(BaseModule):
    name            = "AlienVault OTX"
    description     = "Passive DNS from AlienVault Open Threat Exchange"
    category        = "passive"
    supports_domains = True
    supports_ips    = True

    async def run(self, target: Target) -> list[ReconResult]:
        headers = {}
        if settings.alienvault_api_key:
            headers["X-OTX-API-KEY"] = settings.alienvault_api_key

        results: list[ReconResult] = []

        async with httpx.AsyncClient(timeout=20) as client:
            kind = "domain" if target.is_domain else "IPv4"
            url  = f"{_BASE}/{kind}/{target.value}/passive_dns"
            resp = await client.get(url, headers=headers)
            if resp.status_code != 200:
                return results

            for record in resp.json().get("passive_dns", []):
                hostname = record.get("hostname", "")
                address  = record.get("address", "")
                rtype    = record.get("record_type", "A")
                if hostname:
                    results.append(ReconResult(
                        host=hostname,
                        source=self.name,
                        ips=[address] if address else [],
                        record_type=rtype,
                    ))
        return results
