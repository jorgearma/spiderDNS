import httpx
from core.base_module import BaseModule
from core.target import Target
from core.result import ReconResult
from config.settings import settings

_BASE = "https://www.virustotal.com/api/v3"


class VirusTotalModule(BaseModule):
    name            = "VirusTotal"
    description     = "Subdomain & reverse-IP data from VirusTotal"
    category        = "passive"
    supports_domains = True
    supports_ips    = True

    async def run(self, target: Target) -> list[ReconResult]:
        if not settings.virustotal_api_key:
            return []

        headers = {"x-apikey": settings.virustotal_api_key}
        results: list[ReconResult] = []

        async with httpx.AsyncClient(timeout=15) as client:
            if target.is_domain:
                url  = f"{_BASE}/domains/{target.value}/subdomains"
                resp = await client.get(url, headers=headers, params={"limit": 40})
                if resp.status_code == 200:
                    for item in resp.json().get("data", []):
                        results.append(ReconResult(
                            host=item["id"],
                            source=self.name,
                            record_type="A",
                        ))
            else:
                url  = f"{_BASE}/ip_addresses/{target.value}/resolutions"
                resp = await client.get(url, headers=headers, params={"limit": 40})
                if resp.status_code == 200:
                    for item in resp.json().get("data", []):
                        host = item["attributes"].get("host_name", "")
                        if host:
                            results.append(ReconResult(
                                host=host,
                                source=self.name,
                                ips=[target.value],
                                record_type="PTR",
                            ))
        return results
