import httpx
from core.base_module import BaseModule
from core.target import Target
from core.result import ReconResult
from config.settings import settings

_BASE = "https://urlscan.io/api/v1/search/"


class URLScanModule(BaseModule):
    name            = "URLScan.io"
    description     = "Subdomain & page data from URLScan.io"
    category        = "passive"
    supports_domains = True
    supports_ips    = True

    async def run(self, target: Target) -> list[ReconResult]:
        headers = {}
        if settings.urlscan_api_key:
            headers["API-Key"] = settings.urlscan_api_key

        query  = f"ip:{target.value}" if target.is_ip else f"domain:{target.value}"
        params = {"q": query, "size": 100}
        results: list[ReconResult] = []

        async with httpx.AsyncClient(timeout=20) as client:
            resp = await client.get(_BASE, headers=headers, params=params)
            if resp.status_code != 200:
                return results

            seen: set[str] = set()
            for hit in resp.json().get("results", []):
                page = hit.get("page", {})
                host = page.get("domain", "")
                ip   = page.get("ip", "")
                if host and host not in seen:
                    seen.add(host)
                    results.append(ReconResult(
                        host=host,
                        source=self.name,
                        ips=[ip] if ip else [],
                        record_type="A",
                        metadata={"url": page.get("url", "")},
                    ))
        return results
