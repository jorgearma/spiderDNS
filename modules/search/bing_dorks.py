import httpx
from urllib.parse import urlparse
from core.base_module import BaseModule
from core.target import Target
from core.result import ReconResult
from config.settings import settings

_URL = "https://api.bing.microsoft.com/v7.0/search"


class BingDorksModule(BaseModule):
    name            = "Bing Dorks"
    description     = "Subdomain discovery via Bing Web Search API (site:)"
    category        = "search"
    supports_domains = True
    supports_ips    = False

    async def run(self, target: Target) -> list[ReconResult]:
        if not settings.bing_api_key:
            return []

        headers = {"Ocp-Apim-Subscription-Key": settings.bing_api_key}
        results: list[ReconResult] = []
        seen: set[str] = set()

        async with httpx.AsyncClient(timeout=15) as client:
            for offset in [0, 10, 20]:
                params = {
                    "q":      f"site:{target.value}",
                    "count":  10,
                    "offset": offset,
                }
                resp = await client.get(_URL, headers=headers, params=params)
                if resp.status_code != 200:
                    break

                for item in resp.json().get("webPages", {}).get("value", []):
                    url  = item.get("url", "")
                    host = urlparse(url).netloc.lower().split(":")[0]
                    if host and target.apex_domain in host and host not in seen:
                        seen.add(host)
                        results.append(ReconResult(
                            host=host,
                            source=self.name,
                            record_type="URL",
                            metadata={"snippet": item.get("snippet", "")[:120]},
                        ))

        return results
