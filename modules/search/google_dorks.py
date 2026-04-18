import httpx
from core.base_module import BaseModule
from core.target import Target
from core.result import ReconResult
from config.settings import settings

_URL = "https://www.googleapis.com/customsearch/v1"


class GoogleDorksModule(BaseModule):
    name            = "Google Dorks"
    description     = "Subdomain discovery via Google Custom Search API (site:)"
    category        = "search"
    supports_domains = True
    supports_ips    = False

    async def run(self, target: Target) -> list[ReconResult]:
        if not (settings.google_api_key and settings.google_cx):
            return []

        results: list[ReconResult] = []
        seen: set[str] = set()

        async with httpx.AsyncClient(timeout=15) as client:
            for start in [1, 11, 21]:   # up to 30 results (free tier allows 100/day)
                params = {
                    "key":   settings.google_api_key,
                    "cx":    settings.google_cx,
                    "q":     f"site:{target.value}",
                    "num":   10,
                    "start": start,
                }
                resp = await client.get(_URL, params=params)
                if resp.status_code != 200:
                    break

                for item in resp.json().get("items", []):
                    link = item.get("link", "")
                    try:
                        from urllib.parse import urlparse
                        host = urlparse(link).netloc.lower()
                        host = host.split(":")[0]
                        if host and target.apex_domain in host and host not in seen:
                            seen.add(host)
                            results.append(ReconResult(
                                host=host,
                                source=self.name,
                                record_type="URL",
                                metadata={"title": item.get("title", "")},
                            ))
                    except Exception:
                        pass

        return results
