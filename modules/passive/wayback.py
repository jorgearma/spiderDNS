import re
import httpx
from core.base_module import BaseModule
from core.target import Target
from core.result import ReconResult

_URL   = "http://web.archive.org/cdx/search/cdx"
_RE_HOST = re.compile(r"https?://([a-zA-Z0-9._-]+)")


class WaybackModule(BaseModule):
    name            = "Wayback Machine"
    description     = "Extract subdomains from Wayback Machine URL index"
    category        = "passive"
    supports_domains = True
    supports_ips    = False

    async def run(self, target: Target) -> list[ReconResult]:
        params = {
            "url":      f"*.{target.value}",
            "output":   "json",
            "fl":       "original",
            "collapse": "urlkey",
            "limit":    "5000",
        }
        results: list[ReconResult] = []

        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.get(_URL, params=params)
            if resp.status_code != 200:
                return results

            seen: set[str] = set()
            for row in resp.json()[1:]:   # first row is header
                url = row[0]
                m   = _RE_HOST.match(url)
                if m:
                    host = m.group(1).lstrip("*.")
                    if host not in seen and target.apex_domain in host:
                        seen.add(host)
                        results.append(ReconResult(
                            host=host,
                            source=self.name,
                            record_type="URL",
                        ))
        return results
