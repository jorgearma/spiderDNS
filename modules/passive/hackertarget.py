import httpx
from core.base_module import BaseModule
from core.target import Target
from core.result import ReconResult

_URL = "https://api.hackertarget.com/hostsearch/"


class HackerTargetModule(BaseModule):
    name            = "HackerTarget"
    description     = "Host search via HackerTarget (free, no key required)"
    category        = "passive"
    supports_domains = True
    supports_ips    = False

    async def run(self, target: Target) -> list[ReconResult]:
        results: list[ReconResult] = []

        async with httpx.AsyncClient(timeout=20) as client:
            resp = await client.get(_URL, params={"q": target.value})
            if resp.status_code != 200 or "error" in resp.text.lower():
                return results

            for line in resp.text.strip().splitlines():
                parts = line.split(",")
                if len(parts) == 2:
                    host, ip = parts[0].strip(), parts[1].strip()
                    results.append(ReconResult(
                        host=host,
                        source=self.name,
                        ips=[ip],
                        record_type="A",
                    ))
        return results
