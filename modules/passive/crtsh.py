import httpx
from core.base_module import BaseModule
from core.target import Target
from core.result import ReconResult

_URL = "https://crt.sh/"


class CrtShModule(BaseModule):
    name            = "crt.sh"
    description     = "Certificate Transparency logs via crt.sh"
    category        = "passive"
    supports_domains = True
    supports_ips    = False

    async def run(self, target: Target) -> list[ReconResult]:
        results: list[ReconResult] = []
        params = {"q": f"%.{target.value}", "output": "json"}

        async with httpx.AsyncClient(timeout=20) as client:
            resp = await client.get(_URL, params=params)
            if resp.status_code != 200:
                return results

            seen: set[str] = set()
            for entry in resp.json():
                names = entry.get("name_value", "")
                for name in names.splitlines():
                    name = name.strip().lstrip("*.")
                    if name and name not in seen and target.apex_domain in name:
                        seen.add(name)
                        results.append(ReconResult(
                            host=name,
                            source=self.name,
                            record_type="CT",
                            metadata={"issuer": entry.get("issuer_name", "")},
                        ))
        return results
