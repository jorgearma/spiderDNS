import httpx
import re
from core.base_module import BaseModule
from core.target import Target
from core.result import ReconResult
from config.settings import settings

_URL    = "https://api.github.com/search/code"
_RE_SUB = re.compile(r"([\w.-]+\.{domain})", re.IGNORECASE)


class GitHubSearchModule(BaseModule):
    name            = "GitHub Search"
    description     = "Domain/subdomain mentions in public GitHub repos"
    category        = "search"
    supports_domains = True
    supports_ips    = False

    async def run(self, target: Target) -> list[ReconResult]:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if settings.github_token:
            headers["Authorization"] = f"Bearer {settings.github_token}"

        results: list[ReconResult] = []
        seen: set[str] = set()
        pattern = re.compile(
            r"((?:[\w-]+\.)+{})".format(re.escape(target.value)), re.IGNORECASE
        )

        async with httpx.AsyncClient(timeout=20) as client:
            params = {"q": target.value, "per_page": 30}
            resp   = await client.get(_URL, headers=headers, params=params)
            if resp.status_code != 200:
                return results

            for item in resp.json().get("items", []):
                repo = item.get("repository", {}).get("full_name", "")
                name = item.get("name", "")
                path = item.get("path", "")

                # Try to pull raw file content to extract subdomains
                raw_url = item.get("html_url", "").replace(
                    "github.com", "raw.githubusercontent.com"
                ).replace("/blob/", "/")

                try:
                    raw = await client.get(raw_url, timeout=10)
                    for match in pattern.findall(raw.text):
                        host = match.lower().strip(".")
                        if host not in seen:
                            seen.add(host)
                            results.append(ReconResult(
                                host=host,
                                source=self.name,
                                record_type="CODE",
                                metadata={"repo": repo, "file": path},
                            ))
                except Exception:
                    pass

        return results
