import asyncio
import ipaddress
import ssl
import aiohttp
import dns.asyncresolver
import dns.exception
from core.base_module import BaseModule
from core.target import Target
from core.result import ReconResult
from config.settings import settings

_SSL_CTX = ssl.create_default_context()
_SSL_CTX.check_hostname = False
_SSL_CTX.verify_mode = ssl.CERT_NONE

_TIMEOUT = aiohttp.ClientTimeout(total=5, connect=3)

# Rangos oficiales de Cloudflare (https://www.cloudflare.com/ips-v4)
_CF_RANGES = [
    ipaddress.ip_network(n) for n in [
        "173.245.48.0/20",
        "103.21.244.0/22",
        "103.22.200.0/22",
        "103.31.4.0/22",
        "141.101.64.0/18",
        "108.162.192.0/18",
        "190.93.240.0/20",
        "188.114.96.0/20",
        "197.234.240.0/22",
        "198.41.128.0/17",
        "162.158.0.0/15",
        "104.16.0.0/13",
        "104.24.0.0/14",
        "172.64.0.0/13",
        "131.0.72.0/22",
    ]
]


def is_cloudflare(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in _CF_RANGES)
    except ValueError:
        return False


class VerifyModule(BaseModule):
    name             = "Verify"
    description      = "Verifica hosts activos: resolución DNS + probe HTTP/HTTPS + detección Cloudflare"
    category         = "active"
    supports_domains = True
    supports_ips     = False

    def __init__(self):
        self._hosts: list[str] = []

    def set_hosts(self, hosts: list[str]):
        self._hosts = hosts

    async def run(self, target: Target) -> list[ReconResult]:
        if not self._hosts:
            return []

        resolver = dns.asyncresolver.Resolver()
        resolver.nameservers = settings.dns_resolvers
        resolver.timeout     = settings.dns_timeout
        resolver.lifetime    = settings.dns_timeout

        sem = asyncio.Semaphore(30)

        async def check(host: str) -> ReconResult:
            async with sem:
                dns_ok, resolved_ips = await _dns_resolve(resolver, host)
                http_status = None
                behind_cf   = False

                if dns_ok:
                    http_status = await _http_probe(host)
                    behind_cf   = all(is_cloudflare(ip) for ip in resolved_ips) if resolved_ips else False

                return ReconResult(
                    host=host,
                    source=self.name,
                    ips=resolved_ips,
                    record_type="A" if resolved_ips else None,
                    metadata={
                        "alive":        dns_ok,
                        "resolved_ips": resolved_ips,
                        "http_status":  http_status,
                        "cloudflare":   behind_cf,
                    },
                )

        return await asyncio.gather(*[check(h) for h in self._hosts])


async def _dns_resolve(resolver, host: str) -> tuple[bool, list[str]]:
    try:
        answer = await resolver.resolve(host, "A")
        return True, [rdata.address for rdata in answer]
    except Exception:
        pass
    try:
        await resolver.resolve(host, "CNAME")
        return True, []
    except Exception:
        return False, []


async def _http_probe(host: str) -> int | None:
    connector = aiohttp.TCPConnector(ssl=_SSL_CTX)
    async with aiohttp.ClientSession(connector=connector, timeout=_TIMEOUT) as session:
        for scheme in ("https", "http"):
            try:
                async with session.head(
                    f"{scheme}://{host}",
                    allow_redirects=True,
                    headers={"User-Agent": "dns-recon/1.0"},
                ) as resp:
                    return resp.status
            except Exception:
                continue
    return None
