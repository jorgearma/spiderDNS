import asyncio
import re
import dns.asyncresolver
import dns.exception
from core.base_module import BaseModule
from core.target import Target
from core.result import ReconResult
from config.settings import settings

_RECORD_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA"]
_SPF_IP_RE    = re.compile(r"ip[46]:([^\s]+)", re.IGNORECASE)


def _to_text(name) -> str:
    s = name.to_text()
    return s.rstrip(".") if s else s


class DnsRecordsModule(BaseModule):
    name             = "DNS Records"
    description      = "Records DNS del target y apex (A, AAAA, CNAME, MX, NS, TXT, SOA) + extrae IPs de MX/SPF"
    category         = "active"
    supports_domains = True
    supports_ips     = False

    async def run(self, target: Target) -> list[ReconResult]:
        resolver = dns.asyncresolver.Resolver()
        resolver.nameservers = settings.dns_resolvers
        resolver.timeout     = settings.dns_timeout
        resolver.lifetime    = settings.dns_timeout

        results: list[ReconResult] = []
        apex = target.apex_domain

        for rtype in _RECORD_TYPES:
            r = await _query(resolver, target.value, rtype)
            if r:
                results.append(r)

        if target.value != apex:
            for rtype in ("MX", "NS", "TXT"):
                r = await _query(resolver, apex, rtype)
                if r:
                    results.append(r)

        results.extend(await _extract_origin_ips(resolver, results, apex))
        return results


async def _query(resolver, host: str, rtype: str) -> ReconResult | None:
    try:
        answer = await resolver.resolve(host, rtype)
    except (dns.exception.DNSException, Exception):
        return None

    ips: list[str] = []
    metadata: dict = {}

    if rtype in ("A", "AAAA"):
        ips = [r.address for r in answer]
    elif rtype == "CNAME":
        metadata["cname"] = [_to_text(r.target) for r in answer]
    elif rtype == "MX":
        metadata["mx"] = [
            {"priority": r.preference, "host": _to_text(r.exchange)}
            for r in answer
        ]
    elif rtype == "NS":
        metadata["ns"] = [_to_text(r.target) for r in answer]
    elif rtype == "TXT":
        metadata["txt"] = [b"".join(r.strings).decode("utf-8", errors="replace") for r in answer]
    elif rtype == "SOA":
        r = answer[0]
        metadata["soa"] = {
            "mname":   _to_text(r.mname),
            "rname":   _to_text(r.rname),
            "serial":  r.serial,
            "refresh": r.refresh,
        }

    return ReconResult(
        host=host,
        source="DNS Records",
        ips=ips,
        record_type=rtype,
        metadata=metadata,
    )


async def _extract_origin_ips(resolver, results: list[ReconResult], apex: str) -> list[ReconResult]:
    """
    A partir de los records ya resueltos, extrae IPs que podrían ser del origin:
      - Hostnames de MX → resolviendo su A
      - SPF → parseando ip4:/ip6:
    """
    extras: list[ReconResult] = []

    mx_hosts: list[str] = []
    for r in results:
        if r.record_type == "MX":
            for entry in r.metadata.get("mx", []):
                h = entry.get("host", "").lower()
                if h and h not in mx_hosts:
                    mx_hosts.append(h)

    if mx_hosts:
        mx_ips = await asyncio.gather(*[_resolve_a(resolver, h) for h in mx_hosts])
        for host, ips in zip(mx_hosts, mx_ips):
            if ips:
                extras.append(ReconResult(
                    host=host,
                    source="DNS Records",
                    ips=ips,
                    record_type="A",
                    metadata={"origin_hint": "mx", "apex": apex},
                ))

    spf_ips: list[str] = []
    spf_raw: list[str] = []
    for r in results:
        if r.record_type == "TXT":
            for txt in r.metadata.get("txt", []):
                if txt.lower().startswith("v=spf1"):
                    spf_raw.append(txt)
                    for m in _SPF_IP_RE.findall(txt):
                        ip_val = m.split("/")[0].strip()
                        if ip_val and ip_val not in spf_ips:
                            spf_ips.append(ip_val)

    if spf_ips:
        extras.append(ReconResult(
            host=apex,
            source="DNS Records",
            ips=spf_ips,
            record_type="SPF",
            metadata={"origin_hint": "spf", "apex": apex, "spf": spf_raw},
        ))

    return extras


async def _resolve_a(resolver, host: str) -> list[str]:
    try:
        answer = await resolver.resolve(host, "A")
        return [rdata.address for rdata in answer]
    except (dns.exception.DNSException, Exception):
        return []
