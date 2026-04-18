import dns.asyncresolver
import dns.exception
from core.base_module import BaseModule
from core.target import Target
from core.result import ReconResult
from config.settings import settings

_RECORD_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA"]


def _to_text(name) -> str:
    s = name.to_text()
    return s.rstrip(".") if s else s


class DnsRecordsModule(BaseModule):
    name             = "DNS Records"
    description      = "Consulta registros DNS completos: A, AAAA, CNAME, MX, NS, TXT, SOA"
    category         = "active"
    supports_domains = True
    supports_ips     = False

    async def run(self, target: Target) -> list[ReconResult]:
        resolver = dns.asyncresolver.Resolver()
        resolver.nameservers = settings.dns_resolvers
        resolver.timeout     = settings.dns_timeout
        resolver.lifetime    = settings.dns_timeout

        results = []
        for rtype in _RECORD_TYPES:
            result = await _query(resolver, target.value, rtype)
            if result:
                results.append(result)

        return results


async def _query(resolver, host: str, rtype: str) -> ReconResult | None:
    try:
        answer = await resolver.resolve(host, rtype)
    except (dns.exception.DNSException, Exception):
        return None

    ips      = []
    metadata = {}

    if rtype == "A":
        ips = [r.address for r in answer]

    elif rtype == "AAAA":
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
