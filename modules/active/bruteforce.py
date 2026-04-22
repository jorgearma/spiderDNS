import asyncio
import os
import uuid
import dns.asyncresolver
import dns.exception
from core.base_module import BaseModule
from core.target import Target
from core.result import ReconResult
from config.settings import settings


class BruteforceModule(BaseModule):
    name            = "DNS Bruteforce"
    description     = "Active subdomain bruteforce using a wordlist (wildcard-aware)"
    category        = "active"
    supports_domains = True
    supports_ips    = False

    async def run(self, target: Target) -> list[ReconResult]:
        wordlist = settings.wordlist_path
        if not os.path.isfile(wordlist):
            return []

        with open(wordlist, encoding="utf-8", errors="ignore") as f:
            words = [line.strip() for line in f if line.strip()]

        resolver = dns.asyncresolver.Resolver()
        resolver.nameservers = settings.dns_resolvers
        resolver.timeout     = settings.dns_timeout
        resolver.lifetime    = settings.dns_timeout

        wildcard_ips = await self._detect_wildcard(resolver, target)

        sem     = asyncio.Semaphore(settings.bruteforce_concurrency)
        results: list[ReconResult] = []
        lock    = asyncio.Lock()

        async def resolve(word: str):
            host = f"{word}.{target.value}"
            async with sem:
                try:
                    answer = await resolver.resolve(host, "A")
                    ips = [rdata.address for rdata in answer]
                    if wildcard_ips and wildcard_ips.issubset(set(ips)):
                        return  # falso positivo por wildcard
                    async with lock:
                        results.append(ReconResult(
                            host=host,
                            source=self.name,
                            ips=ips,
                            record_type="A",
                        ))
                except (dns.exception.DNSException, Exception):
                    pass

        await asyncio.gather(*[resolve(w) for w in words])
        return results

    @staticmethod
    async def _detect_wildcard(resolver, target: Target) -> set[str]:
        """
        
        Resuelve dos subdominios aleatorios imposibles.
        Si ambos resuelven a las mismas IPs → hay wildcard → devuelve ese conjunto de IPs.
        Dos pruebas eliminan la posibilidad de coincidencia accidental.
        """
        results = []
        for _ in range(2):
            random_host = f"{uuid.uuid4().hex[:12]}.{target.value}"
            try:
                answer = await resolver.resolve(random_host, "A")
                results.append({rdata.address for rdata in answer})
            except (dns.exception.DNSException, Exception):
                return set()  # al menos uno no resuelve → no hay wildcard

        if len(results) == 2 and results[0] == results[1]:
            return results[0]  # wildcard confirmado
        return set()
