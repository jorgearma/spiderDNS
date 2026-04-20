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
_SSL_CTX.verify_mode    = ssl.CERT_NONE

_TIMEOUT = aiohttp.ClientTimeout(total=6, connect=3)


# ─── IP ranges por proveedor ──────────────────────────────────────────────────
# Fuentes oficiales:
#   Cloudflare: https://www.cloudflare.com/ips-v4
#   AWS:        https://ip-ranges.amazonaws.com/ip-ranges.json
#   Fastly:     https://api.fastly.com/public-ip-list
#   GCP:        dig TXT _cloud-netblocks.googleusercontent.com (SPF-style)
#   Azure:      https://www.microsoft.com/en-us/download/details.aspx?id=56519
_PROVIDER_RANGES: dict[str, list[str]] = {
    "Cloudflare": [
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22",
        "103.31.4.0/22",   "141.101.64.0/18", "108.162.192.0/18",
        "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22",
        "198.41.128.0/17", "162.158.0.0/15",  "104.16.0.0/13",
        "104.24.0.0/14",   "172.64.0.0/13",   "131.0.72.0/22",
    ],
    "AWS CloudFront": [
        "13.32.0.0/15",    "13.35.0.0/16",    "13.224.0.0/14",
        "13.249.0.0/16",   "18.154.0.0/15",   "18.160.0.0/15",
        "18.164.0.0/14",   "18.172.0.0/15",   "18.238.0.0/15",
        "18.244.0.0/15",   "52.84.0.0/15",    "52.124.128.0/17",
        "52.222.128.0/17", "54.182.0.0/16",   "54.192.0.0/16",
        "54.230.0.0/15",   "65.9.0.0/16",     "99.84.0.0/16",
        "99.86.0.0/16",    "108.138.0.0/15",  "108.156.0.0/14",
        "130.176.0.0/16",  "143.204.0.0/16",  "144.220.0.0/16",
        "205.251.192.0/19","216.137.32.0/19",
    ],
    "AWS Global Accelerator": [
        "3.33.0.0/16",     "15.197.0.0/16",   "52.223.0.0/16",
    ],
    "Vercel": [
        "76.76.21.0/24",   "76.76.19.0/24",
    ],
    "Fastly": [
        "23.235.32.0/20",  "43.249.72.0/22",  "103.244.50.0/24",
        "103.245.222.0/23","103.245.224.0/24","104.156.80.0/20",
        "146.75.0.0/17",   "151.101.0.0/16",  "157.52.64.0/18",
        "167.82.0.0/17",   "172.111.64.0/18", "185.31.16.0/22",
        "199.27.72.0/21",  "199.232.0.0/16",
    ],
    "Google Cloud": [
        "34.64.0.0/10",    "35.184.0.0/13",   "35.192.0.0/14",
        "35.196.0.0/15",   "35.198.0.0/16",   "35.200.0.0/13",
        "35.208.0.0/12",   "35.224.0.0/12",   "35.240.0.0/13",
        "104.154.0.0/15",  "104.196.0.0/14",  "130.211.0.0/16",
        "146.148.0.0/17",  "162.216.148.0/22","162.222.176.0/21",
        "199.192.112.0/22","199.223.232.0/21",
    ],
    "Azure Front Door": [
        "13.107.213.0/24", "13.107.237.0/24", "13.107.238.0/24",
        "147.243.0.0/16",  "150.171.22.0/23", "152.199.19.0/24",
        "152.199.21.0/24", "204.79.197.0/24",
    ],
    "Imperva / Incapsula": [
        "199.83.128.0/21", "198.143.32.0/19", "149.126.72.0/21",
        "103.28.248.0/22", "45.64.64.0/22",   "185.11.124.0/22",
        "192.230.64.0/18", "107.154.0.0/16",  "45.60.0.0/16",
        "45.223.0.0/24",   "131.125.128.0/17",
    ],
    "Sucuri": [
        "185.93.228.0/22", "192.88.134.0/23", "192.124.249.0/24",
        "66.248.200.0/22", "208.109.0.0/22",
    ],
    "StackPath / MaxCDN": [
        "151.139.0.0/20",  "151.139.64.0/18", "151.139.128.0/19",
        "94.46.144.0/20",
    ],
    "BunnyCDN": [
        "185.252.232.0/22","93.158.200.0/21",
    ],
    "CDN77": [
        "185.59.220.0/22", "89.187.160.0/21",
    ],
    "Alibaba CDN": [
        "47.88.0.0/13",    "47.244.0.0/15",   "101.37.0.0/16",
    ],
}

_NETWORKS: dict[str, list] = {
    p: [ipaddress.ip_network(n) for n in nets]
    for p, nets in _PROVIDER_RANGES.items()
}


# ─── Patrones de CNAME ────────────────────────────────────────────────────────
_CNAME_PATTERNS: dict[str, list[str]] = {
    "Cloudflare":         ["cloudflare.net", "cdn.cloudflare.net"],
    "Vercel":             ["vercel.app", "vercel-dns.com"],
    "Netlify":            ["netlify.app", "netlify.com"],
    "AWS CloudFront":     ["cloudfront.net"],
    "AWS ELB":            ["elb.amazonaws.com", "elb.amazon.com"],
    "AWS S3":             ["s3.amazonaws.com", "s3-website"],
    "Azure Front Door":   ["azurefd.net"],
    "Azure App Service":  ["azurewebsites.net"],
    "GCP":                ["googleusercontent.com", "appspot.com", "ghs.googlehosted.com"],
    "Fastly":             ["fastly.net", "fastlylb.net"],
    "Akamai":             ["akamaiedge.net", "akamaized.net", "akamaihd.net", "edgekey.net", "edgesuite.net"],
    "GitHub Pages":       ["github.io"],
    "Heroku":             ["herokuapp.com", "herokudns.com"],
    "Shopify":            ["myshopify.com"],
    "Render":             ["onrender.com"],
    "Railway":            ["railway.app", "up.railway.app"],
    "Fly.io":             ["fly.dev"],
    "Surge":              ["surge.sh"],
    "WP Engine":          ["wpengine.com"],
    "Squarespace":        ["squarespace.com"],
    "Wix":                ["wixdns.net", "wix.com"],
    "Webflow":            ["webflow.io"],
}


# ─── Fingerprints de headers HTTP ─────────────────────────────────────────────
# (header_lower, needle_lower | None) → provider
_HEADER_FINGERPRINTS: list[tuple[str, str | None, str]] = [
    ("cf-ray",               None,              "Cloudflare"),
    ("server",               "cloudflare",      "Cloudflare"),
    ("x-amz-cf-id",          None,              "AWS CloudFront"),
    ("x-amz-request-id",     None,              "AWS S3/API"),
    ("x-vercel-id",          None,              "Vercel"),
    ("x-vercel-cache",       None,              "Vercel"),
    ("server",               "vercel",          "Vercel"),
    ("x-served-by",          "cache-",          "Fastly"),
    ("x-fastly-request-id",  None,              "Fastly"),
    ("x-azure-ref",          None,              "Azure Front Door"),
    ("server",               "microsoft-iis",   "IIS/Azure"),
    ("x-nf-request-id",      None,              "Netlify"),
    ("server",               "netlify",         "Netlify"),
    ("x-github-request-id",  None,              "GitHub Pages"),
    ("server",               "githubpages",     "GitHub Pages"),
    ("x-powered-by",         "heroku",          "Heroku"),
    ("server",               "akamaighost",     "Akamai"),
    ("server",               "akamainetstorage","Akamai"),
    ("x-akamai-transformed", None,              "Akamai"),
    ("server",               "awselb",          "AWS ELB"),
    ("server",               "gws",             "Google"),
    ("server",               "gse",             "Google"),
    ("via",                  "varnish",         "Fastly/Varnish"),
]

_INTERESTING_HEADERS = {
    "server", "cf-ray", "x-amz-cf-id", "x-amz-request-id", "x-vercel-id",
    "x-vercel-cache", "x-served-by", "x-fastly-request-id", "x-azure-ref",
    "x-nf-request-id", "x-github-request-id", "x-powered-by",
    "x-akamai-transformed", "via",
}


# ─── ASN → proveedor (fallback cuando el rango IP no coincide) ────────────────
# CDN / proxy
_ASN_TO_PROVIDER: dict[str, str] = {
    # CDN / Proxy
    "13335":  "Cloudflare",
    "16509":  "AWS",
    "14618":  "AWS",
    "15169":  "Google",
    "396982": "Google Cloud",
    "8075":   "Microsoft/Azure",
    "54113":  "Fastly",
    "20940":  "Akamai",
    "16625":  "Akamai",
    "20446":  "StackPath/Highwinds",
    "13414":  "Twitter",
    "32934":  "Meta/Facebook",

    # VPS / hosting directo (origin — no CDN)
    "14061":  "DigitalOcean",
    "63949":  "Linode",
    "16276":  "OVH",
    "24940":  "Hetzner",
    "51167":  "Contabo",
    "20473":  "Vultr / Choopa",
    "12876":  "Scaleway / Online.net",
    "60781":  "Leaseweb",
    "197540": "netcup",
    "8560":   "IONOS / 1&1",
    "36351":  "SoftLayer / IBM Cloud",
    "46606":  "Unified Layer (Bluehost/HostGator)",
    "22612":  "Namecheap",
    "47583":  "Hostinger",
    "199524": "G-Core Labs",
}


def _match_ip(ip: str) -> str | None:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    for provider, nets in _NETWORKS.items():
        if any(addr in n for n in nets):
            return provider
    return None


def _match_cname(cname: str) -> str | None:
    cname = cname.lower().rstrip(".")
    for provider, patterns in _CNAME_PATTERNS.items():
        if any(p in cname for p in patterns):
            return provider
    return None


def _match_headers(headers: dict[str, str]) -> list[str]:
    found: list[str] = []
    lowered = {k.lower(): v.lower() for k, v in headers.items()}
    for name, needle, provider in _HEADER_FINGERPRINTS:
        val = lowered.get(name)
        if val is None:
            continue
        if needle is None or needle in val:
            if provider not in found:
                found.append(provider)
    return found


class CDNDetectModule(BaseModule):
    name             = "CDN Detect"
    description      = "Identifica CDN/proxy/hosting (Cloudflare, AWS, Vercel, Fastly…) por IP, CNAME, headers HTTP y ASN"
    category         = "active"
    supports_domains = True
    supports_ips     = True

    async def run(self, target: Target) -> list[ReconResult]:
        resolver = dns.asyncresolver.Resolver()
        resolver.nameservers = settings.dns_resolvers
        resolver.timeout     = settings.dns_timeout
        resolver.lifetime    = settings.dns_timeout

        providers: list[str]         = []
        methods:   list[str]         = []
        cname_chain: list[str]       = []
        ips: list[str]               = []
        headers: dict[str, str]      = {}
        asn_info: dict[str, dict]    = {}

        def _add(provider: str, method: str):
            if provider not in providers:
                providers.append(provider)
            if method not in methods:
                methods.append(method)

        if target.is_ip:
            ips = [target.value]
        else:
            cname_chain = await _resolve_cname_chain(resolver, target.value)
            for cname in cname_chain:
                m = _match_cname(cname)
                if m:
                    _add(m, f"cname:{cname}")

            try:
                answer = await resolver.resolve(target.value, "A")
                ips = [rdata.address for rdata in answer]
            except (dns.exception.DNSException, Exception):
                ips = []

        # Match por rango IP
        for ip in ips:
            m = _match_ip(ip)
            if m:
                _add(m, "ip-range")

        # ASN lookup vía Team Cymru solo para IPs sin match directo
        unmatched = [ip for ip in ips if _match_ip(ip) is None]
        if unmatched:
            asn_results = await asyncio.gather(
                *[_asn_lookup(resolver, ip) for ip in unmatched],
                return_exceptions=True,
            )
            for ip, result in zip(unmatched, asn_results):
                if isinstance(result, Exception) or not result:
                    continue
                asn_info[ip] = result
                asn = result.get("asn", "")
                if asn in _ASN_TO_PROVIDER:
                    _add(_ASN_TO_PROVIDER[asn], f"asn:AS{asn}")
                elif result.get("as_name"):
                    _add(_clean_as_name(result["as_name"]), f"asn-name:AS{asn}")

        # HTTP headers (solo dominios — con IP directa el SNI falla en la mayoría de CDNs)
        if not target.is_ip:
            headers = await _fetch_headers(target.value)
            for p in _match_headers(headers):
                _add(p, "http-header")

        filtered_headers = {
            k: v for k, v in headers.items() if k.lower() in _INTERESTING_HEADERS
        }

        return [ReconResult(
            host=target.value,
            source=self.name,
            ips=ips,
            record_type="A" if ips else ("CNAME" if cname_chain else None),
            metadata={
                "providers":         providers or ["unknown"],
                "detection_methods": methods,
                "cname_chain":       cname_chain,
                "headers":           filtered_headers,
                "asn_info":          asn_info,
            },
        )]


async def _resolve_cname_chain(resolver, host: str, max_depth: int = 8) -> list[str]:
    chain: list[str] = []
    current = host
    for _ in range(max_depth):
        try:
            answer = await resolver.resolve(current, "CNAME")
        except (dns.exception.DNSException, Exception):
            break
        if not answer:
            break
        cname = str(answer[0].target).rstrip(".").lower()
        if not cname or cname == current:
            break
        chain.append(cname)
        current = cname
    return chain


async def _asn_lookup(resolver, ip: str) -> dict | None:
    """
    Team Cymru DNS-based ASN lookup. No API key.
    Pregunta TXT a <reversed-ip>.origin.asn.cymru.com y parsea el resultado.
    Formato: "ASN | prefix | country | registry | allocated"
    Si el ASN no está en _ASN_TO_PROVIDER, resuelve también el AS-name.
    """
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None

    if isinstance(addr, ipaddress.IPv4Address):
        query = ".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com"
    else:
        return None  # IPv6 requiere un formato distinto; lo omitimos

    try:
        answer = await resolver.resolve(query, "TXT")
    except (dns.exception.DNSException, Exception):
        return None

    for rdata in answer:
        txt = b"".join(rdata.strings).decode("utf-8", errors="ignore")
        parts = [p.strip() for p in txt.split("|")]
        if len(parts) >= 3:
            asn = parts[0].split()[0]
            info = {
                "asn":     asn,
                "prefix":  parts[1],
                "country": parts[2],
                "as_name": None,
            }
            if asn not in _ASN_TO_PROVIDER:
                info["as_name"] = await _asn_name_lookup(resolver, asn)
            return info
    return None


async def _asn_name_lookup(resolver, asn: str) -> str | None:
    """
    Team Cymru AS-name lookup: TXT de AS<n>.asn.cymru.com.
    Formato típico: "51167 | DE | ripencc | 2010-05-20 | CONTABO Contabo GmbH, DE"
    Devuelve el último campo (el nombre).
    """
    try:
        answer = await resolver.resolve(f"AS{asn}.asn.cymru.com", "TXT")
    except (dns.exception.DNSException, Exception):
        return None

    for rdata in answer:
        txt = b"".join(rdata.strings).decode("utf-8", errors="ignore")
        parts = [p.strip() for p in txt.split("|")]
        if len(parts) >= 5 and parts[-1]:
            return parts[-1]
    return None


def _clean_as_name(as_name: str) -> str:
    """
    Simplifica nombres crudos de Team Cymru:
      'CONTABO Contabo GmbH, DE'  →  'Contabo GmbH'
      'HETZNER-AS, DE'            →  'HETZNER-AS'
      'OVH, FR'                   →  'OVH'
    """
    name = as_name.rsplit(",", 1)[0].strip()
    parts = name.split()
    if len(parts) > 1 and parts[0] == parts[0].upper() and parts[0].replace("-", "").isalnum():
        return " ".join(parts[1:])
    return name


async def _fetch_headers(host: str) -> dict[str, str]:
    connector = aiohttp.TCPConnector(ssl=_SSL_CTX)
    async with aiohttp.ClientSession(connector=connector, timeout=_TIMEOUT) as session:
        for scheme in ("https", "http"):
            try:
                async with session.head(
                    f"{scheme}://{host}",
                    allow_redirects=False,
                    headers={"User-Agent": "dns-recon/1.0"},
                ) as resp:
                    return dict(resp.headers)
            except Exception:
                continue
            try:
                async with session.get(
                    f"{scheme}://{host}",
                    allow_redirects=False,
                    headers={"User-Agent": "dns-recon/1.0"},
                ) as resp:
                    return dict(resp.headers)
            except Exception:
                continue
    return {}
