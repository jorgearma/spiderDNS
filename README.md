# spiderDNS

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10%2B-blue?logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/Async-asyncio%20%2B%20httpx-green" />
  <img src="https://img.shields.io/badge/Modules-12-orange" />
  <img src="https://img.shields.io/badge/Output-JSON%20%7C%20CSV%20%7C%20Console-purple" />
  <img src="https://img.shields.io/badge/License-MIT-lightgrey" />
</p>

> Modular DNS recon & subdomain discovery framework — passive OSINT, active bruteforce, CDN detection and origin IP leak analysis. Built for security assessments and attack surface mapping.

---

## What it does

**spiderDNS** chains together passive, active and search-intelligence modules to produce a unified host inventory with IPs, record types, CDN detection and metadata — all in a single async pipeline.

```
python main.py panchibot.es --verify --strict --json --csv
```

---

## Screenshots

### Full run against a real domain — all 12 modules, strict mode + verify

![Full run panchibot.es](screenshots/Screenshot%20from%202026-04-22%2001-52-38.png)

3 live hosts found in **30 seconds** across VirusTotal, URLScan, CDN Detect, DNS Records and GitHub Search. Direct origin server identified (nginx/1.29.7 on Contabo AS51167).

---

### IP-based recon — reverse lookup + live host verification

![IP recon 161.97.186.255](screenshots/Screenshot%20from%202026-04-22%2001-31-16.png)

Target: `161.97.186.255`. Cross-referenced across VirusTotal, AlienVault OTX and URLScan to map all hostnames sharing the IP, then HTTP-verified each one.

---

### CDN bypass — proxy detection + Origin IP Leak Candidates

![CDN detection](screenshots/Screenshot%20from%202026-04-22%2001-45-36.png)

Detected intermediate proxy (Cloudflare), extracted CNAME chain, HTTP fingerprint headers and ASN ranges. Surfaced a list of **Origin IP Leak Candidates** from known IP ranges that fall outside the CDN's published ASNs.

---

## Try it yourself — free targets

> The domains and IPs shown in the screenshots are **my own infrastructure** (VPS + domains I own). Feel free to run the tool against them to see real output — no auth needed, no terms violated.

| Target | Type | What you'll see |
|---|---|---|
| `panchibot.es` | Domain | Subdomain enum, CDN detect, DNS records, GitHub mentions |
| `jorgearmandoescobar.com` | Domain | Cross-source passive recon, live verification |
| `161.97.186.255` | IP | Reverse host mapping, origin identification |

---

## Features

| | |
|---|---|
| Async pipeline | All modules run concurrently via `asyncio.gather` |
| CDN / Proxy detection | IP ranges, CNAME chain, HTTP headers, ASN lookup |
| Origin IP leak analysis | Flags hosts likely bypassing CDN |
| Wildcard DNS detection | Two UUID probes before bruteforce to eliminate false positives |
| Deduplication + merge | Results merged by host across all sources |
| Flexible targeting | Domains and IPs — each module declares what it supports |
| Structured output | Console (Rich), JSON, CSV |

---

## Architecture

```
spiderDNS/
├── main.py                  # CLI + async orchestration
├── core/
│   ├── base_module.py       # BaseModule ABC
│   ├── result.py            # ReconResult dataclass
│   ├── target.py            # Target parser (domain / IP)
│   └── engine.py            # Merge + dedup utilities
├── config/
│   └── settings.py          # .env loader (singleton)
├── modules/
│   ├── passive/             # OSINT APIs (no traffic to target)
│   ├── active/              # DNS bruteforce, CDN detect, verify
│   └── search/              # Google CSE, Bing, GitHub
└── output/
    ├── console.py           # Rich terminal render
    └── exporter.py          # JSON / CSV export
```

Every module returns `list[ReconResult]` — the engine merges results by `host` (case-insensitive), collapsing `sources`, `ips`, `record_types` and `metadata` into sets.

---

## Module catalog

### Passive (no traffic to target)
- `VirusTotal` — subdomain + resolution history (domain + IP)
- `crt.sh` — Certificate Transparency logs
- `Censys` — internet-wide scan data (domain + IP)
- `AlienVault OTX` — threat intel (domain + IP)
- `URLScan.io` — passive crawl data (domain + IP)
- `HackerTarget` — DNS dataset API
- `Wayback Machine` — historical URL extraction

### Active (generates traffic)
- `DNS Bruteforce` — async wordlist-based subdomain enumeration with wildcard detection
- `CDN Detect` — CDN/proxy identification + origin leak analysis
- `DNS Records` — A, AAAA, MX, NS, TXT, CNAME, SOA
- `Verify` — HTTP/HTTPS probe with status check (optional flag)

### Search intelligence
- `Google Dorks` — Google Custom Search API
- `Bing Dorks` — Bing Search API
- `GitHub Search` — code search for domain mentions

---

## Quick start

```bash
git clone https://github.com/jorgearma/spiderDNS
cd spiderDNS

python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env          # all API keys are optional
```

### Basic usage

```bash
# Passive only, no API keys needed
python main.py panchibot.es --no-active --no-search

# Full run with live verification and export
python main.py panchibot.es --verify --strict --json --csv

# Target an IP directly
python main.py 161.97.186.255 --verify

# Run specific modules only
python main.py panchibot.es --only "VirusTotal" --only "crt.sh"

# See all available modules
python main.py --list-modules
```

---

## Configuration

All API keys are **optional** — modules skip gracefully if the key is missing. You can run the full passive pipeline without any key.

| Variable | Module | Notes |
|---|---|---|
| `VIRUSTOTAL_API_KEY` | VirusTotal | Free tier available |
| `CENSYS_API_ID` / `CENSYS_API_SECRET` | Censys | Free researcher account |
| `ALIENVAULT_API_KEY` | AlienVault OTX | Free |
| `URLSCAN_API_KEY` | URLScan.io | Free |
| `GOOGLE_API_KEY` + `GOOGLE_CX` | Google Dorks | Google CSE (100 req/day free) |
| `BING_API_KEY` | Bing Dorks | Azure free tier |
| `GITHUB_TOKEN` | GitHub Search | Increases rate limit |
| `WORDLIST_PATH` | DNS Bruteforce | Path to local wordlist |
| `BRUTEFORCE_CONCURRENCY` | DNS Bruteforce | Default: 50 |
| `DNS_RESOLVERS` | Active modules | Comma-separated, e.g. `8.8.8.8,1.1.1.1` |

---

## Adding a new module

```python
from core.base_module import BaseModule
from core.target import Target
from core.result import ReconResult

class MyModule(BaseModule):
    name = "My Module"
    description = "What this does"
    category = "passive"          # passive | active | search
    supports_domains = True
    supports_ips = False

    async def run(self, target: Target) -> list[ReconResult]:
        # fetch data, return results
        return [ReconResult(host="sub.example.com", source=self.name)]
```

Register the instance in `ALL_MODULES` inside `main.py` — done.

---

## Responsible use

- Run only against assets you own or have explicit written permission to test.
- Active modules (`DNS Bruteforce`, `Verify`, `CDN Detect`) generate real DNS queries and HTTP requests.
- Respect third-party API rate limits and terms of service.
