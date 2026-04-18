# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Running the tool

```bash
# Basic usage
python main.py example.com

# Common flags
python main.py example.com --no-active --no-search   # passive only
python main.py example.com --only virustotal --only crt.sh
python main.py example.com --skip "DNS Bruteforce"
python main.py example.com --json --csv --out-dir results/

# List available modules
python main.py --list-modules
```

## Setup

```bash
pip install -r requirements.txt
cp .env.example .env   # fill in API keys
```

API keys are optional per-module. Modules skip gracefully when their key is missing. All config lives in `.env` and is loaded via `config/settings.py` (singleton `settings` object).

## Architecture

The tool is built around three abstractions:

**`core/`**
- `Target` — wraps a domain or IP, exposes `.is_ip`, `.apex_domain`, etc.
- `ReconResult` — dataclass holding `host`, `source`, `ips`, `record_type`, `metadata`.
- `BaseModule` — ABC that every module implements. Required fields: `name`, `description`, `category` (`passive`|`active`|`search`), `supports_domains`, `supports_ips`. Required method: `async def run(target) -> list[ReconResult]`.
- `ReconEngine` — runs compatible modules concurrently via `asyncio.gather`, then calls `deduplicate()` which merges results by `host.lower()`, collapsing sources/IPs/record_types into sets.

**`modules/`** — three sub-packages, all following `BaseModule`:
- `passive/` — read-only API queries (VirusTotal, crt.sh, Censys, AlienVault, URLScan, HackerTarget, Wayback)
- `active/` — DNS bruteforce with wildcard detection (two random UUID probes to confirm wildcard before filtering false positives)
- `search/` — dork-based queries (Google CSE, Bing, GitHub code search)

**`output/`**
- `console.py` — Rich-based display (banner, per-module progress, results table, summary)
- `exporter.py` — `export_json` / `export_csv` write to `--out-dir` (default `output/`)

**`main.py`** — wires everything: module registry (`ALL_MODULES`), CLI via Click, runs async loop directly with `asyncio.run(_run(...))` rather than going through `ReconEngine.run()` (the engine's `run()` method exists but the CLI drives concurrency itself).

## Adding a new module

1. Create `modules/<category>/mymodule.py` inheriting `BaseModule`.
2. Set class-level attributes (`name`, `description`, `category`, `supports_ips`).
3. Implement `async def run(self, target: Target) -> list[ReconResult]`.
4. Import and add an instance to `ALL_MODULES` in `main.py`.

Modules that require an API key should check `settings.<key>` and return `[]` early if empty.
