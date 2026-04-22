#!/usr/bin/env python3
"""
dns-recon — modular DNS & subdomain reconnaissance tool
"""
import asyncio
import time
import click
from rich.progress import Progress, SpinnerColumn, TextColumn

from core.target import Target
from core.engine import ReconEngine
from output.console import (
    console,
    print_banner,
    print_module_results,
    print_results_table,
    print_summary,
    print_cdn_info,
    print_origin_leaks,
)
from output.exporter import export_json, export_csv

# ── module registry ────────────────────────────────────────────────────────────
from modules.passive.virustotal  import VirusTotalModule
from modules.passive.crtsh       import CrtShModule
from modules.passive.censys      import CensysModule
from modules.passive.alienvault  import AlienVaultModule
from modules.passive.urlscan     import URLScanModule
from modules.passive.hackertarget import HackerTargetModule
from modules.passive.wayback     import WaybackModule
from modules.active.bruteforce   import BruteforceModule
from modules.active.verify       import VerifyModule
from modules.active.cdn_detect   import CDNDetectModule
from modules.active.dns_records  import DnsRecordsModule
from modules.search.google_dorks import GoogleDorksModule
from modules.search.bing_dorks   import BingDorksModule
from modules.search.github_search import GitHubSearchModule

_verify_module    = VerifyModule()
_bruteforce_module = BruteforceModule()

ALL_MODULES = [
    VirusTotalModule(),
    CrtShModule(),
    CensysModule(),
    AlienVaultModule(),
    URLScanModule(),
    HackerTargetModule(),
    WaybackModule(),
    CDNDetectModule(),
    DnsRecordsModule(),
    GoogleDorksModule(),
    BingDorksModule(),
    GitHubSearchModule(),
]

CATEGORIES = {m.name: m.category for m in ALL_MODULES}


# ── helpers ────────────────────────────────────────────────────────────────────

def _select_modules(
    only: tuple[str, ...],
    skip: tuple[str, ...],
    no_active: bool,
    no_search: bool,
) -> list:
    modules = ALL_MODULES

    if only:
        names   = {n.lower() for n in only}
        modules = [m for m in modules if m.name.lower() in names]
    if skip:
        names   = {n.lower() for n in skip}
        modules = [m for m in modules if m.name.lower() not in names]
    if no_active:
        modules = [m for m in modules if m.category != "active"]
    if no_search:
        modules = [m for m in modules if m.category != "search"]

    return modules


# ── CLI ────────────────────────────────────────────────────────────────────────

@click.command(context_settings={"help_option_names": ["-h", "--help"]})
@click.argument("target")
@click.option("--only",      "-o", multiple=True, metavar="MODULE", help="Run only these modules (repeatable).")
@click.option("--skip",      "-s", multiple=True, metavar="MODULE", help="Skip these modules (repeatable).")
@click.option("--no-active",  is_flag=True, help="Disable active modules (cdn-detect, dns-records).")
@click.option("--no-search",  is_flag=True, help="Disable search modules (Google/Bing/GitHub).")
@click.option("--strict/--no-strict", default=True, show_default=True, help="Solo subdominios del target (elimina ruido de IPs compartidas).")
@click.option("--verify/--no-verify", default=True, show_default=True, help="Verificar hosts activos (DNS + HTTP probe) tras el recon.")
@click.option("--bruteforce", is_flag=True, help="Activar DNS bruteforce (wordlist, lento — desactivado por defecto).")
@click.option("--show-dead",  is_flag=True, help="Mostrar hosts muertos en la tabla (por defecto se ocultan).")
@click.option("--json",  "out_json", is_flag=True, help="Export results as JSON.")
@click.option("--csv",   "out_csv",  is_flag=True, help="Export results as CSV.")
@click.option("--out-dir",    default="output", show_default=True, help="Directory for exported files.")
@click.option("--list-modules", is_flag=True, is_eager=True, expose_value=False,
              callback=lambda ctx, _, v: _print_modules(ctx) if v else None,
              help="List available modules and exit.")
def cli(target, only, skip, no_active, no_search, strict, verify, bruteforce, show_dead, out_json, out_csv, out_dir):
    """
    DNS & subdomain reconnaissance for DOMAIN or IP.

    \b
    Examples:
      python main.py example.com
      python main.py 1.2.3.4
      python main.py example.com --no-verify --json
      python main.py example.com --only virustotal --only crt.sh
      python main.py example.com --bruteforce
    """
    asyncio.run(_run(target, only, skip, no_active, no_search, strict, verify, bruteforce, show_dead, out_json, out_csv, out_dir))


def _print_modules(ctx):
    from rich.table import Table
    from rich import box
    t = Table(box=box.SIMPLE, header_style="bold bright_white")
    t.add_column("Module",      style="bold cyan")
    t.add_column("Category",    style="yellow")
    t.add_column("Description", style="dim")
    t.add_column("IPs",         style="green", justify="center")
    for m in ALL_MODULES:
        t.add_row(m.name, m.category, m.description, "✓" if m.supports_ips else "")
    console.print(t)
    ctx.exit()


async def _run(target_str, only, skip, no_active, no_search, strict, verify, bruteforce, show_dead, out_json, out_csv, out_dir):
    target  = Target(target_str)
    modules = _select_modules(only, skip, no_active, no_search)
    if bruteforce and _bruteforce_module.supports_target(target):
        modules = modules + [_bruteforce_module]
    modules = [m for m in modules if m.supports_target(target)]

    print_banner(target.value)

    if not modules:
        console.print("[bold red]No modules available for this target.[/bold red]")
        return

    all_results = []
    errors      = {}
    start       = time.monotonic()

    with Progress(
        SpinnerColumn("dots", style="bright_blue"),
        TextColumn("[bold]{task.description:<22}[/bold]"),
        TextColumn("[dim]{task.fields[status]}[/dim]"),
        console=console,
        transient=False,
    ) as progress:
        tasks = {
            m.name: progress.add_task(m.name, status="waiting…", total=None)
            for m in modules
        }

        async def run_one(mod):
            progress.update(tasks[mod.name], status="[yellow]running…[/yellow]")
            results, err = [], None
            try:
                results = await mod.run(target)
            except Exception as exc:
                err = exc
            all_results.extend(results)
            if err:
                errors[mod.name] = err
                progress.update(tasks[mod.name], status=f"[red]error — {err}[/red]", completed=1, total=1)
            else:
                count = len(results)
                color = "green" if count else "dim"
                progress.update(tasks[mod.name], status=f"[{color}]{count} result{'s' if count!=1 else ''}[/{color}]", completed=1, total=1)

        await asyncio.gather(*[run_one(m) for m in modules])

    elapsed = time.monotonic() - start
    merged  = ReconEngine.deduplicate(all_results)

    console.print()
    if strict and not target.is_ip:
        before = len(merged)
        merged = ReconEngine.filter_by_apex(merged, target.apex_domain)
        filtered = before - len(merged)
        if filtered:
            console.print(f"[dim]--strict: {filtered} hosts eliminados (fuera de {target.apex_domain})[/dim]")

    if verify and merged:
        hosts = [entry["host"] for entry in merged.values()]
        _verify_module.set_hosts(hosts)
        console.print(f"[dim]Verificando {len(hosts)} hosts...[/dim]")
        verify_results = await _verify_module.run(target)
        for r in verify_results:
            key = r.host.lower()
            if key in merged:
                merged[key]["metadata"].update(r.metadata)
                if r.ips:
                    merged[key]["ips"].update(r.ips)

    print_results_table(merged, show_dead=show_dead)
    print_cdn_info(merged, target.value)
    if not target.is_ip:
        print_origin_leaks(merged, target.value, target.apex_domain)
    print_summary(merged, errors, elapsed)

    if out_json:
        path = export_json(merged, target.value.replace("/", "_"), out_dir)
        console.print(f"[dim]JSON →[/dim] [cyan]{path}[/cyan]")

    if out_csv:
        path = export_csv(merged, target.value.replace("/", "_"), out_dir)
        console.print(f"[dim]CSV  →[/dim] [cyan]{path}[/cyan]")


if __name__ == "__main__":
    cli()
