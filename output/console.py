from datetime import datetime
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text
from rich.align import Align

from modules.active.cdn_detect import _match_ip

console = Console()

_PROXY_PROVIDERS = {
    "Cloudflare",
    "Fastly", "Fastly/Varnish",
    "Akamai",
    "AWS CloudFront", "AWS Global Accelerator",
    "Vercel", "Netlify",
    "Azure Front Door",
    "Imperva / Incapsula",
    "Sucuri",
    "StackPath / MaxCDN", "StackPath/Highwinds",
    "BunnyCDN", "CDN77",
    "Alibaba CDN",
    "GitHub Pages",
    "G-Core Labs",
}

_SUSPICIOUS_PREFIXES = {
    "mail", "smtp", "mx", "pop", "imap", "webmail",
    "ftp", "sftp", "cpanel", "whm", "webdisk",
    "direct", "origin", "real", "server", "backend", "host",
    "dev", "staging", "test", "qa", "beta", "preprod",
    "backup", "old", "legacy", "archive",
    "admin", "panel", "manage", "vpn",
}

_SOURCE_COLOR: dict[str, str] = {
    "VirusTotal":      "bright_red",
    "crt.sh":          "bright_green",
    "Censys":          "bright_blue",
    "AlienVault OTX":  "bright_cyan",
    "URLScan.io":      "bright_yellow",
    "HackerTarget":    "green",
    "Wayback Machine": "blue",
    "DNS Bruteforce":  "yellow",
    "DNS Records":     "bright_cyan",
    "CDN Detect":      "bright_magenta",
    "Google Dorks":    "red",
    "Bing Dorks":      "bright_magenta",
    "GitHub Search":   "dark_orange",
    "Verify":          "bright_white",
}

_SOURCE_SHORT: dict[str, str] = {
    "VirusTotal":      "VT",
    "crt.sh":          "CRT",
    "Censys":          "CEN",
    "AlienVault OTX":  "OTX",
    "URLScan.io":      "URL",
    "HackerTarget":    "HT",
    "Wayback Machine": "WB",
    "DNS Bruteforce":  "BF",
    "DNS Records":     "DNS",
    "CDN Detect":      "CDN",
    "Google Dorks":    "GG",
    "Bing Dorks":      "BNG",
    "GitHub Search":   "GH",
    "Verify":          "VFY",
}


def print_banner(target: str):
    spider_art = (
        "         /\\  .-\"\"\"-. /\\\n"
        "        //\\\\/  ,,,  \\//\\\\\n"
        "       // /.-(() ())-.\\  \\\\\n"
        "      (\\ |)   v---v   (| /)\n"
        "         \\)           (/"
    )
    spider_lines = [f"[bright_blue]{spider_art}[/bright_blue]"]
    banner_text = (
        "\n".join(spider_lines) + "\n\n"
        "[bold bright_white]spiderDNS[/bold bright_white]  [dim]v1.0[/dim]\n"
        "[dim]DNS & Subdomain Recon Framework[/dim]\n"
        "[dim]─────────────────────────────────[/dim]\n"
        f"[dim]target[/dim]  [bold cyan]{target}[/bold cyan]\n"
        f"[dim]{datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC[/dim]"
    )
    banner = Panel(
        banner_text,
        box=box.DOUBLE_EDGE,
        border_style="bright_blue",
        expand=False,
        padding=(1, 2),
    )
    console.print()
    console.print(banner)
    console.print()


def print_module_results(source: str, results, error):
    color = _SOURCE_COLOR.get(source, "white")
    name  = f"[bold {color}]{source:<18}[/bold {color}]"
    if error:
        console.print(f"  {name}  [red]error[/red]")
    else:
        count = len(results)
        label = f"{count} result{'s' if count != 1 else ''}"
        dim   = "dim" if count == 0 else color
        console.print(f"  {name}  [{dim}]{label}[/{dim}]")


def print_results_table(merged: dict[str, dict], show_dead: bool = False):
    if not merged:
        console.print("[dim]no results[/dim]")
        return

    console.print()
    console.print(Rule(style="grey23"))
    console.print()

    has_verify = any("alive" in e.get("metadata", {}) for e in merged.values())

    table = Table(
        box=box.SIMPLE,
        border_style="grey23",
        header_style="dim",
        show_header=True,
        show_edge=False,
        pad_edge=True,
        padding=(0, 2),
        expand=False,
    )
    table.add_column("HOST", style="bold cyan", no_wrap=True)
    table.add_column("IP",   style="green",     no_wrap=True)
    if has_verify:
        table.add_column("STATUS", justify="center", no_wrap=True)

    dead_count = 0

    for entry in sorted(merged.values(), key=lambda e: e["host"]):
        host = entry["host"]
        meta = entry.get("metadata", {})
        if has_verify and meta.get("resolved_ips"):
            ip = next(iter(meta["resolved_ips"]), "—")
        else:
            ip = next(iter(sorted(entry["ips"])), "—")

        if has_verify:
            alive       = meta.get("alive")
            http_status = meta.get("http_status")
            behind_cf   = meta.get("cloudflare", False)

            if alive is False:
                dead_count += 1
                if not show_dead:
                    continue

            if alive is None:
                status_cell = Text("?", style="dim")
            elif not alive:
                status_cell = Text("✗ dead", style="bold red")
            else:
                label = f"✓ {http_status}" if http_status else "✓ dns"
                color = "bold green" if http_status and http_status < 400 else "yellow"
                status_cell = Text(label, style=color)
                if behind_cf:
                    status_cell.append(" ☁", style="bold bright_orange")

            if behind_cf and ip != "—":
                ip_cell = Text(ip, style="dim")
                ip_cell.append(" ☁CF", style="bold bright_orange")
            else:
                ip_cell = Text(ip, style="green")

            table.add_row(host, ip_cell, status_cell)
        else:
            table.add_row(host, ip)

    footer = None
    if has_verify and dead_count and not show_dead:
        footer = Text(
            f"{dead_count} hosts muertos ocultados (usa --show-dead para verlos)",
            style="grey50"
        )

    console.print(Panel(
        table,
        box=box.DOUBLE_EDGE,
        border_style="bright_blue",
        padding=(0, 1, 1, 1),
        title="[dim]results[/dim]",
        title_align="left",
        subtitle=footer,
        subtitle_align="left",
        expand=False,
    ))
    console.print()



def print_cdn_info(merged: dict[str, dict], target: str):
    """Muestra el bloque de detección del target principal.
    Tres escenarios: CDN/Proxy, Direct Origin (hoster conocido), Unknown."""
    entry = merged.get(target.lower())
    if not entry:
        return
    meta = entry.get("metadata", {})
    providers = meta.get("providers")
    if not providers:
        return

    is_unknown = providers == ["unknown"]
    has_proxy  = any(p in _PROXY_PROVIDERS for p in providers)

    if has_proxy:
        headline   = "[bold bright_magenta]🛡  CDN / Proxy[/bold bright_magenta]"
        verdict    = "[bold bright_white]hay proxy intermedio — la IP no es el origin[/bold bright_white]"
        label      = "[bold bright_white]providers   [/bold bright_white]"
        prov_color = "bright_magenta"
    elif is_unknown:
        headline   = "[bold bright_yellow]⚑  Direct Origin (no CDN detectado)[/bold bright_yellow]"
        verdict    = "la IP apunta directamente — [bold red]esta IP es el servidor real[/bold red]"
        label      = "[bold bright_white]providers   [/bold bright_white]"
        prov_color = "bright_yellow"
    else:
        headline   = "[bold bright_cyan]⚑  Direct Origin[/bold bright_cyan]"
        verdict    = "[bold bright_white]hoster directo identificado —[/bold bright_white] [bold red]esta IP es el servidor real[/bold red]"
        label      = "[bold bright_white]hosted by   [/bold bright_white]"
        prov_color = "bright_cyan"

    from rich.text import Text as RichText

    lines = []
    lines.append("")
    lines.append(verdict)
    lines.append("")

    prov_line = "  ".join(f"[bold {prov_color}]{p}[/bold {prov_color}]" for p in providers)
    lines.append(f"{label}{prov_line}")

    ips = sorted(entry.get("ips", []))
    if ips:
        lines.append(f"[bold bright_white]ip          [/bold bright_white][green]{', '.join(ips)}[/green]")

    methods = meta.get("detection_methods") or []
    if methods:
        lines.append(f"[bold bright_white]detected via[/bold bright_white] [cyan]{', '.join(methods)}[/cyan]")

    chain = meta.get("cname_chain") or []
    if chain:
        arrow = " [dim]→[/dim] "
        lines.append(f"[bold bright_white]cname chain [/bold bright_white]{arrow.join(chain)}")

    asn_info = meta.get("asn_info") or {}
    for ip, info in asn_info.items():
        asn     = info.get("asn", "?")
        prefix  = info.get("prefix", "?")
        country = info.get("country", "?")
        as_name = info.get("as_name")
        name_txt = f" [yellow]{as_name}[/yellow]" if as_name else ""
        lines.append(
            f"[bold bright_white]asn         [/bold bright_white][green]{ip}[/green] → "
            f"[yellow]AS{asn}[/yellow]{name_txt} [dim]{prefix} {country}[/dim]"
        )

    headers = meta.get("headers") or {}
    if headers:
        lines.append("[bold bright_white]headers[/bold bright_white]")
        for k, v in headers.items():
            short_v = v if len(v) <= 80 else v[:77] + "…"
            lines.append(f"  [cyan]{k}[/cyan][dim]:[/dim] {short_v}")

    content = "\n".join(lines)
    console.print()
    console.print(Panel(
        content,
        box=box.DOUBLE_EDGE,
        border_style="bright_blue",
        padding=(0, 2),
        title=headline,
        title_align="left",
        expand=False,
    ))


def _is_suspicious_subdomain(host: str, apex: str) -> bool:
    if host == apex or not host.endswith("." + apex):
        return False
    sub = host[: -(len(apex) + 1)]
    first = sub.split(".")[0] if sub else ""
    return first.lower() in _SUSPICIOUS_PREFIXES


def print_origin_leaks(merged: dict[str, dict], target: str, apex: str):
    """
    Busca posibles fugas de IP origen: IPs fuera de rangos CDN que aparecen
    en hosts del mismo apex cuando el apex sí está detrás de un CDN.
    """
    apex_entry = merged.get(apex.lower())
    if not apex_entry:
        return

    apex_ips = list(apex_entry.get("ips", []))
    apex_cdn = [_match_ip(ip) for ip in apex_ips]
    if not any(m for m in apex_cdn):
        return

    cdn_name = next((m for m in apex_cdn if m), "CDN")

    candidates: dict[str, list[str]] = {}
    origin_hints: dict[str, set[str]] = {}

    for entry in merged.values():
        host = entry["host"].lower()
        if host != apex and not host.endswith("." + apex):
            continue
        for ip in entry.get("ips", []):
            if _match_ip(ip) is None:
                candidates.setdefault(ip, []).append(host)

        hint = entry.get("metadata", {}).get("origin_hint")
        if hint:
            for ip in entry.get("ips", []):
                origin_hints.setdefault(ip, set()).add(hint)

    if not candidates:
        return

    lines = []
    lines.append("")
    lines.append(
        f"[bold bright_white]apex detrás de[/bold bright_white] [bright_magenta]{cdn_name}[/bright_magenta]"
        f"  [dim]— IPs fuera de rangos CDN conocidos:[/dim]"
    )
    lines.append("")

    for ip in sorted(candidates):
        hosts = sorted(set(candidates[ip]))
        any_suspicious = any(_is_suspicious_subdomain(h, apex) for h in hosts)
        marker = "[bold red]⚠[/bold red]" if any_suspicious else "[yellow]•[/yellow]"

        parts = []
        for h in hosts:
            if _is_suspicious_subdomain(h, apex):
                parts.append(f"[bold red]{h}[/bold red]")
            else:
                parts.append(f"[yellow]{h}[/yellow]")

        hints = origin_hints.get(ip, set())
        hint_txt = f" [dim]({'/'.join(sorted(hints))})[/dim]" if hints else ""

        lines.append(f"  {marker} [green]{ip}[/green]{hint_txt}  [dim]←[/dim]  {'  '.join(parts)}")

    lines.append("")
    lines.append(
        "[dim]⚠ = subdominio con prefijo típico de origen (mail, dev, staging…)."
        " Prueba acceder vía IP con[/dim] [cyan]Host:[/cyan] [dim]header apuntando al dominio.[/dim]"
    )

    console.print()
    console.print(Panel(
        "\n".join(lines),
        box=box.DOUBLE_EDGE,
        border_style="bright_blue",
        padding=(0, 2),
        title="[bold bright_yellow]⚠  Origin IP Leak Candidates[/bold bright_yellow]",
        title_align="left",
        expand=False,
    ))


def print_summary(merged: dict[str, dict], errors: dict[str, Exception], elapsed: float):
    console.print(Rule(style="grey23"))

    console.print(
        f"[bold white]{len(merged)} hosts[/bold white]"
        f"  [dim]{elapsed:.1f}s[/dim]"
        + (f"  [bold red]{len(errors)} errors[/bold red]" if errors else "")
    )
    console.print()
