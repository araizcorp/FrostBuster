"""FrostBuster — tuned feroxbuster-style recursive discovery.

- Recursive directory brute-force (BFS queue, per-depth, same-host only)
- Anti soft-404 calibration (random-path fingerprints)
- robots.txt, HTML links, JS and inline references as extra path sources
- Subdomain enumeration: DNS resolution and/or vhost (Host header vs catch-all baseline)
- Recursive subdomains (labels depth) and chain tree at the end
"""
from __future__ import annotations

import asyncio
import json
import random
import re
import socket
import string
import sys
import urllib.parse
from collections import deque
from dataclasses import dataclass, field
from typing import Annotated

import httpx
import typer
from rich.console import Console
from rich.panel import Panel
from rich.text import Text

app = typer.Typer(help="Tuned recursive content discovery: dirs, subdomains, chains.",
                  no_args_is_help=True)
console = Console()

BANNER_LINES = [
    r"  ___                        _              _",
    r" | __|_ _  _ _ _  _ _ _  _ _(_)__ _ _ _  __| |",
    r" | _/ _|| || | ' \\| '_| || | / _| '_| || / _` |",
    r" |_\\__| \\_,_|_||_|_|   \\_, |_\\__|_|  \\_,_\\__,_|",
    r"                       |__/",
]
BANNER_SUB = ['Recursive discovery tuned', 'AraizCorp Security Research', 'Part of RedHarpoon (private) - https://github.com/araizcorp']
_BANNER_COLORS = ["bright_red", "red", "dark_orange", "gold1", "yellow"]


def _print_banner() -> None:
    for line, color in zip(BANNER_LINES, _BANNER_COLORS):
        console.print(Text(line, style=f"bold {color}"))
    console.print(Text("  " + BANNER_SUB[0], style="bold cyan"))
    console.print(Text("  " + BANNER_SUB[1], style="bold white"))
    console.print(Text("  " + BANNER_SUB[2], style="dim italic"))

DEFAULT_STATUSES = {200, 204, 301, 302, 307, 308, 401, 403}
LINK_RE = re.compile(r"""(?:href|src|action|url|path)\s*[:=]\s*["']?([^"'>\s)]+)""", re.I)
JS_PATH_RE = re.compile(r"""["'](/[a-zA-Z0-9_./-]{2,})["']""")
ROBOTS_ALLOW_RE = re.compile(r"^(?:Allow|Disallow):\s*(/\S*)", re.I | re.M)


@dataclass
class Find:
    kind: str           # dir | file | sub
    path: str           # /admin  | sub.domain
    parent: str         # chain parent ("/" for roots, domain for subs)
    status: int
    size: int
    depth: int


@dataclass
class Target:
    base_url: str
    headers: dict = field(default_factory=dict)
    depth: int = 0


_DNS_SEMAPHORE = asyncio.Semaphore(64)


async def _resolve(host: str) -> list[str]:
    loop = asyncio.get_running_loop()
    try:
        async with _DNS_SEMAPHORE:
            infos = await loop.run_in_executor(None, socket.getaddrinfo, host, None)
        return sorted({i[4][0] for i in infos})
    except OSError:
        return []


def _calibration_paths(n: int = 3) -> list[str]:
    return ["/" + "".join(random.choices(string.ascii_lowercase, k=12)) for _ in range(n)]


async def _fingerprint(client: httpx.AsyncClient, base: str) -> set[tuple[int, int]]:
    """Learn (status, size) pairs that mean 'not found' for this target."""
    fp: set[tuple[int, int]] = set()
    for path in _calibration_paths():
        try:
            resp = await client.get(base.rstrip("/") + path)
        except httpx.HTTPError:
            continue
        fp.add((resp.status_code, len(resp.content)))
    return fp


def _extract_paths(text: str, current_path: str) -> set[str]:
    """Same-host absolute paths discovered in HTML/JS/robots bodies."""
    found = set()
    for raw in LINK_RE.findall(text) + JS_PATH_RE.findall(text):
        if raw.startswith(("javascript:", "mailto:", "#", "data:")):
            continue
        parsed = urllib.parse.urlsplit(raw)
        path = parsed.path
        if not path.startswith("/"):
            continue
        if path == current_path or path.rstrip("/") == current_path.rstrip("/"):
            continue
        found.add(path)
    return found


async def _fetch(client: httpx.AsyncClient, url: str, headers: dict | None):
    try:
        return await client.get(url, headers=headers, follow_redirects=True)
    except httpx.HTTPError:
        return None


def _status_style(code: int) -> str:
    if 200 <= code < 300:
        return "bold green"
    if code in (401, 403):
        return "bold yellow"
    if 300 <= code < 400:
        return "cyan"
    if code >= 500:
        return "red"
    return "dim"


def _is_interesting(code: int) -> bool:
    return (200 <= code < 300) or code in (401, 403)


async def brute_dirs(target: Target, wordlist: list[str], args) -> tuple[list[Find], set[str]]:
    """BFS over directories; returns finds and extra discovered paths (from bodies)."""
    base = target.base_url.rstrip("/")
    finds: list[Find] = []
    extra_paths: set[str] = set()
    queue: deque[tuple[str, int]] = deque([("/", 0)])
    seen_dirs = {"/"}
    statuses = set(args.statuses) if args.statuses else DEFAULT_STATUSES

    limits = httpx.Limits(max_connections=args.concurrency)
    timeout = httpx.Timeout(args.timeout)
    req_done = 0
    batch_size = len(wordlist) * (1 + (len(args.extensions) if args.extensions else 0))
    quiet = getattr(args, "quiet", False)
    async with httpx.AsyncClient(verify=False, limits=limits, timeout=timeout) as client:
        fp = await _fingerprint(client, base)
        while queue:
            current, depth = queue.popleft()
            prefix = "" if current == "/" else current.rstrip("/")
            candidates = {f"{prefix}/{w}" for w in wordlist}
            if args.extensions:
                for w in wordlist:
                    for ext in args.extensions:
                        candidates.add(f"{prefix}/{w}.{ext}")
            batch = await asyncio.gather(*[_fetch(client, base + p, target.headers)
                                          for p in sorted(candidates)])
            req_done += len(batch)
            if not quiet and (req_done % 20000 < batch_size):
                console.print(f"[dim]  progress: {req_done}+ requests sent · "
                              f"{len(finds)} findings · queue depth {len(queue)}[/dim]")

            for path, resp in zip(sorted(candidates), batch):
                if resp is None or resp.status_code not in statuses:
                    continue
                size = len(resp.content)
                if (resp.status_code, size) in fp:
                    continue  # soft-404
                if resp.status_code in (301, 302, 307, 308) and not resp.headers.get("location"):
                    continue
                kind = "dir" if path.endswith("/") or "text/html" in resp.headers.get("content-type", "") else "file"
                finds.append(Find(kind, path, current, resp.status_code, size, depth))
                style = _status_style(resp.status_code)
                console.print(f"[{style}][{resp.status_code}][/{style}] [cyan]{path}[/cyan]"
                              f" [dim]({size} B, depth {depth})[/dim>")
                if resp.status_code != 404:
                    for p in _extract_paths(resp.text, path):
                        extra_paths.add(p)
                new_dir = path if path.endswith("/") else path + "/"
                if new_dir not in seen_dirs and depth + 1 <= args.depth:
                    seen_dirs.add(new_dir)
                    queue.append((new_dir, depth + 1))

            # follow discovered paths from bodies as extra queue entries
            for p in sorted(extra_paths):
                if p not in seen_dirs and p.count("/") - 1 <= args.depth:
                    seen_dirs.add(p)
                    queue.append((p if p.endswith("/") else p + "/", depth + 1))
    return finds, extra_paths


async def _detect_wildcard(domain: str) -> list[str]:
    """Resolve two random names; if they answer, the domain is a DNS wildcard."""
    import secrets
    probes = [f"nx-{secrets.token_hex(6)}.{domain}", f"nx-{secrets.token_hex(6)}.{domain}"]
    results = await asyncio.gather(*[_resolve(p) for p in probes])
    answered = [r for r in results if r]
    if len(answered) == 2:
        return sorted({ip for r in answered for ip in r})
    return []


async def brute_subdomains(domain: str, wordlist: list[str], args,
                           target_headers: dict | None) -> list[Find]:
    """DNS-based enumeration; with --vhost, also validate via Host header baseline."""
    finds: list[Find] = []
    candidates = [f"{w}.{domain}" for w in wordlist]

    wildcard_ips = await _detect_wildcard(domain)
    if wildcard_ips:
        console.print(Panel(
            f"[bold yellow]DNS wildcard detected on {domain}[/bold yellow]\n"
            f"Any name resolves to: {', '.join(wildcard_ips)}\n"
            "[dim]DNS-based results are unreliable here. Use --vhost to validate by content, "
            "or DNS answers will be reported as UNVERIFIED.[/dim]",
            title="WILDCARD DNS", border_style="yellow",
        ))

    console.print(f"[dim]Resolving {len(candidates)} subdomains of {domain} ...[/dim]")
    total = len(candidates)
    resolved_count = 0
    answered = 0
    quiet = getattr(args, "quiet", False)

    async def _tracked(c: str) -> list[str]:
        nonlocal resolved_count, answered
        ips = await _resolve(c)
        resolved_count += 1
        if ips:
            answered += 1
        if not quiet and (resolved_count % 500 == 0 or resolved_count == total):
            console.print(f"[dim]  progress: {resolved_count}/{total} checked · {answered} found[/dim]")
        return ips

    results = await asyncio.gather(*[_tracked(c) for c in candidates])
    console.print(f"[dim]  resolution done: {answered}/{total} subdomains answered DNS[/dim]")

    if args.vhost and target_headers is not None:
        base = args.vhost_target.rstrip("/")
        limits = httpx.Limits(max_connections=args.concurrency)
        async with httpx.AsyncClient(verify=False, limits=limits) as client:
            baseline_resp = await _fetch(client, base, target_headers)
            baseline = (baseline_resp.text[:400] if baseline_resp else "")
            vhost_checks = []
            checked_candidates = []
            for cand, ips in zip(candidates, results):
                if not ips:
                    continue
                if wildcard_ips and set(ips) <= set(wildcard_ips):
                    continue  # only wildcard IPs — content check would be baseline anyway
                checked_candidates.append((cand, ips))
                vhost_checks.append(_fetch(client, base, {**target_headers, "Host": cand}))
            if wildcard_ips:
                skipped = sum(1 for _, ips in zip(candidates, results)
                              if ips and set(ips) <= set(wildcard_ips))
                if skipped:
                    console.print(f"[dim]  skipped {skipped} candidates resolving only to wildcard IPs[/dim]")
            vhost_resps = await asyncio.gather(*vhost_checks)
            checked = {}
            for (cand, ips), resp in zip(checked_candidates, vhost_resps):
                if resp is not None and resp.text[:400] != baseline:
                    m = re.search(r"<title[^>]*>(.*?)</title>", resp.text, re.I | re.S)
                    title = re.sub(r"\s+", " ", m.group(1)).strip()[:60] if m else ""
                    checked[cand] = (resp.status_code, len(resp.content), title)
            interesting: list[tuple[str, int, str]] = []
            for cand, ips in zip(candidates, results):
                if ips and cand in checked:
                    status, size, title = checked[cand]
                    finds.append(Find("sub", cand, domain, status, size, 0))
                    title_part = f' [yellow]"{title}"[/yellow]' if title else ""
                    style = _status_style(status)
                    console.print(f"[magenta][SUB][/magenta] [cyan]{cand}[/cyan]"
                                  f" [{style}][{status}][/{style}]"
                                  f" [dim]({', '.join(ips)})[/dim]{title_part}")
                    if (200 <= status < 300) or status in (401, 403):
                        interesting.append((cand, status, title))
            if interesting:
                console.print(f"\n[bold]Interesting vhosts ({len(interesting)})[/bold] — 2xx apps and 401/403 (auth-gated, prime bypass targets)")
                for cand, status, title in interesting:
                    t = f' [yellow]"{title}"[/yellow]' if title else ""
                    console.print(f"  [green][{status}][/green] [cyan]{cand}[/cyan]{t}")
    else:
        for cand, ips in zip(candidates, results):
            if ips:
                finds.append(Find("sub", cand, domain, 0, 0, 0))
                flag = " [red]UNVERIFIED (wildcard DNS)[/red]" if wildcard_ips else ""
                console.print(f"[magenta][SUB][/magenta] [cyan]{cand}[/cyan]"
                            f" [dim]({', '.join(ips)})[/dim]{flag}")
        if wildcard_ips:
            console.print("[yellow]All DNS answers above are unverified — the wildcard makes every name 'exist'.[/yellow]")
    return finds


def _print_tree(finds: list[Find]) -> None:
    dirs = [f for f in finds if f.kind != "sub"]
    if not dirs:
        return
    children: dict[str, list[Find]] = {}
    for f in dirs:
        children.setdefault(f.parent, []).append(f)
    console.print("\n[bold]Discovery chains[/bold]")
    lines: list[str] = []

    def walk(parent: str, indent: str) -> None:
        for f in sorted(children.get(parent, []), key=lambda x: x.path):
            code = f"[{f.status}]" if f.status else "[+]"
            lines.append(f"{indent}{code} {f.path}")
            walk(f.path + ("" if f.path.endswith("/") else ""), indent + "    ")

    walk("/", "")
    for line in lines:
        console.print(line)


@app.callback(invoke_without_command=True)
def _main(ctx: typer.Context) -> None:
    """Recursive directory and subdomain discovery — tuned feroxbuster."""
    if "-q" not in sys.argv and "--quiet" not in sys.argv:
        _print_banner()
    if ctx.invoked_subcommand is None:
        console.print(ctx.get_help())


@app.command()
def url(
    target: Annotated[str, typer.Argument(help="http(s)://host[:port]/path or a domain for --subs")],
    wordlist: Annotated[str, typer.Option("--wordlist", "-w", help="Path to wordlist file")] = "/usr/share/seclists/Discovery/Web-Content/common.txt",
    depth: Annotated[int, typer.Option("--depth", "-d", help="Max recursion depth")] = 3,
    extensions: Annotated[str, typer.Option("--extensions", "-x", help="e.g. php,txt,bak (comma list; 'none' disables)")] = "",
    subs: Annotated[bool, typer.Option("--subs", help="Enumerate subdomains of the target domain")] = False,
    sub_wordlist: Annotated[str | None, typer.Option("--sub-wordlist", help="Defaults to the same wordlist")] = None,
    sub_depth: Annotated[int, typer.Option("--sub-depth", help="Recurse into found subdomains' subdomains")] = 1,
    vhost: Annotated[bool, typer.Option("--vhost", help="Validate subdomains via Host header (needs --vhost-target)")] = False,
    vhost_target: Annotated[str | None, typer.Option("--vhost-target", help="Base URL used for vhost probing")] = None,
    concurrency: Annotated[int, typer.Option("--concurrency", "-c")] = 30,
    timeout: Annotated[float, typer.Option("--timeout", "-t")] = 10.0,
    statuses: Annotated[str | None, typer.Option("--statuses", "-s", help="Comma list, e.g. 200,204,301,401,403")] = None,
    headers: Annotated[str | None, typer.Option("--header", "-H", help="'Name: value' (repeatable via comma)")] = None,
    json_output: Annotated[str | None, typer.Option("--json")] = None,
    quiet: Annotated[bool, typer.Option("--quiet", "-q")] = False,
) -> None:
    """Recursive directory and/or subdomain discovery."""
    args = type("A", (), {
        "depth": depth, "concurrency": concurrency, "timeout": timeout,
        "extensions": [] if extensions.lower() == "none" else [e for e in extensions.split(",") if e],
        "statuses": {int(s) for s in statuses.split(",")} if statuses else None,
        "vhost": vhost, "vhost_target": vhost_target or (target if target.startswith("http") else f"http://{target}"),
        "quiet": quiet,
    })()

    hdrs = {}
    if headers:
        for h in headers.split(","):
            if ":" in h:
                k, v = h.split(":", 1)
                hdrs[k.strip()] = v.strip()

    words = [w.strip() for w in open(wordlist, encoding="utf-8", errors="replace")
             if w.strip() and not w.startswith("#")]

    parsed = urllib.parse.urlsplit(target if "://" in target else f"http://{target}")
    domain = parsed.hostname or target
    all_finds: list[Find] = []

    if subs:
        sub_words = [w.strip() for w in open(sub_wordlist or wordlist, encoding="utf-8", errors="replace")
                     if w.strip() and not w.startswith("#")]
        all_finds += asyncio.run(brute_subdomains(domain, sub_words, args, hdrs or None))
        if sub_depth > 1:
            for f in [x for x in all_finds if x.kind == "sub"]:
                labels = f.path[: -len(domain) - 1].split(".")
                if len(labels) < sub_depth:
                    console.print(f"[dim]Recursing into {f.path} ...[/dim]")
                    all_finds += asyncio.run(brute_subdomains(f.path, sub_words, args, hdrs or None))
    else:
        base = f"{parsed.scheme}://{parsed.netloc}{parsed.path if parsed.path.endswith('/') else parsed.path + '/'}"
        finds, extra = asyncio.run(brute_dirs(Target(base, hdrs), words, args))
        all_finds += finds
        if extra:
            console.print(f"[dim]+ {len(extra)} extra paths from robots/links/JS[/dim]")

    _print_tree(all_finds)

    dirs = [f for f in all_finds if f.kind != "sub"]
    interesting = [f for f in dirs if _is_interesting(f.status)]
    if interesting:
        console.print(f"\n[bold]Interesting paths ({len(interesting)})[/bold] — 2xx resources and 401/403 (auth-gated, prime bypass targets)")
        for f in sorted(interesting, key=lambda x: (x.status, x.path)):
            console.print(f"  [{_status_style(f.status)}][{f.status}][/{_status_style(f.status)}]"
                          f" [cyan]{f.path}[/cyan] [dim]({f.size} B)[/dim]")

    if json_output:
        with open(json_output, "w", encoding="utf-8") as fh:
            json.dump([f.__dict__ for f in all_finds], fh, indent=2, ensure_ascii=False)
        console.print(f"[dim]Results written to {json_output}[/dim]")
    console.print(f"[dim]{len(all_finds)} total findings[/dim]")


if __name__ == "__main__":
    app()
