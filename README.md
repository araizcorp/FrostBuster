# FrostBuster

![Category](https://img.shields.io/badge/ARAIZCORP-FROSTBUSTER-red?style=for-the-badge) ![Python](https://img.shields.io/badge/PYTHON-3.9%2B-green?style=for-the-badge&logo=python&logoColor=white) ![Author](https://img.shields.io/badge/AUTHOR-PEDRO%20ARAIZ%20(ARAIZCORP)-1f2937?style=for-the-badge) [![Stars](https://img.shields.io/github/stars/araizcorp/FrostBuster?style=for-the-badge&color=gold)](https://github.com/araizcorp/FrostBuster/stargazers)


```text
  ___                        _              _
 | __|_ _  _ _ _  _ _ _  _ _(_)__ _ _ _  __| |
 | _/ _|| || | ' \| '_| || | / _| '_| || / _` |
 |_|\__| \_,_|_||_|_|   \_, |_\__|_|  \_,_\__,_|
                       |__/
  Recursive discovery tuned · AraizCorp Security Research
```

**FrostBuster** is a recursive content discovery tool, a "tuned" feroxbuster:
directory brute force with **anti-soft-404 calibration**, **subdomains via DNS and/or
vhost (Host header with catch-all baseline comparison)**, and true recursion — when it
finds `/admin/` it keeps searching inside `/admin/...` and shows you the full
**chain tree** at the end. It is part of AraizCorp's arsenal; **RedHarpoon is not
available to the public** — FrostBuster is published as a standalone, free tool.

## What sets it apart from a standard feroxbuster

- **Anti-soft-404 calibration**: before brute forcing, it requests 3 random paths and
  learns which `(status, size)` means "does not exist" on that target. Anything matching
  the fingerprint is discarded (goodbye "200 for everything" false positives).
- **Extra path sources**: parses `robots.txt`, HTML links (`href/src/action`), path
  strings in JS and same-site inline references, and feeds them into the recursive
  queue.
- **Subdomains via DNS** (async resolution) **or via vhost** (`--vhost` compares the
  response against the catch-all baseline — detects virtual hosts DNS does not
  resolve). Validated vhosts also show the page **`<title>`** so you see which
  service each subdomain is at a glance: `[SUB] admin.t "Grafana Login"`.
- **DNS wildcard detection**: two random names are resolved before enumerating; if
  they answer, the domain is a wildcard and DNS results are flagged
  `UNVERIFIED` (or filtered to content-validated vhosts in `--vhost` mode) —
  no more 100k fake subdomains from `*.example.com` records.
- **Live progress counters** for both phases: `progress: X/Y checked · N found`
  during DNS resolution and every ~20k requests during directory brute force.
- **Recursive subdomains** (`--sub-depth N`): finds `dev.example.com` and can then
  search `ci.dev.example.com`.
- **Chain tree** at the end: see `/` → `/admin/` → `/admin/users/` →
  `/admin/users/export.php` with their status codes.

## Installation

```bash
git clone <repository-url> FrostBuster
cd FrostBuster
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
```

Or use the bundled installer:

```bash
chmod +x install.sh && ./install.sh
export PATH="$HOME/.local/bin:$PATH"
```

## Usage

```bash
# Recursive directories (wordlist, depth 3, common extensions)
frostbuster url http://10.10.10.10 -w /usr/share/seclists/Discovery/Web-Content/common.txt
frostbuster url http://10.10.10.10 -w common.txt -d 4 -x php,txt,bak
frostbuster url http://10.10.10.10/app/ -w raft-medium-words.txt -x none -c 50

# Subdomains via DNS
frostbuster url example.com --subs -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt

# Subdomains via vhost (detects vhosts that don't resolve via DNS)
frostbuster url http://10.10.10.10 --subs --vhost --vhost-target http://10.10.10.10 \
    -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt

# Recursive subdomains: if it finds dev.example.com, it searches inside dev.example.com too
frostbuster url example.com --subs --sub-depth 2 -w subdomains.txt

# Headers (authenticated session) and export
frostbuster url http://10.10.10.10 -w common.txt -H "Cookie: PHPSESSID=abc" --json out.json
```

## Output

```
[200] /admin/ (1240 B, depth 0)
[200] /admin/users/ (811 B, depth 1)
[401] /admin/panel (302 B, depth 1)
[200] /admin/users/export.php (300 B, depth 2)

Discovery chains
[200] /admin/
    [200] /admin/users/
        [200] /admin/users/export.php
    [401] /admin/panel
```

Interesting statuses by default: `200,204,301,302,307,308,401,403` (tune with
`--statuses`). `401/403` are reported because they usually precede bypasses.

## Notes

- `--vhost` needs `--vhost-target` (or it infers it from the argument); it compares the
  first 400 bytes of each response against the baseline to tell a real vhost from the
  catch-all.
- Directory recursion is **BFS by depth** and always stays on the same host (it does
  not leak into linked domains).
- Responsible use: your own systems, labs or explicit authorization only.

---

Part of [RedHarpoon](https://github.com/araizcorp) by AraizCorp Security Research —
the private offensive-security mega-tool. Did it work for you? Star the repo:
https://github.com/araizcorp

---

> ⭐ **If FrostBuster helped your workflow, please leave a Star on [FrostBuster](https://github.com/araizcorp/FrostBuster)!**
