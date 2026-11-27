# osintforge

[![CI](https://github.com/pixel24-0/osintforge/actions/workflows/ci.yml/badge.svg)](https://github.com/pixel24-0/osintforge/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-3fb950.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Kali%20%2F%20Debian-blue.svg)](#install)
[![Python](https://img.shields.io/badge/python-3.8%2B-3776ab.svg)](#requirements)
[![Modules](https://img.shields.io/badge/OSINT%20modules-20-f85149.svg)](#the-20-modules)

**A deep OSINT framework for Kali Linux — 20 live modules, zero dependencies, built for ethical hackers and bug-bounty hunters.** Not a link dump: every module makes real requests, parses real answers and hands back structured findings — plus a unified orchestrator that runs them all and produces a JSON/HTML report.

> <img src="assets/shir-o-khorshid.svg" width="28" alt="Shir-o-Khorshid" valign="middle"> توضیحات فارسی: [README-fa.md](README-fa.md)

```text
  ▄▄▄  ▄▄▄▖▗▄▖ ▗▄▖ ▟▙ █          OSINTFORGE v1.0
  █ █ █▄▄▌▐▌▐▌▐▌ ▐▌ ▐▌ █  deep open-source intelligence for Kali
  █ █ █ ▄▌▝▞ ▜▌▝▚▞  ▐▌ █▖ 20 modules · ethical hacking · bug bounty
```

## The 20 modules

| Module | Target | What it actually does |
|---|---|---|
| `dnsrecon` | domain | hand-rolled DNS resolver (UDP-53 + **DNS-over-HTTPS fallback**): A/AAAA/NS/MX/TXT/SOA/CNAME, SPF/DMARC/**DKIM selector sweep**, CAA, DNSKEY, 14 SRV probes, PTR, **AXFR attempt**, 360-name subdomain brute |
| `subdomains` | domain | **6 passive sources** merged + deduped: crt.sh, AlienVault OTX, HackerTarget, Wayback CDX, urlscan.io, RapidDNS — then live-resolved |
| `webscan` | url | security-header audit (6 headers + impact), **TLS cert parse** (issuer/SANs/expiry), tech fingerprint (12 engines), CORS origin-reflection check, robots/sitemap extraction, polite common-file probe |
| `takeover` | hosts | **15-service subdomain takeover fingerprints** (GitHub Pages, S3, Heroku, Azure, Fastly…) with CNAME + body-signature matching |
| `wayback` | domain | historical URL mining: interesting files, sensitive-looking paths, unique parameters, sample snapshots |
| `ipinfo` | ip/domain | geo + ASN + ISP via ipwho.is (fallback ip-api), proxy/hosting flags, PTR, **IP ownership via RDAP** |
| `whois` | domain | RDAP (always works) **+ raw port-43 whois** with field extraction (registrar, dates, abuse contact) |
| `dorks` | domain | 25 deep bug-bounty dorks (env/config, backups, admin panels, tokens, cloud storage, stealer hints…) — click-ready Google/Bing/GitHub/Gist URLs |
| `email` | email/domain | syntax + **MX deliverability**, Gravatar existence, **10-pattern permutations**, disposable-domain list, breach-registry links |
| `usernames` | username | presence check across **45 platforms** with per-site false-positive filters |
| `social` | username | live Telegram bio/members, GitHub deep dig (**commit author emails**, orgs), YouTube metadata + 14 deep-link pivots |
| `people` | name | organized manual-pivot kit: people-search, professional/academic, registries, news — geo-refined with `--city` |
| `phone` | phone | parse + country codes, **Iranian mobile carrier heuristics** (MCI/Irancell/Rightel), 9-pivot lookup kit |
| `metadata` | file | pure-Python **EXIF walker incl. GPS → Google Maps link**, PDF/DOCX/XLSX authorship, PNG chunks |
| `darkweb` | query/onion | **Ahmia onion search** (clearnet), direct `.onion` probe **through local Tor SOCKS5**, ransomware-tracker links |
| `leaks` | email/domain | breach registries + GitHub exposure dorks — enumerates and hands to proper channels, **never fetches credentials** |
| `crypto` | address | **BTC live via Blockstream Esplora**: balance, tx count, activity window, entity hints; ETH via Blockchair + explorer links |
| `company` | company/domain | corporate registries, **SEC EDGAR full-text search**, tech-stack intel via job boards, news/filing pivots |
| `githubrecon` | user/org/domain | user/org details, public members, recent repos, **commit author emails**, code-search dorks (PAT optional) |
| `scan` | host | zero-dependency **TCP connect scan** with banner grabbing (in-scope hosts only — nmap is still king) |

## One command, one report

```bash
python3 osintforge.py example.com                      # default domain set (10 modules)
python3 osintforge.py example.com --all                # everything
python3 osintforge.py example.com --fast               # skip slow work (brute/history)
python3 osintforge.py example.com --modules subdomains,webscan,takeover
python3 osintforge.py @torvalds --type username        # identity sweep
python3 osintforge.py "+989121234567" --type phone     # phone pivot
python3 osintforge.py photo.jpg --type file            # EXIF/GPS geoint
python3 osintforge.py example.com --json out.json --html report.html
python3 osintforge.py --list                           # module table
```

Every module also runs standalone with the same output: `python3 modules/subdomains.py example.com --json subs.json`.

## Install

```bash
git clone https://github.com/pixel24-0/osintforge.git
cd osintforge
./install.sh                 # osintforge + 20 shortcuts into ~/.local/bin
osintforge example.com --fast
osint-subdomains target.ir   # or call any module directly
```

**Requirements:** Python 3.8+ and nothing else — the whole framework is **stdlib-only** (urllib, socket, ssl, struct, zipfile). Optional: a running Tor daemon (`sudo apt install tor`) unlocks direct `.onion` probing in the darkweb module.

## Design decisions

* **Hand-rolled DNS stack** — query builder + response parser (name compression, MX/TXT/SOA/SRV/CAA/DNSKEY) so DNS never depends on system tools; DoH (Google/Cloudflare JSON) as automatic fallback when UDP-53 is blocked.
* **Free, keyless sources everywhere** — every module works out of the box. Where a key would add depth (GitHub code search), the module says so and hands you the exact browser dork.
* **Structured findings** — every module returns a list of dicts; the orchestrator renders terminal colour, JSON and a self-contained dark HTML report from the same data.
* **Polite by default** — one request per question, small retries, strict timeouts, concurrency capped, and the HTTP file probe is a single GET per path.

## Ethics

`osintforge` collects **public data only** — DNS records, HTTP responses, archives and free public APIs. It never attacks, never breaks authentication, never fetches or exposes credentials, and never evades detection. Use it against your own assets, authorized bug-bounty scope, or CTFs. Anything else is your responsibility, not the tool's.

## Tested

* 20 offline unit tests (DNS packet build **and parse**, whois filtering, email permutations, phone parsing, takeover fingerprints, crypto address validation, report HTML, registry consistency) — `python3 tests/run_tests.py`
* `--live` smoke tests against real endpoints (crt.sh, ipwho.is, DoH)
* Live-verified in development: subdomain enum on a real Iranian domain (5 live hosts), username sweep (19 real hits for `torvalds`), Satoshi genesis address (57.7 BTC received), example.com security-header audit
* CI on Ubuntu 22.04 + 24.04 runs the offline suite on every push

## License

MIT — see [LICENSE](LICENSE). Project: **OSINTForge**.
