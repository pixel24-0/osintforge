# modules/subdomains.py — passive subdomain enumeration, six free sources
#   crt.sh (CT logs) · AlienVault OTX passive DNS · HackerTarget
#   Wayback Machine CDX · urlscan.io · RapidDNS — merged, deduped,
#   live-resolved (A record) and HTTP-probed on demand.

import re
import sys

sys.path.insert(0, ".")
from core import net
from core.util import bullet, head, kv, run_pool, save_json


def _crtsh(domain):
    try:
        _st, j = net.http_json(
            f"https://crt.sh/?q=%.{domain}&output=json&exclude=expired",
            timeout=25, retries=1)
        names = set()
        for row in j or []:
            for n in re.split(r"\s*,\s*", row.get("name_value", "")):
                n = n.strip().lower()
                if n.endswith("." + domain) or n == domain:
                    names.add(n)
        return names, "crt.sh"
    except Exception:
        return set(), "crt.sh"


def _otx(domain):
    try:
        _st, j = net.http_json(
            f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/"
            f"passive_dns", timeout=25)
        return {p["hostname"].lower() for p in j.get("passive_dns", [])
                if p.get("hostname", "").endswith(domain)}, "otx"
    except Exception:
        return set(), "otx"


def _hackertarget(domain):
    try:
        st, body = net.http_get(
            f"https://api.hackertarget.com/hostsearch/?q={domain}", timeout=15)
        if st == 200 and "," in body:
            return {ln.split(",")[0].strip().lower() for ln in body.splitlines()
                    if ln and ln.endswith(domain)}, "hackertarget"
    except Exception:
        pass
    return set(), "hackertarget"


def _wayback(domain):
    try:
        _st, j = net.http_json(
            f"https://web.archive.org/cdx/search/cdx?url=*.{domain}/*"
            f"&output=json&fl=original&collapse=urlkey&limit=20000", timeout=30)
        hosts = set()
        for row in (j or [])[1:]:
            m = re.match(r"^[a-z0-9._-]+", str(row[0]).replace("https://", "")
                         .replace("http://", ""))
            if m:
                h = m.group(0).rstrip(".")
                if h.endswith(domain):
                    hosts.add(h)
        return hosts, "wayback"
    except Exception:
        return set(), "wayback"


def _urlscan(domain):
    try:
        _st, j = net.http_json(
            f"https://urlscan.io/api/v1/search/?q=domain:{domain}&size=1000",
            timeout=20)
        hosts = set()
        for r in j.get("results", []):
            p = (r.get("page", {}) or {}).get("domain", "").lower()
            if p.endswith(domain):
                hosts.add(p)
        return hosts, "urlscan"
    except Exception:
        return set(), "urlscan"


def _rapiddns(domain):
    try:
        st, body = net.http_get(
            f"https://rapiddns.io/subdomain/{domain}?full=1", timeout=15)
        if st == 200:
            return {h.lower() for h in re.findall(
                r"([a-z0-9._-]+\." + re.escape(domain) + r")", body)}, "rapiddns"
    except Exception:
        pass
    return set(), "rapiddns"


def run(domain, resolve=True, workers=20):
    domain = net.normalize_domain(domain)
    srcs = run_pool(
        lambda fn: fn(domain),
        [_crtsh, _otx, _hackertarget, _wayback, _urlscan, _rapiddns],
        workers=6)
    merged, per_source = set(), []
    for names, label in srcs:
        if names:
            per_source.append({"source": label, "count": len(names)})
            merged |= names
    f = [{"sources": per_source}, {"unique_subdomains": len(merged)}]

    if resolve and merged:
        def chk(h):
            ips = net.resolve_ips(h)
            return (h, ips) if ips else None

        live = [r for r in run_pool(chk, sorted(merged), workers=workers) if r]
        f.append({"live": [{"subdomain": h, "ips": ips} for h, ips in live]})
        f.append({"live_count": len(live)})
    else:
        f.append({"list": sorted(merged)})
    return f


def main():
    import argparse
    p = argparse.ArgumentParser(description="passive subdomain enum (6 sources)")
    p.add_argument("domain")
    p.add_argument("--no-resolve", action="store_true")
    p.add_argument("--json", metavar="FILE")
    a = p.parse_args()
    head(f"Subdomain enum — {a.domain}")
    res = run(a.domain, resolve=not a.no_resolve)
    for r in res:
        if "sources" in r:
            for s in r["sources"]:
                kv(s["source"], s["count"])
        elif "live" in r:
            kv("live hosts", len(r["live"]))
            bullet([f"{x['subdomain']} → {', '.join(x['ips'])}"
                    for x in r["live"]], max_rows=50)
        else:
            kv(k := list(r)[0], str(r[k])[:80] if not isinstance(r[k], list)
               else f"{len(r[k])} items")
    if a.json:
        save_json(a.json, res)


if __name__ == "__main__":
    main()
