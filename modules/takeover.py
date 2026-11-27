# modules/takeover.py — subdomain takeover fingerprints
#   Classic passive technique: CNAME points at a deprovisioned service whose
#   endpoint answers with the service's "no such app" signature. Fingerprints
#   follow the public can-i-take-over-xyz knowledge base (community wisdom,
#   used by every bug-bounty recon workflow). Read-only: DNS + one GET.

import sys

sys.path.insert(0, ".")
from core import net
from core.util import bullet, head, kv, run_pool, save_json

# (service, cname patterns, body/HTTP signature, status)
FINGERPRINTS = [
    ("GitHub Pages", ["github.io"], "There isn't a GitHub Pages site here.", "vulnerable-ish (needs repo)"),
    ("Heroku", ["herokuapp.com"], "No such app", "vulnerable-ish (needs app claim)"),
    ("AWS S3", ["s3.amazonaws.com", ".s3-website", "s3.dualstack."],
     "NoSuchBucket", "vulnerable (bucket can be recreated)"),
    ("Azure", ["azurewebsites.net", "cloudapp.azure.com", "blob.core.windows.net"],
     "404 Web Site not found", "vulnerable-ish"),
    ("Shopify", ["myshopify.com"], "Sorry, this shop is currently unavailable.", "not vulnerable"),
    ("Fastly", ["fastly.net"], "Fastly error: unknown domain", "vulnerable-ish (needs domain claim)"),
    ("Tumblr", ["tumblr.com"], "There's nothing here.", "vulnerable-ish"),
    ("WordPress.com", ["wordpress.com"], "Do you want to register", "vulnerable-ish"),
    ("Surge.sh", ["surge.sh"], "project not found", "vulnerable"),
    ("Pantheon", ["pantheonsite.io"], "404 error unknown site", "vulnerable"),
    ("Tilda", ["tilda.ws"], "Please renew your subscription", "vulnerable-ish"),
    ("Readme.io", ["readme.io"], "Project doesnt exist... yet", "vulnerable"),
    ("Webflow", ["webflow.io"], "404 - Page Not Found", "vulnerable-ish"),
    ("Vercel", ["vercel.app"], "The deployment could not be found", "not vulnerable"),
    ("Netlify", ["netlify.app", "netlify.global.ssl.fastly.net"],
     "Not Found - Request ID", "not vulnerable (needs DNS claim)"),
]


def check_host(host):
    """Return finding dict when a host looks like a takeover candidate."""
    cn = net.dns_resolve(host, "CNAME")
    cname = (cn or [""])[0] if cn else ""
    a = net.resolve_ips(host)
    finding = {"subdomain": host}
    if cname:
        finding["cname"] = cname
    svc = None
    for name, pats, sig, verdict in FINGERPRINTS:
        if any(p in (cname or "").lower() for p in pats):
            svc = (name, sig, verdict)
            break
    if not svc:
        return None
    name, sig, verdict = svc
    body = ""
    try:
        st, body = net.http_get(f"http://{host}", timeout=8)
        finding["http_status"] = st
    except net.NetError:
        finding["http_status"] = "unreachable"
    finding["service"] = name
    finding["signature_match"] = sig.lower() in (body or "").lower() or \
        (verdict.startswith("vulnerable") and finding["http_status"] in ("unreachable", 404))
    finding["verdict"] = verdict
    if finding["signature_match"] or verdict.startswith("vulnerable"):
        finding["severity_note"] = "verify manually, then report via the program's policy"
    return finding


def run(hosts, workers=12):
    """hosts: list of subdomains (from subdomains.py or a file)."""
    out = []
    results = run_pool(check_host, hosts, workers=workers)
    candidates = [r for r in results if r]
    for c in candidates:
        out.append(c)
    out.insert(0, {"checked": len(hosts), "candidates": len(candidates)})
    return out


def main():
    import argparse
    p = argparse.ArgumentParser(description="subdomain takeover fingerprints")
    p.add_argument("hosts", nargs="+", help="subdomains to check")
    p.add_argument("--json", metavar="FILE")
    a = p.parse_args()
    head("Takeover check")
    res = run(a.hosts)
    for r in res:
        if "checked" in r:
            kv("checked", r["checked"]); kv("candidates", r["candidates"]); continue
        kv(r.get("subdomain", "?"), f"{r.get('service')} — {r.get('verdict')}"
           f" (cname={r.get('cname', '-')})")
    if a.json:
        save_json(a.json, res)


if __name__ == "__main__":
    main()
