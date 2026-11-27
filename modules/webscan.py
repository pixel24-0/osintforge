# modules/webscan.py — HTTP surface recon for bug-bounty triage
#   security-header audit · TLS certificate · tech fingerprint ·
#   robots.txt/sitemap listing · CORS reflection · a light common-files
#   probe (single polite GET per path — nothing destructive, no auth bypass)
#   Everything reads public responses exactly like curl would.

import re
import ssl
import socket
import sys
import urllib.parse
import urllib.request

sys.path.insert(0, ".")
from core import net
from core.util import bullet, head, kv, run_pool, save_json, warn

SECURITY_HEADERS = {
    "strict-transport-security": "HSTS missing (http fallback possible)",
    "content-security-policy": "CSP missing (XSS risk in modern apps)",
    "x-content-type-options": "MIME sniffing not blocked",
    "x-frame-options": "clickjacking protection missing",
    "referrer-policy": "referrer policy unset",
    "permissions-policy": "permissions policy unset",
}
COMMON_FILES = ["/robots.txt", "/sitemap.xml", "/.env", "/.git/config",
                "/composer.json", "/package.json", "/wp-login.php",
                "/phpinfo.php", "/.DS_Store", "/backup.zip", "/admin/",
                "/api/", "/swagger.json", "/graphql"]

TECH_SIGNATURES = [
    (r"wp-content|wp-json", "WordPress"), (r"drupal", "Drupal"),
    (r"laravel_session|XSRF-TOKEN.*laravel", "Laravel"),
    (r"Next\.js|__NEXT_DATA__", "Next.js"), (r"Nuxt", "Nuxt"),
    (r"Django|csrftoken", "Django"), (r"cloudflare", "Cloudflare"),
    (r"Shopify|shopify\.js", "Shopify"), (r"Squarespace", "Squarespace"),
    (r"Wix|wixstatic", "Wix"), (r"joomla", "Joomla"),
    (r"react|_reactListening", "React"), (r"vue", "Vue.js"),
]


def _base(url):
    if not url.startswith("http"):
        url = "http://" + url
    return url.rstrip("/")


def _tls(host, port=443):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=8) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as s:
                cert = s.getpeercert() or {}
        sans = [v for _k, v in cert.get("subjectAltName", [])]
        flat_sub = {k: v for rdn in cert.get("subject", []) for k, v in rdn}
        flat_iss = {k: v for rdn in cert.get("issuer", []) for k, v in rdn}
        return {"tls_subject": flat_sub.get("commonName", ""),
                "tls_issuer": flat_iss.get("organizationName", ""),
                "tls_not_after": cert.get("notAfter", ""), "tls_san_count": len(sans),
                "tls_sans": sans[:24]}
    except Exception as e:
        return {"tls_error": str(e)[:80]}


def run(target, probe_files=True):
    base = _base(target)
    host = urllib.parse.urlparse(base).hostname or net.normalize_domain(target)
    f = []

    # TLS first (do not fail the module if the host is HTTP-only)
    tls = _tls(host)
    if tls.get("tls_subject") or tls.get("tls_error"):
        f.append(tls)
        if tls.get("tls_sans"):
            f.append({"cert_domains": tls["tls_sans"]})

    st, body = net.http_get(base, timeout=12)
    f.append({"http_status": st, "url": base})
    headers = {}
    try:
        r = urllib.request.Request(base, headers={"User-Agent": net.UA})
        with urllib.request.urlopen(r, timeout=12) as resp:
            headers = dict(resp.headers)
    except Exception as e:
        f.append({"fetch_note": str(e)[:100]})

    # security-header audit
    for h, why in SECURITY_HEADERS.items():
        present = any(k.lower() == h for k in headers)
        if not present:
            f.append({"missing_header": h, "impact": why})

    # fingerprint: headers + body
    blob = " ".join(headers.values()) + " " + body[:60000]
    techs = {t for rx, t in TECH_SIGNATURES if re.search(rx, blob, re.I)}
    if headers.get("server"):
        f.append({"server_header": headers["server"]})
    if headers.get("x-powered-by"):
        f.append({"x-powered-by": headers["x-powered-by"]})
    if techs:
        f.append({"tech": sorted(techs)})

    # CORS misconfig: reflect arbitrary origin?
    try:
        r2 = urllib.request.Request(base, headers={"User-Agent": net.UA,
                                                   "Origin": "https://evil.example.com"})
        with urllib.request.urlopen(r2, timeout=8) as resp2:
            acao = resp2.headers.get("Access-Control-Allow-Origin", "")
            acac = resp2.headers.get("Access-Control-Allow-Credentials", "")
        if acao in ("https://evil.example.com", "*"):
            f.append({"cors": acao,
                      "allow_credentials": acac,
                      "note": "origin reflected — audit before reporting" if acac.lower() == "true"
                              else "wildcard/reflection (low severity unless creds)"})
    except Exception:
        pass

    # robots/sitemap
    st3, robots = net.http_get(base + "/robots.txt", timeout=8)
    if st3 == 200 and "user-agent" in robots.lower():
        dis = re.findall(r"Disallow:\s*(\S+)", robots)
        f.append({"robots_disallow_paths": dis[:30] if dis else ["(empty)"]})
    st4, smap = net.http_get(base + "/sitemap.xml", timeout=8)
    if st4 == 200 and "<loc>" in smap:
        locs = re.findall(r"<loc>\s*([^<\s]+)", smap)
        f.append({"sitemap_urls": len(locs), "sample": locs[:12]})

    # polite common-file probe
    if probe_files:
        paths = COMMON_FILES

        def probe(p):
            try:
                s, b = net.http_get(base + p, timeout=7)
                if s in (200, 401, 403) and len(b) > 20 and \
                        not b.lstrip().lower().startswith("<!doctype html>"):
                    return {"path": p, "status": s, "size": len(b)}
                if s == 200 and p in ("/.env", "/.git/config") and ("=" in b or "[" in b):
                    return {"path": p, "status": s, "size": len(b),
                            "note": "CONTENT LOOKS REAL — verify manually"}
            except Exception:
                return None
            return None

        found = [r for r in run_pool(probe, paths, workers=8) if r]
        f.append({"interesting_paths": found})

    # title
    m = re.search(r"<title[^>]*>(.*?)</title>", body, re.S | re.I)
    if m:
        f.append({"title": m.group(1).strip()[:100]})
    return f


def main():
    import argparse
    p = argparse.ArgumentParser(description="HTTP surface recon")
    p.add_argument("target", help="domain or URL")
    p.add_argument("--no-files", action="store_true")
    p.add_argument("--json", metavar="FILE")
    a = p.parse_args()
    head(f"Web recon — {a.target}")
    warn("polite mode: single GET per path, timeouts everywhere")
    res = run(a.target, probe_files=not a.no_files)
    for r in res:
        if isinstance(r, dict) and "interesting_paths" in r:
            kv("interesting paths", len(r["interesting_paths"]))
            bullet([f"{x['path']} → {x['status']} ({x['size']}B)"
                    + f" {x.get('note', '')}" for x in r["interesting_paths"]])
            continue
        kv([k for k in r][0] if r else "-", " ".join(f"{k}={v}" for k, v in r.items())[:170])
    if a.json:
        save_json(a.json, res)


if __name__ == "__main__":
    main()
