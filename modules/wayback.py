# modules/wayback.py — historical URL mining (Wayback Machine CDX API)
#   The bug-bounty gold mine: old endpoints, removed files, forgotten JS,
#   API paths and backup-looking files that still exist on the live origin.

import re
import sys
import urllib.parse

sys.path.insert(0, ".")
from core import net
from core.util import bullet, head, kv, save_json

INTERESTING_EXT = (".js", ".json", ".sql", ".bak", ".old", ".txt", ".xml",
                   ".zip", ".tar", ".gz", ".db", ".conf", ".env", ".yml", ".yaml")
SENSITIVE_HINTS = ("admin", "api", "config", "backup", "debug", "token",
                   "private", "secret", "dev", "staging", "test", "user",
                   "account", "password", "key", "internal")


def run(domain, limit=30000):
    domain = net.normalize_domain(domain)
    try:
        _st, j = net.http_json(
            f"https://web.archive.org/cdx/search/cdx?url=*.{domain}/*"
            f"&output=json&fl=original,timestamp,statuscode&collapse=urlkey"
            f"&limit={limit}", timeout=40, retries=1)
    except Exception as e:
        return [{"wayback_error": str(e)[:150]}]
    rows = (j or [])[1:]
    urls = [str(r[0]) for r in rows]
    f = [{"archived_urls": len(urls)}]

    endpoints = sorted({u.split("?")[0] for u in urls})
    interesting = [u for u in endpoints if u.lower().endswith(INTERESTING_EXT)]
    sensitive = [u for u in endpoints if any(h in u.lower() for h in SENSITIVE_HINTS)]
    params = sorted({f"{u.split('?')[0]}?{u.split('?', 1)[1].split('&')[0]}"
                     for u in urls if "?" in u})

    f.append({"paths_total": len(endpoints)})
    f.append({"interesting_files": interesting[:200]})
    f.append({"sensitive_looking_paths": sensitive[:150]})
    f.append({"unique_params_sample": params[:120]})
    snapshots = [{"url": str(r[0]), "when": str(r[1]), "status": str(r[2])}
                 for r in rows[:40] if len(r) >= 3]
    f.append({"sample_snapshots": snapshots})
    return f


def main():
    import argparse
    p = argparse.ArgumentParser(description="Wayback historical URL mining")
    p.add_argument("domain")
    p.add_argument("--json", metavar="FILE")
    a = p.parse_args()
    head(f"Wayback mining — {a.domain}")
    res = run(a.domain)
    for r in res:
        if isinstance(r, dict) and "interesting_files" in r:
            kv("interesting files", len(r["interesting_files"]))
            bullet(r["interesting_files"][:30])
            continue
        if isinstance(r, dict) and "sensitive_looking_paths" in r:
            kv("sensitive-looking paths", len(r["sensitive_looking_paths"]))
            bullet(r["sensitive_looking_paths"][:30], color=C.RED if False else None)
            continue
        kv(" | ".join(r)[:60], " ".join(f"{k}={str(v)[:60]}" for k, v in r.items()))
    if a.json:
        save_json(a.json, res)


if __name__ == "__main__":
    main()
