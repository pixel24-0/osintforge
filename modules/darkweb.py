# modules/darkweb.py — dark-web OSINT without a Tor daemon
#   1) Ahmia (clearnet search over onion services) — parsed live
#   2) onion.live / hosted onion-registry lookups (clearnet)
#   3) direct .onion probing THROUGH a local Tor SOCKS5 when available
#   4) ransomware/leak-site trackers & paste sites as deep links
#   Ethics: indexes public search engines only — nothing is broken into.

import re
import sys

sys.path.insert(0, ".")
from core import net
from core.util import bullet, head, kv, save_json, warn


def ahmia_search(query):
    """Ahmia indexes .onion services; its clearnet search is public HTML."""
    try:
        st, body = net.http_get(
            f"https://ahmia.fi/search/?q={urllib_quote(query)}", timeout=15)
        results = []
        for m in re.finditer(
                r'class="result".*?<a href="(https?://[^"]+)"[^>]*>(.*?)</a>',
                body, re.S):
            url, title = m.group(1), re.sub(r"<[^>]+>", "", m.group(2)).strip()
            if ".onion" in url:
                results.append({"title": title[:80], "onion_url": url})
        return results[:20] or [{"note": "no onion results parsed (page layout "
                                          "may have changed)"}]
    except Exception as e:
        return [{"ahmia_error": str(e)[:100]}]


def urllib_quote(q):
    import urllib.parse
    return urllib.parse.quote_plus(q)


def onion_probe(onion, tor_port=9050):
    """Direct probe through a local Tor SOCKS5 (works only if tor runs)."""
    try:
        st, body = net.tor_onion_fetch(onion.strip(), port=tor_port)
        title = re.search(r"<title[^>]*>(.*?)</title>", body, re.S | re.I)
        return {"onion": onion, "http_status": st,
                "title": title.group(1).strip()[:80] if title else "(no title)"}
    except Exception as e:
        return {"onion": onion, "error": str(e)[:120]}


def run(query=None, onion=None):
    f = []
    if query:
        f.append({"ahmia_onion_search": ahmia_search(query)})
        f.append({"clearnet_trackers": {
            "ransomwatch": "https://ransomwatch.telemetry.ltd/",
            "ransomware_live": "https://www.ransomware.live/",
            "leaksite_lookup": f"https://www.ransomware.live/search?q={urllib_quote(query or '')}",
            "dark_search_hub": "https://onionsearchengine.com/",
            "onionsearch": f"https://onionsearchengine.com/search.php?search={urllib_quote(query or '')}",
        }})
    if onion:
        warn("direct .onion probe needs Tor running locally (port 9050)")
        f.append(onion_probe(onion))
        f.append({"tor_links": {
            "install_tor_kali": "sudo apt install tor && sudo systemctl start tor",
            "verify": "curl --socks5-hostname 127.0.0.1:9050 -s https://check.torproject.org | grep -i congratulations",
        }})
    if not query and not onion:
        f.append({"tip": "osintforge darkweb <query> | --onion <addr>.onion",
                  "ahmia": "ahmia.fi indexes millions of onion pages from clearnet"})
        f.append({"market_registry_links": {
            "onion.live": "https://onion.live/",
            "tor_metrics": "https://metrics.torproject.org/",
        }})
    return f


def main():
    import argparse
    p = argparse.ArgumentParser(description="dark-web OSINT (Tor-aware)")
    p.add_argument("query", nargs="?", help="search term")
    p.add_argument("--onion", help="a specific .onion address to probe")
    p.add_argument("--json", metavar="FILE")
    a = p.parse_args()
    head("Dark-web OSINT")
    res = run(a.query, a.onion)
    for r in res:
        if isinstance(r, dict) and "ahmia_onion_search" in r:
            kv("ahmia results", len(r["ahmia_onion_search"]))
            bullet([f"{x.get('title', ''):50} {x.get('onion_url', x.get('note', x.get('ahmia_error', '')))}"
                    for x in r["ahmia_onion_search"]])
            continue
        for k, v in r.items():
            kv(k, str(v)[:160])
    if a.json:
        save_json(a.json, res)


if __name__ == "__main__":
    main()
