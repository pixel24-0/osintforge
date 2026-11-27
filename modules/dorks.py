# modules/dorks.py — bug-bounty dork generator (Google/Bing/GitHub/DuckDuckGo)
#   Builds deep, targeted search queries for a domain and hands back ready-to-
#   click search URLs (no scraping of blocked engines — the operator clicks).
#   Categories: exposed files, admin panels, secrets, directories, subdomain
#   footprint, documents, login pages, stack traces, stealer-log hints.

import sys

sys.path.insert(0, ".")
from core import net
from core.util import bullet, head, kv, save_json


def _g(q):
    return "https://www.google.com/search?q=" + urllib_quote(q)


def _gh(q):
    return "https://github.com/search?type=code&q=" + urllib_quote(q)


def _dd(q):
    return "https://duckduckgo.com/?q=" + urllib_quote(q)


def _bing(q):
    return "https://www.bing.com/search?q=" + urllib_quote(q)


def urllib_quote(q):
    import urllib.parse
    return urllib.parse.quote_plus(q)


def run(domain):
    d = net.normalize_domain(domain)
    dorks = [
        ("exposed env/config", f'site:{d} ext:env OR ext:conf OR ext:cnf OR ext:cfg'),
        ("exposed backups", f'site:{d} ext:bak OR ext:sql OR ext:zip OR ext:tar OR ext:gz'),
        ("directory listing", f'site:{d} intitle:"index of"'),
        ("admin panels", f'site:{d} inurl:admin OR inurl:panel OR inurl:dashboard'),
        ("login pages", f'site:{d} inurl:login OR inurl:signin OR intitle:"sign in"'),
        ("stack traces", f'site:{d} "Fatal error" OR "Warning: " OR "Exception"'),
        ("uploaded docs", f'site:{d} ext:pdf OR ext:doc OR ext:xls OR ext:csv'),
        ("api endpoints", f'site:{d} inurl:api OR ext:json OR ext:xml'),
        ("tokens/keys leaked", f'site:{d} "api_key" OR "apikey" OR "token" OR "secret"'),
        ("cloud storage", f's3.amazonaws.com "{d}" OR storage.googleapis.com "{d}"'),
        ("pastebin dumps", f'pastebin.com "{d}"'),
        ("forums & leaks", f'"@{d}" email OR password -site:{d}'),
        ("subdomain footprint", f'-www.site:{d} -site:www.{d}'),
        ("github code: keys", f'"{d}" "api_key" OR "API_KEY" OR "secret"'),
        ("github code: config", f'"{d}" "jdbc:" OR "password" OR "smtp"'),
        ("github gists", f'site:gist.github.com "{d}"'),
        ("gitlab snippets", f'site:gitlab.com "{d}"'),
        ("gitlab snippets alt", f'site:gitlab.com/explore/snippets "{d}"'),
        ("trello leaks", f'site:trello.com "{d}"'),
        ("stealer logs (RTLO) hint", f'"{d}" "log://" OR "stealer" -site:{d}'),
        ("pastebin alt", f'site:justpaste.it OR site:textbin.net "{d}"'),
        ("dev/staging hosts", f'site:dev.{d} OR site:staging.{d} OR site:test.{d}'),
        ("old docs", f'site:web.archive.org {d}'),
        ("job posts with stack", f'"{d}" careers OR jobs site:lever.co OR site:ashbyhq.com'),
        ("docs & wikis", f'site:notion.so "{d}" OR site:confluence "{d}" OR site:wiki "{d}"'),
    ]
    f = [{"engine_urls": [{"category": cat, "google": _g(q), "bing": _bing(q),
                           "duckduckgo": _dd(q)}
                          for cat, q in dorks[:12]]}]
    f.append({"github_urls": [{"category": cat, "github": _gh(q)}
                              for cat, q in dorks if cat.startswith("github")]})
    f.append({"all_queries": [{"category": c, "query": q} for c, q in dorks]})
    f.append({"github_code_search_note":
              "unauthenticated /search?type=code is link-only now; auth with any "
              "GitHub token for live results — osintforge githubrecon --token"})
    return f


def main():
    import argparse
    p = argparse.ArgumentParser(description="bug-bounty dork generator")
    p.add_argument("domain")
    p.add_argument("--json", metavar="FILE")
    a = p.parse_args()
    head(f"Dorks — {a.domain}")
    res = run(a.domain)
    for r in res:
        if "all_queries" in r:
            kv("dorks", len(r["all_queries"]))
            bullet([f"{x['category']:24} {x['query']}" for x in r["all_queries"]],
                   max_rows=30)
        elif "engine_urls" in r:
            kv("clickable google links", len(r["engine_urls"]))
        else:
            kv(list(r)[0], "ok")
    if a.json:
        save_json(a.json, res)


if __name__ == "__main__":
    main()
