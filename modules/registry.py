# modules/registry.py — module registry: what exists, target types, order

MODULES = {
    "dnsrecon":    ("dnsrecon",    "domain",  "A/AAAA/NS/MX/TXT/SOA, SPF/DMARC/DKIM, SRV sweep, AXFR, subdomain brute"),
    "whois":       ("whois_module", "domain", "RDAP + raw whois: registrar, dates, abuse contact, status"),
    "ipinfo":      ("ipinfo",     "domain_or_ip", "geo, ASN, ISP, hosting/proxy flags, PTR, IP ownership"),
    "subdomains":  ("subdomains", "domain",  "6-source passive enum (crt.sh, OTX, HT, wayback, urlscan, rapiddns) + live check"),
    "webscan":     ("webscan",    "url",     "security headers, TLS cert, tech fingerprint, CORS, robots/sitemap, light file probe"),
    "takeover":    ("takeover",   "hosts",   "15-service subdomain takeover fingerprints"),
    "wayback":     ("wayback",    "domain",  "historical URL mining: old endpoints, interesting files, parameters"),
    "dorks":       ("dorks",      "domain",  "25 bug-bounty dorks across Google/Bing/GitHub with click-ready links"),
    "email":       ("emailosint",      "email_or_domain", "syntax/MX validation, Gravatar, permutations, disposable check"),
    "usernames":   ("usernames",  "username", "presence across 45+ platforms with FP filtering"),
    "social":      ("social",     "username", "Telegram/GitHub/YouTube live dig + deep-link pivots"),
    "people":      ("people",     "name",    "person pivot kit: people-search, professional, news, registries"),
    "phone":       ("phone",      "phone",   "parse, country/carrier heuristics (incl. IR), lookup kit"),
    "metadata":    ("metadata",   "file",    "EXIF + GPS geotag, PDF/Office authorship, PNG chunks"),
    "darkweb":     ("darkweb",    "query_or_onion", "Ahmia onion search, Tor SOCKS probe, leak-site trackers"),
    "leaks":       ("leaks",      "email_or_domain", "breach registries, GitHub exposure dorks (no creds fetched)"),
    "crypto":      ("crypto",     "address", "BTC balance/tx/activity + ETH links, entity hints"),
    "company":     ("company",    "company_or_domain", "registries, SEC EDGAR, tech-stack intel, news/filings"),
    "githubrecon": ("githubrecon", "user_or_domain", "user/org details, commit emails, code-search dorks"),
    "scan":        ("scan",       "host",    "zero-dep TCP connect scan with banners (in-scope only)"),
}

ORDER = ["dnsrecon", "whois", "subdomains", "takeover", "ipinfo", "webscan",
         "wayback", "dorks", "email", "usernames", "social", "people",
         "phone", "metadata", "darkweb", "leaks", "crypto", "company",
         "githubrecon", "scan"]

# modules the orchestrator runs for a plain domain target by default
DOMAIN_DEFAULT = ["dnsrecon", "whois", "subdomains", "ipinfo", "webscan",
                  "wayback", "dorks", "company", "githubrecon", "leaks"]
