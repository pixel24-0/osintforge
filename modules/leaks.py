# modules/leaks.py — breach & credential-exposure intelligence (ethical)
#   We never fetch or display passwords. What we do: generate the exact
#   permutations, verify which ones the victim's domain likely uses,
#   and hand over the reputable breach-registry links + GitHub/Gist
#   exposure dorks so the operator can check and report through proper
#   channels (that IS the bug-bounty workflow).

import sys

sys.path.insert(0, ".")
from core import net
from core.util import bullet, head, kv, save_json
from modules.emailosint import permutations


def run(target, first=None, last=None):
    f = []
    email = None
    domain = target
    if "@" in target:
        email, domain = target.split("@", 1)
    else:
        domain = net.normalize_domain(target)

    f.append({"domain": domain})
    mx = net.resolve_mx(domain)
    f.append({"mx_receives_mail": bool(mx), "mx": mx[:4]})

    if email:
        f.append({"target_email": email})
    elif first and last:
        f.append({"likely_emails": permutations(first, last, domain)[:14]})

    f.append({"breach_registries": {
        "hibp_domain": f"https://haveibeenpwned.com/PwnedWebsites",
        "hibp_search": f"https://haveibeenpwned.com/unifiedsearchapi/domainsearch/{domain}" if False else f"https://haveibeenpwned.com/",
        "dehashed": f"https://dehashed.com/search?query=%22{domain}%22",
        "intelligence_x": f"https://intelx.io/?s={domain}",
        "leakcheck": f"https://leakcheck.io/?q={domain}",
        "snusbase": "https://snusbase.com/",
        "pastebin_search": f"https://pastebin.com/search?q={domain}",
        "archive_today": f"https://archive.ph/{domain}*",
    }})
    f.append({"github_exposure_dorks": {
        "api_keys": f'https://github.com/search?type=code&q=%22{domain}%22+"api_key"',
        "secrets": f'https://github.com/search?type=code&q=%22{domain}%22+"SECRET"',
        "smtp_creds": f'https://github.com/search?type=code&q=%22{domain}%22+"smtp"+"password"',
        "sql": f'https://github.com/search?type=code&q=%22{domain}%22+"jdbc"',
        "gists": f"https://gist.github.com/search?q={domain}",
        "note": "type=code needs any GitHub token in the browser session",
    }})
    f.append({"ethics": "no credential retrieval — enumerate, verify scope, "
                        "then report to the owner / program. Handling real "
                        "credentials without authorization is a crime."})
    return f


def main():
    import argparse
    p = argparse.ArgumentParser(description="breach/exposure intelligence")
    p.add_argument("target", help="domain or email")
    p.add_argument("--first"); p.add_argument("--last")
    p.add_argument("--json", metavar="FILE")
    a = p.parse_args()
    head(f"Leaks OSINT — {a.target}")
    res = run(a.target, a.first, a.last)
    for r in res:
        if isinstance(r, dict) and "github_exposure_dorks" in r:
            bullet([f"{k:10} {v}" for k, v in r["github_exposure_dorks"].items()
                    if k != "note"])
            continue
        kv(" | ".join(r)[:40], " ".join(f"{k}={str(v)[:70]}" for k, v in r.items())[:170])
    if a.json:
        save_json(a.json, res)


if __name__ == "__main__":
    main()
