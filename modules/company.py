# modules/company.py — company/organization OSINT
#   Domain-linked corporate intelligence: SEC EDGAR full-text search (free
#   JSON API), OpenCorporates links, company profile pivots, tech-stack hints
#   from the target's own pages (job boards reveal the stack).

import sys

sys.path.insert(0, ".")
from core import net
from core.util import bullet, head, kv, save_json


def edgar(query):
    """SEC EDGAR full-text search — free, keyless, no ToS problem."""
    try:
        _st, j = net.http_json(
            f"https://efts.sec.gov/LATEST/search-index?q=%22{net.normalize_domain(query)}%22"
            .replace("search-index", "search"), timeout=15)
        hits = j.get("hits", {}).get("hits", [])
        return [{"edgar_hit": h.get("_source", {}).get("display_names", [""])[0]
                 if h.get("_source", {}).get("display_names") else "",
                 "form": h.get("_source", {}).get("form_type", ""),
                 "filed": h.get("_source", {}).get("file_date", ""),
                 "url": f"https://www.sec.gov/cgi-bin/browse-edgar?action=getcompany"
                        f"&company={net.normalize_domain(query)}"} for h in hits[:10]]
    except Exception as e:
        return [{"edgar_note": f"unavailable ({str(e)[:60]})"}]


def run(company_or_domain):
    d = net.normalize_domain(company_or_domain)
    q = company_or_domain.replace(" ", "+")
    f = [{"corporate_registries": {
        "opencorporates": f"https://opencorporates.com/companies?q={q}",
        "companies_house_uk": f"https://find-and-update.company-information.service.gov.uk/search?q={q}",
        "crunchbase": f"https://www.crunchbase.com/textsearch?q={q}",
        "dnb": f"https://www.dnb.com/business-directory/company-search.html?q={q}",
        "annualreports": f"https://www.annualreports.com/Company/{q}",
        "zoominfo": f"https://www.zoominfo.com/companies-search?q={q}",
    }}]
    f.append({"registry_details": edgar(d)})
    f.append({"domain_corp_links": {
        "whois_org_field": "modules/whois_module.py " + d,
        "cert_transparency_owners": f"https://crt.sh/?q={d}",
        "linkedin_company": f"https://www.linkedin.com/search/results/companies/?keywords={q}",
        "glassdoor": f"https://www.glassdoor.com/Search/results.htm?keyword={q}",
        "indeed_jobs": f"https://www.indeed.com/jobs?q={q}",
    }})
    f.append({"tech_stack_intel": {
        "job_boards": f"https://www.google.com/search?q=site:lever.co+OR+site:greenhouse.io+OR+site:ashbyhq.com+%22{q}%22",
        "builtwith": f"https://builtwith.com/{d}",
        "wappalyzer": f"https://www.wappalyzer.com/lookup/{d}",
        "publicwww": f"https://publicwww.com/websites/%22{d}%22/",
        "note": "job posts + publicwww snippets often disclose the whole stack",
    }})
    f.append({"news_filing_pivots": {
        "google_news": f"https://news.google.com/search?q=%22{q}%22",
        "uspto": f"https://patft.uspto.gov/netacgi/nph-Parser?TERM1={q}&Sect1=PTO1&Sect2=HITOFF&d=PALL&p=1&u=%2Fnetahtml%2FPTO%2Fsrchnum.htm&r=0&f=S&l=50",
        "gdpr_fines": f"https://www.enforcementtracker.com/?insites={q}",
        "archive_org_company": f"https://web.archive.org/web/*/domain:{d}",
    }})
    return f


def main():
    import argparse
    p = argparse.ArgumentParser(description="company OSINT")
    p.add_argument("company_or_domain")
    p.add_argument("--json", metavar="FILE")
    a = p.parse_args()
    head(f"Company OSINT — {a.company_or_domain}")
    res = run(a.company_or_domain)
    for r in res:
        for cat, entries in r.items():
            if isinstance(entries, list):
                kv(cat, f"{len(entries)} hits")
                bullet([str(x)[:130] for x in entries], max_rows=6)
            else:
                kv(cat, f"{len(entries)} pivots")
                bullet([f"{k:26} {v}" for k, v in entries.items() if v],
                       max_rows=10)
    if a.json:
        save_json(a.json, res)


if __name__ == "__main__":
    main()
