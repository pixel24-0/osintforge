# modules/people.py — person OSINT aggregator (deep-link kit + helpers)
#   No scraping of gated data-broker APIs (they need keys & consent pages).
#   Instead: the complete manual-pivot kit that pros use, organized by
#   category, plus name-format intelligence for the region at hand.

import sys

sys.path.insert(0, ".")
from core import net
from core.util import bullet, head, kv, save_json


def run(name, city=None, country=None, username=None):
    q = net.normalize_domain(name).replace(" ", "%20")
    qc = f"%22{name.replace(' ', '+')}%22"
    f = []
    f.append({"general_search": {
        "google": f"https://www.google.com/search?q={qc}",
        "google_verbatim": f"https://www.google.com/search?q={qc}&tbs=li:1",
        "yandex": f"https://yandex.com/search/?text={qc}",
        "duckduckgo": f"https://duckduckgo.com/?q={qc}",
        "bing": f"https://www.bing.com/search?q={qc}",
    }})
    f.append({"people_search": {
        "linkedin": f"https://www.linkedin.com/search/results/people/?keywords={q}",
        "facebook": f"https://www.facebook.com/search/people/?q={q}",
        "x": f"https://x.com/search?q={qc}&f=users",
        "truepeoplesearch": f"https://www.truepeoplesearch.com/results?name={q}",
        "fastpeoplesearch": f"https://www.fastpeoplesearch.com/name/{name.replace(' ', '-')}",
        "thatsthem": f"https://thatsthem.com/name/{name.replace(' ', '-')}",
        "idcontrols": "https://infyintel.com/",
        "epieos": f"https://epieos.com/?q={name.replace(' ', '%20')}",
    }})
    f.append({"professional": {
        "linkedin_posts": f"https://www.linkedin.com/search/results/content/?keywords={q}",
        "github_users": f"https://github.com/search?type=users&q={q}",
        "google_scholar": f"https://scholar.google.com/scholar?q={qc}",
        "researchgate": f"https://www.researchgate.net/search?q={q}",
        "patents": f"https://patents.google.com/?q={name.replace(' ', '+')}",
        "courts_us": f"https://www.pacer.gov/" if country and country.lower() == "us" else "",
        "companies_house_uk": f"https://find-and-update.company-information.service.gov.uk/search?q={q}",
        "opencorporates": f"https://opencorporates.com/companies?q={name.replace(' ', '+')}",
    }})
    f.append({"obituary_and_news": {
        "google_news": f"https://news.google.com/search?q={qc}",
        "legacy_obits": f"https://www.legacy.com/obituaries/search?keywords={q}",
        "archive_org": f"https://archive.org/search?query={name.replace(' ', '+')}",
    }})
    if city:
        f.append({"geo_refined": {
            "google_city": f"https://www.google.com/search?q={qc}+%22{city.replace(' ', '+')}%22",
            "linkedin_city": f"https://www.linkedin.com/search/results/people/?keywords={q}%20{city.replace(' ', '%20')}",
            "facebook_city": f"https://www.facebook.com/search/people/?q={q}%20{city.replace(' ', '%20')}",
        }})
    if username:
        f.append({"username_pivot": {
            "whatsmyname": f"https://whatsmyname.app/?q={username}",
            "sherlock_hint": "python3 modules/usernames.py " + username,
        }})
    f.append({"name_intelligence": {
        "forebears": f"https://forebears.io/search?q={name.replace(' ', '+')}",
        "hint": "forebears shows surname frequency by country — strong region prior",
    }})
    return f


def main():
    import argparse
    p = argparse.ArgumentParser(description="person OSINT pivot kit")
    p.add_argument("name")
    p.add_argument("--city"); p.add_argument("--country")
    p.add_argument("--username")
    p.add_argument("--json", metavar="FILE")
    a = p.parse_args()
    head(f"People OSINT — {a.name}")
    res = run(a.name, city=a.city, country=a.country, username=a.username)
    for r in res:
        for cat, links in r.items():
            kv(cat, f"{len(links)} pivots")
            bullet([f"{k:22} {v}" for k, v in links.items() if v], max_rows=12)
    if a.json:
        save_json(a.json, res)


if __name__ == "__main__":
    main()
