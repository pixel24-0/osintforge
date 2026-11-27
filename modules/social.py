# modules/social.py — social/identity deep links + live checks
#   Complements usernames.py with platform-specific digging: Telegram bio via
#   t.me embed preview, GitHub extended (repos/orgs/gists/commits emails),
#   YouTube channel metadata, and a deep-link kit for manual pivoting.

import re
import sys

sys.path.insert(0, ".")
from core import net
from core.util import bullet, head, kv, save_json


def telegram(username):
    try:
        st, body = net.http_get(f"https://t.me/{username}", timeout=9)
        m = re.search(r'og:description" content="([^"]+)"', body)
        title = re.search(r'og:title" content="([^"]+)"', body)
        img = re.search(r'og:image" content="([^"]+)"', body)
        if title and "If you have" not in (m.group(1) if m else "If you have"):
            f = {"telegram": "exists", "t.me": f"https://t.me/{username}"}
            if title:
                f["title"] = title.group(1)
            if m and "If you have" not in m.group(1):
                f["bio"] = m.group(1)
            if img:
                f["avatar"] = img.group(1)
            if "members" in body.lower() or "subscribers" in body.lower():
                mm = re.search(r'([\d\s.,KMB]+)\s*(members|subscribers)', body, re.I)
                if mm:
                    f["members"] = mm.group(1).strip()
            return f
        return {"telegram": "not found (t.me shows contact placeholder)"}
    except Exception as e:
        return {"telegram": f"lookup failed: {str(e)[:60]}"}


def github(username, token=None):
    h = {"Accept": "application/vnd.github+json"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    try:
        st, j = net.http_json(f"https://api.github.com/users/{username}",
                              headers=h, timeout=10)
        if st != 200:
            return {"github": "not found"}
        f = {"github": j.get("login"), "name": j.get("name", ""),
             "repos": j.get("public_repos"), "gists": j.get("public_gists"),
             "followers": j.get("followers"), "since": j.get("created_at", "")[:10],
             "bio": (j.get("bio") or "")[:100], "location": j.get("location", ""),
             "blog": j.get("blog", ""), "company": j.get("company", ""),
             "twitter": j.get("twitter_username", "")}
        try:
            _st, orgs = net.http_json(
                f"https://api.github.com/users/{username}/orgs", headers=h)
            f["orgs"] = [o.get("login", "") for o in orgs]
        except Exception:
            pass
        # recent public events sometimes carry author email in commit payloads
        try:
            _st, ev = net.http_json(
                f"https://api.github.com/users/{username}/events/public",
                headers=h)
            emails = set()
            for e in ev or []:
                for c in (e.get("payload", {}).get("commits", []) or []):
                    a = c.get("author", {}).get("email", "")
                    if a and "noreply" not in a:
                        emails.add(a)
            if emails:
                f["commit_emails"] = sorted(emails)
        except Exception:
            pass
        return f
    except Exception as e:
        return {"github": f"lookup failed: {str(e)[:60]}"}


def youtube(handle):
    try:
        st, body = net.http_get(f"https://www.youtube.com/@{handle}", timeout=9)
        subs = re.search(r'"subscriberCountText":\{"simpleText":"([^"]+)"', body)
        title = re.search(r'og:title" content="([^"]+)"', body)
        if title:
            f = {"youtube": title.group(1), "url": f"https://www.youtube.com/@{handle}"}
            if subs:
                f["subscribers"] = subs.group(1)
            return f
        return {"youtube": "not found"}
    except Exception as e:
        return {"youtube": f"lookup failed: {str(e)[:60]}"}


def deep_links(username, real_name=None):
    links = {
        "google_search": f"https://www.google.com/search?q=%22{username}%22",
        "all_intitle": f"https://www.google.com/search?q=intitle:%22{username}%22",
        "images": f"https://www.google.com/search?q=%22{username}%22&tbm=isch",
        "yandex": f"https://yandex.com/search/?text=%22{username}%22",
        "bing": f"https://www.bing.com/search?q=%22{username}%22",
        "whatsmyname": "https://whatsmyname.app/?q=" + username,
        "instant_username": f"https://instantusername.com/#/{username}",
        "namechk": "https://namechk.com/",
        "telegram_search": f"https://t.me/s/{username}",
        "reddit_search": f"https://www.reddit.com/search/?q=%22{username}%22",
        "x_search": f"https://x.com/search?q=%22{username}%22&f=live",
        "tiktok_search": f"https://www.tiktok.com/search?q={username}",
        "pinterest_search": f"https://www.pinterest.com/search/pins/?q={username}",
        "archive_today": f"https://archive.ph/{username}",
    }
    if real_name:
        links["linkedin_people"] = f"https://www.linkedin.com/search/results/people/?keywords={real_name}"
        links["truepeoplesearch"] = f"https://www.truepeoplesearch.com/results?name={real_name.replace(' ', '%20')}"
    return links


def run(username, token=None, real_name=None):
    f = []
    f.append(telegram(username))
    f.append(github(username, token=token))
    f.append(youtube(username))
    f.append({"deep_links": deep_links(username, real_name)})
    return f


def main():
    import argparse
    p = argparse.ArgumentParser(description="social identity OSINT")
    p.add_argument("username")
    p.add_argument("--name", help="real name for people links")
    p.add_argument("--token", help="GitHub token (optional)")
    p.add_argument("--json", metavar="FILE")
    a = p.parse_args()
    head(f"Social OSINT — {a.username}")
    res = run(a.username, token=a.token, real_name=a.name)
    for r in res:
        if "deep_links" in r:
            kv("deep links", f"{len(r['deep_links'])} ready-to-click pivots")
            bullet([f"{k:20} {v}" for k, v in list(r["deep_links"].items())[:14]])
            continue
        kv(" | ".join(r)[:40], " ".join(f"{k}={str(v)[:60]}" for k, v in r.items())[:170])
    if a.json:
        save_json(a.json, res)


if __name__ == "__main__":
    main()
