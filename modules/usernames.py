# modules/usernames.py — username presence across ~45 platforms
#   Same technique as sherlock: build profile URLs, GET, then apply a
#   per-platform false-positive filter (error markers). Read-only.

import re
import sys

sys.path.insert(0, ".")
from core import net
from core.util import bullet, head, kv, run_pool, save_json

# (name, url_template, not-found markers in body/redirect, found markers)
SITES = [
    ("github", "https://github.com/{u}", [], ["commit/", "repositories", "public"]),
    ("twitter/x", "https://x.com/{u}", ["suspended", "doesn’t exist", "doesn't exist"], []),
    ("instagram", "https://www.instagram.com/{u}/", ["Page Not Found", "Sorry, this page isn"], []),
    ("telegram", "https://t.me/{u}", ["If you have Telegram, you can contact"], []),
    ("reddit", "https://www.reddit.com/user/{u}/", ["page not found", "unknown username"], []),
    ("tiktok", "https://www.tiktok.com/@{u}", ["Couldn't find this account"], []),
    ("youtube", "https://www.youtube.com/@{u}", ["This page isn't available"], []),
    ("medium", "https://medium.com/@{u}", ["out of this story", "no longer available"], []),
    ("dev.to", "https://dev.to/{u}", ["This page does not exist"], []),
    ("stackoverflow", "https://stackoverflow.com/users/{u}", ["Page not found"], []),
    ("linkedin", "https://www.linkedin.com/in/{u}", ["Page not found", "profile not found"], []),
    ("facebook", "https://www.facebook.com/{u}", ["This content isn't available right now"], []),
    ("pinterest", "https://www.pinterest.com/{u}/", ["Sorry! We couldn't find"], []),
    ("soundcloud", "https://soundcloud.com/{u}", ["We can’t find that user", "We can't find that user"], []),
    ("spotify", "https://open.spotify.com/user/{u}", [], []),
    ("twitch", "https://www.twitch.tv/{u}", ["Sorry. Unless you've got a time machine"], []),
    ("gitlab", "https://gitlab.com/{u}", ["Whoops, the page you are looking for"], []),
    ("gitee", "https://gitee.com/{u}", ["404"], []),
    ("wordpress", "https://{u}.wordpress.com/", ["Do you want to start your website"], []),
    ("blogspot", "https://{u}.blogspot.com/", ["Sorry, the page you were looking for"], []),
    ("tumblr", "https://{u}.tumblr.com/", ["There's nothing here"], []),
    ("vk", "https://vk.com/{u}", ["Account suspended", "page not found"], []),
    ("ok.ru", "https://ok.ru/{u}", ["Page not found"], []),
    ("mega", "https://mega.nz/profile/{u}", [], []),
    ("keybase", "https://keybase.io/{u}", ["404"], []),
    ("dockerhub", "https://hub.docker.com/u/{u}", ["You have reached the end"], []),
    ("npm", "https://www.npmjs.com/~{u}", ["not found"], []),
    ("pypi", "https://pypi.org/user/{u}/", ["That page doesn't exist"], []),
    ("huggingface", "https://huggingface.co/{u}", ["Sorry, we can't find the page"], []),
    ("apkpure", "https://apkpure.com/search?q={u}", [], []),
    ("fiverr", "https://www.fiverr.com/{u}", ["Sorry, this user doesn't exist"], []),
    ("behance", "https://www.behance.net/{u}", ["Sorry, that page doesn't exist"], []),
    ("dribbble", "https://dribbble.com/{u}", ["Whoops, that page is gone"], []),
    ("unsplash", "https://unsplash.com/@{u}", ["This page is missing"], []),
    ("lastfm", "https://www.last.fm/user/{u}", ["Whoops! Sorry, this page is broken"], []),
    ("goodreads", "https://www.goodreads.com/{u}", ["Sorry, we couldn't find"], []),
    ("patreon", "https://www.patreon.com/{u}", ["This page could not be found"], []),
    ("substack", "https://{u}.substack.com/", ["There's nothing here"], []),
    ("netlify", "https://{u}.netlify.app/", ["Not Found - Request ID"], []),
    ("vercel", "https://{u}.vercel.app/", ["DEPLOYMENT_NOT_FOUND"], []),
    ("replit", "https://replit.com/@{u}", ["Oops! We can't find"], []),
    ("codeberg", "https://codeberg.org/{u}", ["404"], []),
    ("buymeacoffee", "https://buymeacoffee.com/{u}", ["Page Not Found"], []),
    ("chess", "https://www.chess.com/member/{u}", ["Member not found"], []),
    ("osu", "https://osu.ppy.sh/users/{u}", ["User not found"], []),
]


def check(site_name, url, miss_markers, hit_markers):
    try:
        st, body = net.http_get(url, timeout=9)
    except net.NetError:
        return {"site": site_name, "status": "unreachable", "url": url}
    low = body.lower()
    if any(m.lower() in low for m in miss_markers):
        return None
    if st in (404, 410):
        return None
    if st == 200:
        if not miss_markers and not hit_markers and len(body) < 500:
            return None  # tiny placeholder body = almost surely not found
        return {"site": site_name, "found": True, "url": url,
                "hint": next((h for h in hit_markers if h in low), "")}
    if st in (301, 302, 303, 307):
        return {"site": site_name, "found": "maybe (redirect)", "url": url}
    return {"site": site_name, "status": f"HTTP {st}", "url": url}


def run(username, workers=14):
    jobs = []
    for name, tpl, miss_m, hit_m in SITES:
        jobs.append((name, tpl.format(u=username), miss_m, hit_m))
    results = run_pool(lambda j: check(*j), jobs, workers=workers)
    found = [r for r in results if r and r.get("found")]
    maybe = [r for r in results if r and r.get("status") in ("unreachable",) or
             (r and r.get("found") == "maybe (redirect)")]
    return [{"username": username, "sites_checked": len(jobs),
             "found": found, "uncertain": maybe}]


def main():
    import argparse
    p = argparse.ArgumentParser(description="username presence across platforms")
    p.add_argument("username")
    p.add_argument("--json", metavar="FILE")
    a = p.parse_args()
    head(f"Username sweep — {a.username}")
    res = run(a.username)
    r = res[0]
    kv("platforms checked", r["sites_checked"])
    kv("found", len(r["found"]))
    bullet([f"{x['site']:14} {x['url']}" for x in r["found"]])
    if a.json:
        save_json(a.json, res)


if __name__ == "__main__":
    main()
