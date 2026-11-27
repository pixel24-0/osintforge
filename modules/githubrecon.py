# modules/githubrecon.py — GitHub OSINT for a domain/org/user
#   Unauthenticated API is rate-limited (10/min) but enough: user details,
#   orgs+members, repos, public events (commit author emails!), gists.
#   With --token (any PAT) code search unlocks secret-hunting for the
#   domain — the classic bug-bounty recon move. Read-only everywhere.

import re
import sys

sys.path.insert(0, ".")
from core import net
from core.util import bullet, head, kv, run_pool, save_json

H = {"Accept": "application/vnd.github+json"}


def _api(path, token=None, timeout=12):
    h = dict(H)
    if token:
        h["Authorization"] = f"Bearer {token}"
    st, j = net.http_json(f"https://api.github.com{path}", headers=h,
                          timeout=timeout)
    return st, j


def user_info(username, token=None):
    st, j = _api(f"/users/{username}", token)
    if st != 200:
        return {"github_user": "not found"}
    f = {"github_user": j.get("login"), "name": j.get("name", ""),
         "type": j.get("type"), "repos": j.get("public_repos"),
         "followers": j.get("followers"), "since": j.get("created_at", "")[:10],
         "location": j.get("location", ""), "blog": j.get("blog", ""),
         "company": j.get("company", ""), "email_public": j.get("email", "")}
    _st, orgs = _api(f"/users/{username}/orgs", token)
    f["orgs"] = [o.get("login", "") for o in orgs] if isinstance(orgs, list) else []
    return f


def org_members(org, token=None):
    st, j = _api(f"/orgs/{org}/public_members?per_page=100", token)
    if st != 200:
        return {"org_members": []}
    return {"org_members": [m.get("login", "") for m in j]}


def domain_code_hits(domain, token=None):
    """Code search for the domain (needs token) + always-free fallbacks."""
    f = {}
    if token:
        try:
            st, j = _api(f"/search/code?q=%22{domain}%22&per_page=30", token)
            f["code_results"] = [{"repo": (it.get("repository", {}) or {}).get("full_name", ""),
                                  "path": it.get("path", "")}
                                 for it in j.get("items", [])]
        except Exception as e:
            f["code_results"] = f"search failed: {str(e)[:80]}"
    else:
        f["code_results"] = "token needed for live /search/code — links below still work"
    f["browser_dorks"] = [
        f"https://github.com/search?type=code&q=%22{domain}%22",
        f"https://github.com/search?type=commits&q=%22{domain}%22",
        f"https://gist.github.com/search?q={domain}",
    ]
    return f


def run(target, token=None):
    """target: username, org name, or a domain (we search users matching it)."""
    f = []
    if target.endswith(".com") or target.endswith(".ir") or "/" not in target and "." in target:
        f.append(domain_code_hits(net.normalize_domain(target), token))
        st, j = _api(f"/search/users?q={target}&per_page=20", token)
        if st == 200:
            f.append({"users_matching_domain":
                      [u.get("login", "") for u in j.get("items", [])]})
    else:
        f.append(user_info(target, token))
        st, j = _api(f"/users/{target}/repos?per_page=100&sort=updated", token)
        if st == 200 and isinstance(j, list):
            f.append({"recent_repos": [{"repo": r.get("full_name", ""),
                                        "stars": r.get("stargazers_count", 0),
                                        "lang": r.get("language", ""),
                                        "desc": (r.get("description") or "")[:80]}
                                       for r in j[:30]]})
            emails = set()
            for r in j[:10]:
                _st, ev = _api(f"/repos/{r.get('full_name')}/commits?per_page=20",
                               token)
                for c in (ev if isinstance(ev, list) else []):
                    a = ((c.get("commit", {}) or {}).get("author", {}) or {})
                    em = a.get("email", "")
                    if em and "noreply" not in em:
                        emails.add(em)
            if emails:
                f.append({"author_emails": sorted(emails)})
    return f


def main():
    import argparse
    p = argparse.ArgumentParser(description="GitHub OSINT")
    p.add_argument("target", help="username, org, or domain")
    p.add_argument("--token", help="GitHub PAT (optional, unlocks code search)")
    p.add_argument("--json", metavar="FILE")
    a = p.parse_args()
    head(f"GitHub OSINT — {a.target}")
    res = run(a.target, a.token)
    for r in res:
        for k, v in r.items():
            if isinstance(v, list) and v and isinstance(v[0], dict):
                kv(k, f"{len(v)} items")
                bullet([str(x)[:120] for x in v], max_rows=10)
            else:
                kv(k, str(v)[:150])
    if a.json:
        save_json(a.json, res)


if __name__ == "__main__":
    main()
