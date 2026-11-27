# modules/email.py — email OSINT: validation, MX, Gravatar, permutations,
#   disposable-domain detection, breach-check links. Read-only, no spam.

import hashlib
import re
import sys

sys.path.insert(0, ".")
from core import net
from core.util import bullet, head, kv, run_pool, save_json

DISPOSABLE = {"mailinator.com", "tempmail.com", "temp-mail.org", "yopmail.com",
              "guerrillamail.com", "10minutemail.com", "throwawaymail.com",
              "getnada.com", "dispostable.com", "maildrop.cc", "sharklasers.com",
              "trashmail.com", "fakeinbox.com", "mytemp.email", "tempinbox.com"}

PERM_PATTERNS = ["{f}.{l}", "{f}{l}", "{f}", "{f}_{l}", "{l}.{f}", "{l}{f}",
                 "{f[0]}{l}", "{f[0]}.{l}", "{f}-{l}", "{l}", "{f}{l[0]}"]


def permutations(first, last, domain):
    if not first:
        return []
    f, l = first.lower(), (last or "").lower()
    out = set()
    for p in PERM_PATTERNS:
        try:
            out.add(p.format(f=f, l=l, f0=f[0], l0=l[0] if l else "").lower()
                    + "@" + domain)
        except (IndexError, KeyError):
            continue
    return sorted(out - {f"{''.join(filter(None, [f, l]))}@{domain}"} if False
                  else out - {"" + "@" + domain})


def gravatar(email):
    h = hashlib.md5(email.strip().lower().encode()).hexdigest()
    try:
        st, body = net.http_get(f"https://www.gravatar.com/{h}.json", timeout=8)
        if st == 200:
            return {"gravatar": "profile exists",
                    "url": f"https://gravatar.com/{h}"}
        return {"gravatar": "no profile"}
    except Exception:
        return {"gravatar": "lookup failed"}


def check_address(email):
    """Deliverability heuristics: syntax, MX of the domain, disposable list."""
    f = {"email": email.lower()}
    if not re.match(r"^[^@\s]+@[^@\s]+\.[a-z]{2,}$", email, re.I):
        f["syntax"] = "INVALID"
        return f
    f["syntax"] = "ok"
    dom = email.split("@")[1].lower()
    if dom in DISPOSABLE:
        f["disposable"] = True
    mx = net.resolve_mx(dom)
    f["mx"] = mx or ["no MX (domain likely cannot receive mail)"]
    f["mx_present"] = bool(mx)
    if any(p in dom for p in ("gmail.com", "outlook.com", "hotmail.com",
                              "yahoo.com", "proton.me", "protonmail.com")):
        f["provider"] = "major consumer provider"
    return f


def run(email=None, domain=None, first=None, last=None):
    f = []
    if email:
        f.append(check_address(email))
        f.append(gravatar(email))
        dom = email.split("@")[1]
        f.append({"breach_links": {
            "hibp_account": f"https://haveibeenpwned.com/account/{email}",
            "dehashed": f"https://dehashed.com/search?query=%22{email}%22",
            "intelligence_x": f"https://intelx.io/?s={email}",
            "epieos": f"https://epieos.com/?q={email}",
            "leakcheck": f"https://leakcheck.io/?q={email}",
        }})
        if first or last:
            f.append({"permutations": permutations(first, last, dom)})
    if domain and not email:
        mx = net.resolve_mx(domain)
        f.append({"domain": domain, "mx": mx or ["no MX"]})
        if mx:
            f.append({"email_provider_hint": " ".join(mx)[:140]})
        f.append({"org_pattern_links": {
            "hunter.io": f"https://hunter.io/search/{domain}",
            "rocketreach": f"https://rocketreach.co/search?q={domain}",
            "contact-out": f"https://contactout.com/search?q={domain}",
        }})
    return f


def main():
    import argparse
    p = argparse.ArgumentParser(description="email OSINT")
    p.add_argument("target", help="email address or domain")
    p.add_argument("--first"); p.add_argument("--last")
    p.add_argument("--json", metavar="FILE")
    a = p.parse_args()
    head(f"Email OSINT — {a.target}")
    res = run(email=a.target if "@" in a.target else None,
              domain=a.target if "@" not in a.target else None,
              first=a.first, last=a.last)
    for r in res:
        if isinstance(r, dict) and "breach_links" in r:
            kv("breach check links", " ".join(r["breach_links"].values()))
            continue
        kv(" | ".join(r)[:50], " ".join(f"{k}={str(v)[:70]}" for k, v in r.items())[:170])
    if a.json:
        save_json(a.json, res)


if __name__ == "__main__":
    main()
