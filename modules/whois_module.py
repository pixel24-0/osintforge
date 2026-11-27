# modules/whois_module.py — domain + IP registration intelligence
#   RDAP over HTTPS (always works) + raw port-43 whois (best effort) with
#   field extraction: registrar, dates, status, abuse contact.

import re
import sys

sys.path.insert(0, ".")
from core import net
from core.util import C, head, kv, save_json, warn


def _rdap_findings(domain):
    d = net.rdap(domain)
    f = []
    if d.get("registrar"):
        f.append({"registrar": d["registrar"]})
    if d.get("registrar_url"):
        f.append({"registrar_url": d["registrar_url"]})
    for action, date in sorted(d.get("events", {}).items()):
        f.append({"event": action, "date": date})
    for st in d.get("status", []):
        f.append({"domain_status": st})
    if d.get("nameservers"):
        f.append({"nameservers": d["nameservers"]})
    return f


def _whois_findings(domain):
    text = net.whois_raw(domain)
    f = []
    if text.startswith("(whois unavailable"):
        f.append({"raw_whois": text})
        return f
    want = ["registrar:", "creation date:", "registry expiry date:",
            "updated date:", "registrar abuse contact email:",
            "registrar abuse contact phone:", "domain status:", "name server:",
            "registrant country:", "registrant organization:"]
    for line in text.splitlines():
        low = line.lower()
        for w in want:
            if low.startswith(w) and len(line) < 200:
                f.append({"whois": line.strip()})
    if not f:
        f.append({"raw_whois_excerpt": " | ".join(
            ln.strip() for ln in text.splitlines() if ":" in ln)[:400]})
    return f


def ip_rdap(ip):
    """IP ownership: ARIN/RIPE RDAP bootstrap via rdap.org."""
    try:
        st, j = net.http_json(f"https://rdap.org/ip/{ip}")
        if st != 200:
            return None
        name, start, end = "", None, None
        name = j.get("name", "")
        for ev in j.get("events", []) or []:
            if ev.get("eventAction") == "registration":
                start = ev.get("eventDate", "")
        for ent in j.get("entities", []) or []:
            if "registrant" in ent.get("roles", []):
                v = ent.get("vcardArray", [])
                if v and len(v) > 1:
                    for item in v[1]:
                        if item[0] == "fn" and len(item) > 3:
                            name = name or item[3]
        country = ""
        for ent in j.get("entities", []) or []:
            v = ent.get("vcardArray", [])
            if v and len(v) > 1:
                for item in v[1]:
                    if item[0] == "adr" and len(item) > 3 and item[3]:
                        country = item[3][-1] if isinstance(item[3], list) and item[3] else ""
        return {"ip_owner": name, "registered": start, "country": country,
                "handle": j.get("handle", "")}
    except net.NetError:
        return None


def run(domain):
    domain = net.normalize_domain(domain)
    f = []
    try:
        f += _rdap_findings(domain)
    except Exception as e:
        f.append({"rdap_error": str(e)})
    f += _whois_findings(domain)
    return f


def main():
    import argparse
    p = argparse.ArgumentParser(description="domain/IP registration intel")
    p.add_argument("target", help="domain or IP")
    p.add_argument("--json", metavar="FILE")
    a = p.parse_args()
    head(f"Registration intel — {a.target}")
    res = run(a.target) if not net.normalize_domain(a.target).replace(".", "").isdigit() and "/" not in a.target \
        else []
    if net.normalize_domain(a.target).replace(".", "").isdigit():
        ip = a.target.strip()
        r = ip_rdap(ip)
        ptr = net.resolve_ptr(ip)
        res = (r or [])
        if isinstance(r, dict):
            res = [r]
        if ptr:
            res.append({"ptr": ptr})
    for r in res:
        for k, v in r.items():
            kv(k, str(v)[:150])
    if a.json:
        save_json(a.json, res)


if __name__ == "__main__":
    main()
