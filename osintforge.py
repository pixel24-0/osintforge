#!/usr/bin/env python3
# osintforge.py — the orchestrator: one command → every module → one report
#   python3 osintforge.py example.com                 # domain default set
#   python3 osintforge.py example.com --modules subdomains,webscan,takeover
#   python3 osintforge.py @username --type username
#   python3 osintforge.py +98912xxxxxxx --type phone
#   python3 osintforge.py path/img.jpg --type file
#   python3 osintforge.py example.com --all --json out.json --html out.html
#   --fast skips the slow modules (wayback history, brute force)

import importlib
import json
import sys
import time

sys.path.insert(0, ".")
from core.report import Report
from core.util import C, banner, err, head, kv, miss, save_json, warn
from modules.registry import DOMAIN_DEFAULT, MODULES, ORDER

ETHICS = """
  ETHICS  ─────────────────────────────────────────────────────────
  osintforge collects PUBLIC data only (DNS, HTTP, archives, APIs).
  It never attacks, never breaks auth, never fetches credentials.
  Use it for: your own assets, authorized bug-bounty scope, CTFs,
  defensive investigation. Anything else is on you, not the tool.
  ──────────────────────────────────────────────────────────────────"""


def resolve_target_type(target, forced=None):
    if forced:
        return forced
    t = target.strip()
    if t.startswith("@"):
        return "username"
    if t.startswith(("+", "00", "09")) and any(c.isdigit() for c in t) and \
            len([c for c in t if c.isdigit()]) >= 9:
        return "phone"
    if "@" in t:
        return "email"
    if t.endswith((".jpg", ".jpeg", ".png", ".pdf", ".docx", ".xlsx")):
        return "file"
    if re_host(t):
        return "domain"
    if " " in t:
        return "name"
    return "username"


def re_host(t):
    import re
    return bool(re.match(r"^([a-z0-9._-]+\.[a-z]{2,}|https?://\S+)$", t.lower()))


def run_module(name, target, report, **kw):
    mod_name = MODULES[name][0]
    try:
        mod = importlib.import_module(f"modules.{mod_name}")
        t0 = time.time()
        findings = mod.run(target, **kw) if kw else mod.run(target)
        report.add(name, MODULES[name][2], time.time() - t0, findings or [])
        return findings or []
    except Exception as e:
        report.add(name, MODULES[name][2], 0.0, [], error=e)
        err(f"{name}: {str(e)[:110]}")
        return []


def print_findings(name, findings):
    head(f"{name}")
    shown = 0
    for f in findings:
        if isinstance(f, dict):
            if any(isinstance(v, list) and len(v) > 8 for v in f.values()):
                k = list(f)[0]
                vals = [v for v in f.values() if isinstance(v, list)][0]
                kv(k, f"{len(vals)} items")
                for v in vals[:12]:
                    print(f"    {C.CYA}·{C.RESET} {str(v)[:130]}")
                shown += len(vals)
            else:
                print(f"    {C.GRN}▸{C.RESET} " +
                      "  ".join(f"{k}={str(v)[:90]}" for k, v in f.items())[:150])
                shown += 1
        else:
            print(f"    {C.GRN}▸{C.RESET} {str(f)[:140]}")
            shown += 1
    if shown == 0:
        miss("nothing found")


def main():
    import argparse
    p = argparse.ArgumentParser(
        prog="osintforge",
        description="deep OSINT framework for Kali — 20 live modules")
    p.add_argument("target")
    p.add_argument("--type", choices=["domain", "email", "username", "phone",
                                      "name", "file", "host"],
                   help="force target type")
    p.add_argument("--modules", help="comma list from: " + ",".join(ORDER))
    p.add_argument("--all", action="store_true", help="run every module")
    p.add_argument("--fast", action="store_true", help="skip slow work")
    p.add_argument("--json", metavar="FILE")
    p.add_argument("--html", metavar="FILE")
    p.add_argument("--list", action="store_true", help="list modules")
    a = p.parse_args()

    banner()
    if a.list:
        for name in ORDER:
            mod, tt, desc = MODULES[name]
            kv(name, f"[{tt}] {desc}")
        return

    ttype = resolve_target_type(a.target, a.type)
    print(ETHICS)
    kv("target", a.target)
    kv("type", ttype)

    names = []
    if a.modules:
        names = [n.strip() for n in a.modules.split(",") if n.strip()]
    elif a.all:
        names = ORDER
    else:
        names = DOMAIN_DEFAULT
    bad = [n for n in names if n not in MODULES]
    if bad:
        err(f"unknown modules: {', '.join(bad)}")
        return

    target = a.target.lstrip("@")
    report = Report(a.target, ttype)

    # per-type module mapping
    if ttype == "username":
        prefer = ["usernames", "social", "githubrecon"]
        names = [n for n in prefer if n in names] + \
                [n for n in names if n not in prefer]
    elif ttype == "email":
        prefer = ["email", "leaks", "dorks"]
        names = [n for n in prefer if n in names] + \
                [n for n in names if n not in prefer]
    elif ttype == "phone":
        names = ["phone"]
    elif ttype == "file":
        names = ["metadata"]
    elif ttype == "name":
        names = ["people"]

    for n in names:
        kw = {}
        if n == "subdomains" and a.fast:
            kw["resolve"] = False
        if n == "dnsrecon" and a.fast:
            kw["brute"] = False
        if n == "webscan" and a.fast:
            kw["probe_files"] = False
        findings = run_module(n, target, report, **kw)
        print_findings(n, findings)

    kv("total findings", report.count())
    if a.json:
        save_json(a.json, report.to_json())
    if a.html:
        with open(a.html, "w") as fp:
            fp.write(report.to_html())
        print(f"  {C.GRN}saved{C.RESET} {a.html}")


if __name__ == "__main__":
    main()
