# core/util.py — output helpers, concurrency, wordlists

import concurrent.futures
import json
import os
import sys

_TTY = sys.stdout.isatty()


class C:
    RESET = "\033[0m" if _TTY else ""
    BOLD = "\033[1m" if _TTY else ""
    B = BOLD
    RED = "\033[1;31m" if _TTY else ""
    GRN = "\033[1;32m" if _TTY else ""
    YLW = "\033[1;33m" if _TTY else ""
    BLU = "\033[1;34m" if _TTY else ""
    PUR = "\033[1;35m" if _TTY else ""
    CYA = "\033[1;36m" if _TTY else ""
    DIM = "\033[2m" if _TTY else ""


def banner():
    print(f"""{C.PUR}{'=' * 66}
  ▄▄▄  ▄▄▄▖▗▄▖ ▗▄▖ ▟▙ █          OSINTFORGE v1.0
  █ █ █▄▄▌▐▌▐▌▐▌ ▐▌ ▐▌ █  deep open-source intelligence for Kali
  █ █ █ ▄▌▝▞ ▜▌▝▚▞  ▐▌ █▖ 20 modules · ethical hacking · bug bounty
{'=' * 66}{C.RESET}""")


def head(text):
    print(f"\n{C.B}[◆] {text}{C.RESET}")


def kv(label, value, width=14):
    print(f"  {C.DIM}{label:<{width}}{C.RESET} {value}")


def hit(text):
    print(f"  {C.GRN}[+]{C.RESET} {text}")


def miss(text=""):
    print(f"  {C.DIM}[-] {text}{C.RESET}")


def warn(text):
    print(f"  {C.YLW}[!]{C.RESET} {text}")


def err(text):
    print(f"  {C.RED}[✗]{C.RESET} {text}")


def bullet(items, color=C.CYA, max_rows=60):
    for i, it in enumerate(items[:max_rows]):
        print(f"  {color}·{C.RESET} {it}")
    if len(items) > max_rows:
        print(f"  {C.DIM}… {len(items) - max_rows} more{C.RESET}")


def run_pool(fn, items, workers=12, timeout_guard=600):
    """Map fn over items concurrently; errors become None results."""
    out = [None] * len(items)
    if not items:
        return out
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(fn, it): i for i, it in enumerate(items)}
        for f in concurrent.futures.as_completed(futs, timeout=timeout_guard):
            i = futs[f]
            try:
                out[i] = f.result()
            except Exception:
                out[i] = None
    return out


def load_wordlist(name):
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    path = os.path.join(here, "data", "wordlists", name)
    try:
        with open(path) as f:
            return [ln.strip() for ln in f if ln.strip() and not ln.startswith("#")]
    except OSError:
        return []


def save_json(path, obj):
    with open(path, "w") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False)
    print(f"  {C.GRN}saved{C.RESET} {path}")


def result_ok(r):
    return isinstance(r, (list, tuple, dict)) and r
