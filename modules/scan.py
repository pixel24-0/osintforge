# modules/scan.py — quick TCP connect scan (scope-aware recon aid)
#   This is the ONLY module that touches a host directly (connect() like a
#   browser would). Slow, noisy, non-evasive on purpose: use it only on
#   in-scope hosts from your bug-bounty program. nmap is always better;
#   this one exists for zero-dependency quick checks on Kali minimal.

import socket
import sys

sys.path.insert(0, ".")
from core import net
from core.util import bullet, head, kv, run_pool, save_json, warn

TOP_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993,
             995, 1433, 1723, 3000, 3306, 3389, 5000, 5432, 5900, 6379, 8000,
             8008, 8080, 8443, 8888, 9000, 9092, 9200, 11211, 27017, 4444]


def tcp_connect(ip, port, timeout=3.0):
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return port
    except (OSError, socket.timeout):
        return None


def run(host, ports=None, workers=30):
    ports = ports or TOP_PORTS
    host = net.normalize_domain(host)
    ips = net.resolve_ips(host)
    if not ips:
        return [{"scan_error": "host does not resolve"}]
    warn("connect-scan only, in-scope hosts only — prefer nmap for depth")
    f = [{"host": host, "ips": ips, "ports_attempted": len(ports)}]
    for ip in ips:
        open_ports = [p for p in run_pool(
            lambda p: tcp_connect(ip, p), ports, workers=workers) if p]
        banners = {}
        for p in open_ports[:12]:
            try:
                with socket.create_connection((ip, p), timeout=3) as s:
                    s.settimeout(3)
                    try:
                        s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                        banners[p] = s.recv(128).decode("ascii", "replace") \
                            .splitlines()[0][:60]
                    except (OSError, IndexError):
                        banners[p] = "(no banner)"
            except OSError:
                pass
        f.append({"ip": ip, "open_ports": open_ports,
                  "banners": banners or {}})
    return f


def main():
    import argparse
    p = argparse.ArgumentParser(description="quick TCP connect scan")
    p.add_argument("host")
    p.add_argument("--ports", help="comma list (default: top 36)")
    p.add_argument("--json", metavar="FILE")
    a = p.parse_args()
    head(f"TCP scan — {a.host}")
    ports = [int(x) for x in a.ports.split(",")] if a.ports else None
    res = run(a.host, ports=ports)
    for r in res:
        if "open_ports" in r:
            kv(f"{r['ip']} open", f"{len(r['open_ports'])} ports")
            bullet([f"{p:6} {b}" for p, b in r.get("banners", {}).items()])
        else:
            kv(" | ".join(r)[:40], str(r[list(r)[0]])[:160])
    if a.json:
        save_json(a.json, res)


if __name__ == "__main__":
    main()
