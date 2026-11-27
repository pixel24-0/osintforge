# modules/dnsrecon.py — deep DNS reconnaissance (hand-rolled resolver)
#   record sweep (A/AAAA/NS/MX/TXT/SOA/CNAME), DMARC/SPF/DKIM/DNSSEC,
#   reverse lookups, common SRV services, AXFR attempt, subdomain brute.
#   Works over UDP-53 with automatic DNS-over-HTTPS fallback.

import sys

sys.path.insert(0, ".")
from core import net
from core.util import (C, bullet, head, kv, load_wordlist, miss, run_pool,
                       save_json, warn)

SRV_PROBES = [("_xmpp-server._tcp", "xmpp server"), ("_xmpp-client._tcp", "xmpp client"),
              ("_sip._tcp", "sip"), ("_diameter._tcp", "diameter"),
              ("_msftgc._tcp", "ms global catalog"), ("_ldap._tcp", "ldap/ad"),
              ("_kerberos._tcp", "kerberos"), ("_smtp._tls", "smtp tls policy"),
              ("_autodiscover._tcp", "ms autodiscover"), ("_caldav._tcp", "caldav"),
              ("_imap._tcp", "imap"), ("_pop3._tcp", "pop3"),
              ("_stun._tcp", "stun"), ("_h323cs._tcp", "h323")]


def _zone_axfr(domain, ns):
    """Best-effort full zone transfer against one nameserver (classic check)."""
    import socket
    try:
        # TCP DNS: 2-byte length prefix + AXFR query for domain
        qid, q = net._dns_query_bytes(domain, 252)  # AXFR
        with socket.create_connection((ns, 53), timeout=8) as s:
            s.sendall(len(q).to_bytes(2, "big") + q)
            buf = b""
            while len(buf) < 65536:
                try:
                    chunk = s.recv(4096)
                except socket.timeout:
                    break
                if not chunk:
                    break
                buf += chunk
        if len(buf) > 30 and struct_answers(buf) > 1:
            return f"AXFR to {ns}: {struct_answers(buf)} records (ZONE TRANSFER ANSWERED!)"
    except OSError:
        pass
    return None


def struct_answers(buf):
    try:
        return int.from_bytes(buf[6:8], "big") if len(buf) > 12 else 0
    except Exception:
        return 0


def run(domain, brute=True, workers=16):
    domain = net.normalize_domain(domain)
    f = []

    for rtype in ("A", "AAAA", "NS", "SOA", "MX", "TXT", "CNAME"):
        vals = net.dns_resolve(domain, rtype)
        if vals:
            f.append({"record": rtype, "values": vals})

    # email-security records: SPF, DMARC, DKIM common selectors, DNSSEC/CAA
    txt = net.resolve_txt(domain) or []
    for t in txt:
        if "v=spf1" in t.lower():
            f.append({"record": "SPF", "value": t})
        if "v=DMARC1" in t.lower() or "v=dmarc1" in t.lower():
            f.append({"record": "DMARC", "value": t})
    dmarc = net.dns_resolve(f"_dmarc.{domain}", "TXT")
    if dmarc:
        f.append({"record": "DMARC(_dmarc)", "values": dmarc})
    if any("v=spf1" in t.lower() for t in txt) is False and txt:
        pass
    caa = net.dns_resolve(domain, "CAA")
    if caa:
        f.append({"record": "CAA", "values": caa})
    # DNSSEC: DNSKEY / DS presence
    for rt in ("DNSKEY", "DS"):
        try:
            qid, q = net._dns_query_bytes(domain, net.QTYPES.get(rt, rt))
            import struct
            q = q.replace(b"\x00\x00", b"\x00\x00")  # no-op keep type number
        except Exception:
            pass
    dnskey = dns_query_type(domain, "DNSKEY")
    if dnskey:
        f.append({"record": "DNSSEC", "value": f"present ({dnskey} key(s))"})
    else:
        f.append({"record": "DNSSEC", "value": "not detected"})

    for sel in ("default._domainkey", "k1._domainkey", "dkim._domainkey",
                "s1._domainkey", "selector1._domainkey", "google._domainkey"):
        dk = net.dns_resolve(f"{sel}.{domain}", "TXT")
        if dk:
            f.append({"record": "DKIM", "selector": sel, "values": [d[:120] for d in dk]})

    # SRV sweep
    for sub, label in SRV_PROBES:
        r = net.dns_resolve(f"{sub}.{domain}", "SRV")
        if r:
            f.append({"record": "SRV", "service": label, "values": r})

    # nameserver details + reverse of first A
    a = [x for x in (net.dns_resolve(domain, "A") or []) if x and x.count(".") == 3]
    if a:
        ptr = net.resolve_ptr(a[0])
        f.append({"record": "PTR", "for": a[0], "value": ptr or "none"})
        f.append({"host": domain, "ips": a})

    # AXFR attempt on every NS
    ns = net.dns_resolve(domain, "NS") or []
    if ns:
        results = run_pool(lambda n: _zone_axfr(domain, n), ns, workers=len(ns) or 1)
        for r in results:
            if r:
                f.append({"zone_transfer": r})
        if not any(r for r in results):
            f.append({"zone_transfer": "denied by all nameservers (good)"})

    # subdomain brute via DNS
    if brute:
        subs = load_wordlist("subdomains.txt")
        probe = [f"{s}.{domain}" for s in subs]
        found = []

        def chk(h):
            ips = net.resolve_ips(h)
            return (h, ips) if ips else None

        for r in run_pool(chk, probe, workers=workers):
            if r:
                found.append({"subdomain": r[0], "ips": r[1]})
        f.append({"bruteforce_subdomains": {"queried": len(probe), "resolved": found}})

    return f


def dns_query_type(domain, rtype):
    """Raw type query for types not in our table (DNSKEY=48, DS=43)."""
    try:
        import struct
        qid, q = net._dns_query_bytes(domain, 48 if rtype == "DNSKEY" else 43)
        import socket
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(6)
        s.sendto(q, ("1.1.1.1", 53))
        data, _ = s.recvfrom(4096)
        s.close()
        if len(data) < 12:
            return 0
        an = int.from_bytes(data[6:8], "big")
        if rtype == "DNSKEY":
            return an
        return an
    except Exception:
        return 0


def main():
    import argparse
    p = argparse.ArgumentParser(description="deep DNS recon")
    p.add_argument("domain")
    p.add_argument("--no-brute", action="store_true")
    p.add_argument("--json", metavar="FILE")
    a = p.parse_args()
    head(f"DNS recon — {a.domain}")
    res = run(a.domain, brute=not a.no_brute)
    for r in res:
        for k, v in r.items():
            if isinstance(v, dict) and "resolved" in v:
                kv(k, f"{len(v['resolved'])}/{v['queried']} resolved")
                bullet([f"{x['subdomain']}  →  {', '.join(x['ips'])}"
                        for x in v["resolved"]])
            elif isinstance(v, list):
                kv(k, ", ".join(str(x) for x in v)[:160])
            else:
                kv(k, str(v)[:160])
    if a.json:
        save_json(a.json, res)


if __name__ == "__main__":
    main()
