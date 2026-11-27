# modules/ipinfo.py — geolocation, ASN, hosting/proxy flags, reverse DNS
#   Primary: ipwho.is (free, HTTPS, no key). Fallback: ip-api.com.
#   Also RDAP ownership, PTR, and the hosting-country datacenter signal.

import sys

sys.path.insert(0, ".")
from core import net
from core.util import head, kv, save_json


def run(ip):
    ip = ip.strip()
    f = []
    try:
        _st, j = net.http_json(f"https://ipwho.is/{ip}", timeout=10)
        if j.get("success") is not False and j.get("ip"):
            f.append({"ip": j.get("ip"), "type": j.get("type")})
            f.append({"continent": j.get("continent"), "country": j.get("country"),
                      "region": j.get("region"), "city": j.get("city")})
            f.append({"lat": j.get("latitude"), "lon": j.get("longitude"),
                      "timezone": j.get("timezone", {}).get("id", "") if isinstance(j.get("timezone"), dict) else j.get("timezone")})
            c = j.get("connection", {}) or {}
            f.append({"asn": c.get("asn"), "org": c.get("org"),
                      "isp": c.get("isp"), "domain_of_asn": c.get("domain")})
            # security flags the free tier provides
            for k in ("is_proxy", "is_mobile", "is_hosting"):
                if j.get(k) is not None:
                    f.append({k: bool(j[k])})
            if j.get("flag", {}).get("emoji"):
                f.append({"flag": j["flag"]["emoji"]})
        else:
            raise net.NetError("ipwho.is empty")
    except Exception:
        try:
            _st, j = net.http_json(f"http://ip-api.com/json/{ip}"
                                   "?fields=status,country,regionName,city,lat,lon,"
                                   "timezone,isp,org,as,reverse,proxy,hosting,mobile")
            if j.get("status") == "success":
                f.append({"country": j.get("country"), "region": j.get("regionName"),
                          "city": j.get("city"), "lat": j.get("lat"), "lon": j.get("lon"),
                          "timezone": j.get("timezone")})
                f.append({"isp": j.get("isp"), "org": j.get("org"), "as": j.get("as")})
                for k in ("proxy", "hosting", "mobile"):
                    if j.get(k) is not None:
                        f.append({"is_" + k: bool(j[k])})
                if j.get("reverse"):
                    f.append({"ptr": j["reverse"]})
        except Exception as e:
            f.append({"geo_error": str(e)})

    ptr = net.resolve_ptr(ip)
    if ptr:
        f.append({"ptr": ptr})

    try:
        r = __import__("modules.whois_module", fromlist=["ip_rdap"]).ip_rdap(ip)
        if r:
            f.append(r)
    except Exception:
        pass
    return f


def run_domain(domain):
    """Resolve a domain then geo it — used by the orchestrator."""
    ips = net.resolve_ips(net.normalize_domain(domain))
    out = []
    for ip in ips:
        out.append({"host": domain, "ip": ip})
        out += run(ip)
    return out


def main():
    import argparse
    p = argparse.ArgumentParser(description="IP geolocation/ASN intel")
    p.add_argument("target", help="IP or domain")
    p.add_argument("--json", metavar="FILE")
    a = p.parse_args()
    head(f"IP intel — {a.target}")
    t = net.normalize_domain(a.target)
    res = run_domain(t) if any(c.isalpha() for c in t) else run(t)
    for r in res:
        for k, v in r.items():
            kv(k, str(v)[:150])
    if a.json:
        save_json(a.json, res)


if __name__ == "__main__":
    main()
