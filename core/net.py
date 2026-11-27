# core/net.py — network primitives: HTTP, DNS (UDP + DoH), WHOIS/RDAP, Tor
# Everything is stdlib-only, timeout-guarded and polite by design:
#   - one request per question, small retries, strict timeouts
#   - a normal browser User-Agent (many free APIs reject python-urllib)
#   - HTTPS everywhere, except the free HTTP-only endpoints we must use

import gzip
import io
import json
import random
import socket
import ssl
import struct
import time
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_TIMEOUT = 12
UA = ("Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0 "
      "osintforge/1.0")
RESOLVERS = ["1.1.1.1", "8.8.8.8", "9.9.9.9"]

QTYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15,
          "TXT": 16, "AAAA": 28, "SRV": 33, "DS": 43, "DNSKEY": 48,
          "CAA": 257, "ANY": 255}
QREV = {v: k for k, v in QTYPES.items()}


class NetError(Exception):
    pass


# ---------------------------------------------------------------- HTTP ----
def http_get(url, timeout=DEFAULT_TIMEOUT, headers=None, retries=1,
             as_bytes=False):
    """GET with UA, gzip decode, small retry. Returns (status, body)."""
    h = {"User-Agent": UA, "Accept": "*/*",
         "Accept-Encoding": "gzip", "Connection": "close"}
    if headers:
        h.update(headers)
    last = None
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, headers=h)
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE  # OSINT hits odd vhosts; be robust
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
                raw = r.read()
                if r.headers.get("Content-Encoding") == "gzip":
                    try:
                        raw = gzip.GzipFile(fileobj=io.BytesIO(raw)).read()
                    except OSError:
                        pass
                return r.status, raw if as_bytes else raw.decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            try:
                body = e.read().decode("utf-8", "replace")
            except Exception:
                body = ""
            return e.code, body  # 4xx/5xx are answers, not failures
        except Exception as e:  # timeouts, resets, DNS...
            last = e
            if attempt < retries:
                time.sleep(1 + attempt)
    raise NetError(f"{url}: {last}")


def http_json(url, **kw):
    status, body = http_get(url, **kw)
    try:
        return status, json.loads(body)
    except json.JSONDecodeError as e:
        raise NetError(f"{url}: not JSON ({e})")


def post_form(url, data, timeout=DEFAULT_TIMEOUT, headers=None):
    h = {"User-Agent": UA, "Content-Type": "application/x-www-form-urlencoded"}
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, data=urllib.parse.urlencode(data).encode(),
                                 headers=h)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
        return r.status, r.read().decode("utf-8", "replace")


# ----------------------------------------------------------------- DNS ----
def _dns_query_bytes(name, qtype):
    qid = random.randint(0, 65535)
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    for part in name.strip(".").split("."):
        b = part.encode("idna") if any(ord(c) > 127 for c in part) else part.encode()
        q += bytes([len(b)]) + b
    qt = QTYPES.get(qtype, qtype)
    if not isinstance(qt, int):
        raise NetError(f"unknown DNS record type: {qtype}")
    q += b"\x00" + struct.pack(">HH", qt, 1)
    return qid, q


def _skip_name(data, off):
    while True:
        ln = data[off]
        if ln == 0:
            return off + 1
        if ln & 0xC0 == 0xC0:
            return off + 2
        off += 1 + ln


def _read_name(data, off):
    labels, jumped, end = [], False, off
    while True:
        ln = data[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0 == 0xC0:
            ptr = struct.unpack(">H", data[off:off + 2])[0] & 0x3FFF
            if not jumped:
                end = off + 2
            off, jumped = ptr, True
            continue
        labels.append(data[off + 1:off + 1 + ln].decode("ascii", "replace"))
        off += 1 + ln
    return ".".join(labels) or ".", (end if jumped else off)


def _parse_rr(data, off):
    name, off = _read_name(data, off)
    rtype, _cls, _ttl, rdlen = struct.unpack(">HHIH", data[off:off + 10])
    off += 10
    rd = data[off:off + rdlen]              # raw rdata bytes
    val = ""
    if rtype == 1 and rdlen == 4:
        val = ".".join(str(b) for b in rd)
    elif rtype == 28 and rdlen == 16:
        import ipaddress
        val = str(ipaddress.IPv6Address(rd))
    elif rtype in (2, 5, 12):
        val, _ = _read_name(data, off)
    elif rtype == 6:
        mname, rd2 = _read_name(data, off)
        rname, rd2 = _read_name(data, rd2)
        nums = struct.unpack(">IIIII", data[rd2:rd2 + 20])
        val = f"{mname} {rname} serial={nums[0]} refresh={nums[1]} retry={nums[2]} expire={nums[3]} min={nums[4]}"
    elif rtype == 15 and rdlen >= 3:
        pref = struct.unpack(">H", rd[:2])[0]
        exch, _ = _read_name(data, off + 2)
        val = f"{pref} {exch}"
    elif rtype == 16:
        chunks, i = [], 0
        while i < rdlen:
            ln = rd[i]
            chunks.append(rd[i + 1:i + 1 + ln].decode("utf-8", "replace"))
            i += 1 + ln
        val = " | ".join(chunks)
    elif rtype == 33 and rdlen >= 7:
        pri, w, port = struct.unpack(">HHH", rd[:6])
        tgt, _ = _read_name(data, off + 6)
        val = f"{pri} {w} {port} {tgt}"
    else:
        val = rd.hex()[:64]
    return name, rtype, val, off + rdlen


def dns_resolve(name, rtype="A", timeout=5.0, doh_fallback=True):
    """Resolve via UDP to public resolvers; falls back to DoH (HTTPS 443)."""
    name = name.strip().rstrip(".")
    qid, q = _dns_query_bytes(name, rtype)
    nameservers = []
    try:
        with open("/etc/resolv.conf") as f:
            for line in f:
                if line.startswith("nameserver"):
                    ns = line.split()[1]
                    if not ns.startswith("127"):
                        nameservers.append(ns)
    except OSError:
        pass
    nameservers += [n for n in RESOLVERS if n not in nameservers]
    for ns in nameservers:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(timeout)
            s.sendto(q, (ns, 53))
            data, _ = s.recvfrom(4096)
            s.close()
            if len(data) < 12 or struct.unpack(">H", data[:2])[0] != qid:
                continue
            flags = struct.unpack(">H", data[2:4])[0]
            rcode = flags & 0xF
            if rcode != 0:
                return [] if rcode == 3 else None  # NXDOMAIN / other error
            answers, off = [], 12
            for _ in range(struct.unpack(">H", data[4:6])[0]):  # skip questions
                off = _skip_name(data, off) + 4
            for _ in range(struct.unpack(">H", data[6:8])[0]):
                _n, rt, val, off = _parse_rr(data, off)
                answers.append(val)
            return answers
        except (socket.timeout, OSError, struct.error):
            continue
    if doh_fallback:
        return dns_doh(name, rtype, timeout=timeout)
    return None


def dns_doh(name, rtype="A", timeout=8.0):
    """DNS-over-HTTPS via Google + Cloudflare public JSON APIs."""
    t = QTYPES.get(rtype, rtype)
    for url in (f"https://dns.google/resolve?name={name}&type={t}",
                f"https://cloudflare-dns.com/dns-query?name={name}&type={t}"):
        try:
            _st, j = http_json(url, headers={"Accept": "application/dns-json"},
                               timeout=timeout)
            if j.get("Status", 1) == 3:
                return []  # NXDOMAIN
            return [a.get("data", "") for a in j.get("Answer", [])]
        except (NetError, ValueError):
            continue
    return None


def resolve_ips(host):
    r = dns_resolve(host, "A")
    if r is None:
        try:
            return sorted({ai[4][0] for ai in socket.getaddrinfo(host, None,
                                                                 socket.AF_INET)})
        except socket.gaierror:
            return []
    return [x for x in (r or []) if x and x[0].isdigit()]


def resolve_ptr(ip):
    r = dns_resolve(".".join(reversed(ip.split("."))) + ".in-addr.arpa", "PTR")
    return (r or [None])[0]


def resolve_mx(domain):
    return dns_resolve(domain, "MX") or []


def resolve_txt(domain):
    return dns_resolve(domain, "TXT") or []


# ------------------------------------------------------- WHOIS / RDAP ----
def whois_raw(domain, timeout=8.0):
    """Port-43 whois with IANA referral. Best effort (may be firewalled)."""
    server = "whois.iana.org"
    for _round in range(2):
        try:
            with socket.create_connection((server, 43), timeout=timeout) as s:
                s.sendall((domain + "\r\n").encode())
                buf = b""
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
            text = buf.decode("utf-8", "replace")
            lower = text.lower()
            for token in ("whois server:", "whois:", "registrar whois server:"):
                if token in lower:
                    nxt = lower.split(token, 1)[1].split("\n", 1)[0].strip()
                    if nxt and nxt != server:
                        server, prev = nxt, text
                        break
            else:
                return text
        except OSError as e:
            return f"(whois unavailable: {e})"
    return text


def rdap(domain):
    """Registration data via RDAP (HTTPS, always reachable)."""
    st, j = http_json(f"https://rdap.org/domain/{domain}", timeout=12)
    if st != 200:
        raise NetError(f"rdap: HTTP {st}")
    out = {"status": j.get("status", []), "nameservers": [], "events": {},
           "registrar": "", "registrar_url": ""}
    for ns in j.get("nameservers", []) or []:
        if isinstance(ns, dict):
            out["nameservers"].append(ns.get("ldhName", ""))
    for ev in j.get("events", []) or []:
        out["events"][ev.get("eventAction", "?")] = ev.get("eventDate", "")
    for ent in j.get("entities", []) or []:
        roles = ent.get("roles", [])
        if "registrar" in roles:
            v = ent.get("vcardArray", [])
            if v and len(v) > 1:
                for item in v[1]:
                    if item[0] in ("fn", "org"):
                        out["registrar"] = item[3] if len(item) > 3 else ""
            for link in ent.get("links", []) or []:
                out["registrar_url"] = link.get("href", "")
    return out


# ------------------------------------------------------------- Tor/SOCKS5 ----
def tor_onion_fetch(host, path="/", port=9050, timeout=25.0):
    """Minimal SOCKS5-through-Tor HTTP GET for .onion services.
    Works when Tor is running locally (torsocks/ Browser). Returns
    (status, first_bytes_of_body) or raises NetError."""
    if not host.endswith(".onion"):
        raise NetError("not an onion host")
    req = (f"GET {path} HTTP/1.0\r\nHost: {host}\r\n"
           f"User-Agent: {UA}\r\nConnection: close\r\n\r\n").encode()
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
            s.sendall(b"\x05\x01\x00")                       # SOCKS5 hello, no-auth
            if s.recv(2) != b"\x05\x00":
                raise NetError("tor SOCKS5: auth offered, expected none")
            addr = host[:-6].encode()                        # strip .onion
            s.sendall(b"\x05\x01\x00\x03" + bytes([len(addr)]) + addr +
                      struct.pack(">H", 80))
            resp = s.recv(10)
            if len(resp) < 2 or resp[1] != 0:
                raise NetError(f"tor SOCKS5 connect failed (code {resp[1:2].hex()})")
            s.sendall(req)
            buf = b""
            while len(buf) < 8192:
                chunk = s.recv(4096)
                if not chunk:
                    break
                buf += chunk
            head, _, body = buf.partition(b"\r\n\r\n")
            status = int(head.split(b" ", 2)[1]) if b" " in head else 0
            return status, body[:1024].decode("utf-8", "replace")
    except OSError as e:
        raise NetError(f"tor not reachable on 127.0.0.1:{port} ({e})")


# ---------------------------------------------------------------- misc ----
def normalize_domain(t):
    t = (t or "").strip().lower()
    t = t.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
    t = t.removeprefix("www.")
    return t
