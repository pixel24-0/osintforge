# modules/crypto.py — blockchain address OSINT (BTC deep, ETH links)
#   BTC: Blockstream Esplora public API (free, keyless) — stats, tx history,
#   first/last activity, balance, and entity hints from known-address table.
#   ETH: balance via public blockchair dashboard API (keyless fallback), plus
#   explorer deep links. Nothing is traded — pure attribution.

import re
import sys
from datetime import datetime, timezone

sys.path.insert(0, ".")
from core import net
from core.util import bullet, head, kv, save_json

KNOWN = {  # famous addresses for attribution context
    "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa": "Satoshi Nakamoto genesis address",
    "3D2oetdNuZUqQHPJmcMDDHYoqkyNVsFk9r": "Bitfinex cold wallet (2017)",
    "bc1qgdjqv0av3q56jvd82tkdjpy7gdp9ut8tlqpmmm": "Bitstamp 2023",
}


def btc_addr_valid(addr):
    if addr.startswith(("bc1",)):
        return bool(re.match(r"^bc1[a-z0-9]{20,71}$", addr.lower()))
    if addr.startswith(("1", "3")):
        return bool(re.match(r"^[13][a-km-zA-HJ-NP-Z1-9]{25,34}$", addr))
    return False


def btc(addr):
    if not btc_addr_valid(addr):
        return {"btc": "INVALID ADDRESS"}
    f = []
    try:
        st, j = net.http_json(f"https://blockstream.info/api/address/{addr}",
                              headers={"User-Agent": "osintforge/1.0"}, timeout=15)
        if st == 200:
            chain = j.get("chain_stats", {})
            mem = j.get("mempool_stats", {})
            funded = chain.get("funded_txo_sum", 0)
            spent = chain.get("spent_txo_sum", 0)
            f.append({"btc_address": addr,
                      "entity_hint": KNOWN.get(addr, "unknown entity"),
                      "received_sats": funded, "sent_sats": spent,
                      "balance_sats": funded - spent + mem.get("funded_txo_sum", 0),
                      "balance_btc": round((funded - spent) / 1e8, 8),
                      "tx_count": chain.get("tx_count")})
            f.append({"explorer_links": {
                "blockstream": f"https://blockstream.info/address/{addr}",
                "mempool": f"https://mempool.space/address/{addr}",  # API unreachable from some networks
                "oxford_btc": f"https://www.blockchain.com/explorer/addresses/btc/{addr}",
                "walletexplorer_label": f"https://www.walletexplorer.com/address/{addr}",
            }})
            try:
                _st, txs = net.http_json(
                    f"https://blockstream.info/api/address/{addr}/txs", timeout=15)
                if txs:
                    first_ts = min(t.get("status", {}).get("block_time", 9e9)
                                   for t in txs[:60])
                    last_ts = max(t.get("status", {}).get("block_time", 0)
                                  for t in txs[:60])
                    f.append({"activity": {
                        "first_tx_in_page": datetime.fromtimestamp(first_ts, tz=timezone.utc).isoformat() if first_ts < 9e9 else "",
                        "last_tx_in_page": datetime.fromtimestamp(last_ts, tz=timezone.utc).isoformat() if last_ts else "",
                        "page_txs": len(txs)}})
            except Exception:
                pass
        else:
            f.append({"btc": f"HTTP {st}"})
    except Exception as e:
        f.append({"btc_error": str(e)[:120]})
    return f


def eth(addr):
    if not re.match(r"^0x[a-fA-F0-9]{40}$", addr):
        return {"eth": "INVALID ADDRESS"}
    f = [{"eth_address": addr}]
    try:
        _st, j = net.http_json(
            f"https://api.blockchair.com/ethereum/dashboards/address/{addr}",
            timeout=15)
        d = (j.get("data", {}) or {}).get(addr, {})
        addrinfo = (d.get("address", {}) or {})
        f.append({"eth_balance_wei": addrinfo.get("balance", ""),
                  "tx_count": addrinfo.get("transaction_count", "")})
    except Exception as e:
        f.append({"eth_note": f"free API unavailable ({str(e)[:60]}) — use the links"})
    f.append({"explorer_links": {
        "etherscan": f"https://etherscan.io/address/{addr}",
        "blockchair": f"https://blockchair.com/ethereum/address/{addr}",
        "debank": f"https://debank.com/profile/{addr}",
    }})
    return f


def run(addr):
    if addr.startswith("0x"):
        return eth(addr)
    return btc(addr)


def main():
    import argparse
    p = argparse.ArgumentParser(description="blockchain address OSINT")
    p.add_argument("address", help="BTC or ETH address")
    p.add_argument("--json", metavar="FILE")
    a = p.parse_args()
    head(f"Crypto OSINT — {a.address}")
    res = run(a.address.strip())
    for r in res:
        if isinstance(r, dict) and "explorer_links" in r:
            bullet([f"{k:20} {v}" for k, v in r["explorer_links"].items()])
            continue
        kv(" | ".join(r)[:40], " ".join(f"{k}={str(v)[:70]}" for k, v in r.items())[:170])
    if a.json:
        save_json(a.json, res)


if __name__ == "__main__":
    main()
