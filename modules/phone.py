# modules/phone.py — phone intelligence: parsing, region/carrier heuristics,
#   validation via prefixes, and the full manual lookup kit (no paid APIs).

import re
import sys

sys.path.insert(0, ".")
from core import net
from core.util import bullet, head, kv, save_json

# country calling codes + notes for common prefixes (subset, deep tables)
COUNTRY_CODES = {"98": "Iran", "1": "USA/Canada", "44": "UK", "49": "Germany",
                 "33": "France", "90": "Turkey", "964": "Iraq", "971": "UAE",
                 "7": "Russia/Kazakhstan", "86": "China", "91": "India",
                 "92": "Pakistan", "961": "Lebanon", "963": "Syria",
                 "962": "Jordan", "966": "Saudi Arabia", "31": "Netherlands",
                 "39": "Italy", "34": "Spain", "61": "Australia", "20": "Egypt",
                 "212": "Morocco", "213": "Algeria", "216": "Tunisia",
                 "994": "Azerbaijan", "995": "Georgia", "375": "Belarus",
                 "371": "Latvia", "48": "Poland", "46": "Sweden", "47": "Norway"}

# mobile prefixes by country (heuristic carrier hints)
IR_MOBILE = {"091x/099x": "MCI (Hamrahe Aval)", "093x": "MTN Irancell",
             "092x": "Rightel / Taliya", "0930": "Taliya", "0982x": "MCI"}
GB_MOBILE = ("07", "UK mobile")
DE_MOBILE = ("015", "016", "017", "German mobile")


def parse(phone):
    digits = re.sub(r"[^\d+]", "", phone)
    f = {"input": phone, "normalized": digits}
    if digits.startswith("00"):
        digits = "+" + digits[2:]
        f["normalized"] = digits
    if digits.startswith("+"):
        cc = None
        for l in (3, 2, 1):
            if digits[1:1 + l] in COUNTRY_CODES:
                cc = digits[1:1 + l]
                break
        if cc:
            f["country_code"] = cc
            f["country"] = COUNTRY_CODES[cc]
            f["national_number"] = digits[1 + len(cc):]
    elif len(digits) == 11 and digits.startswith("09"):
        f["country_code"] = "98"; f["country"] = "Iran"
        f["national_number"] = digits[2:]
    elif len(digits) == 10 and digits.startswith("9"):
        f["country_code"] = "98"; f["country"] = "Iran"
        f["national_number"] = digits[1:]
    f["line_type_guess"] = _guess_type(f.get("national_number", digits),
                                        f.get("country_code", ""))
    return f


def _guess_type(nat, cc):
    if cc == "98" or nat.startswith("09"):
        n = nat[-10:]
        if re.match(r"^9(1[0-9]|99)\d{7}$", n):
            return "mobile — MCI (Hamrahe Aval)"
        if re.match(r"^93\d{8}$", n):
            return "mobile — MTN Irancell"
        if re.match(r"^92\d{8}$", n):
            return "mobile — Rightel/Taliya"
        if re.match(r"^9[0-9]{9}$", n):
            return "mobile — Iranian operator"
        return "landline/other (area code based)"
    if cc == "44" and nat.startswith("7"):
        return "UK mobile"
    if cc == "1" and len(nat) == 10:
        return "NANP (mobile/landline not separable without carrier API)"
    return "unknown"


def run(phone):
    f = [parse(phone)]
    p = f[0]
    cc = p.get("country_code", "")
    nat = p.get("national_number", "")
    links = {
        "google": f"https://www.google.com/search?q=%22{phone.replace(' ', '')}%22",
        "truecaller": f"https://www.truecaller.com/search/{cc or 'global'}/{nat or phone}",
        "sync_me": "https://sync.me/search/?number=" + phone.replace(" ", ""),
        "whatsapp": f"https://wa.me/{(cc or '') + nat}" if cc else "",
        "telegram": f"https://t.me/+{phone.replace(' ', '')}",
        "facebook_search": f"https://www.facebook.com/search/top?q=%22{phone.replace(' ', '')}%22",
        "duckduckgo": f"https://duckduckgo.com/?q=%22{phone.replace(' ', '')}%22",
        "who_calls": f"https://whocallsme.com/Phone-Number.aspx/{nat or phone}",
        "numlookup": f"https://www.numlookup.com/?number={phone.replace(' ', '')}",
    }
    f.append({"lookup_kit": {k: v for k, v in links.items() if v}})
    f.append({"note": "carrier/portability truth needs a paid HLR lookup "
                      "(numverify/HLR API) — add your key in config.json if you have one"})
    return f


def main():
    import argparse
    p = argparse.ArgumentParser(description="phone OSINT")
    p.add_argument("phone")
    p.add_argument("--json", metavar="FILE")
    a = p.parse_args()
    head(f"Phone OSINT — {a.phone}")
    res = run(a.phone)
    for r in res:
        if "lookup_kit" in r:
            kv("lookup kit", f"{len(r['lookup_kit'])} pivots")
            bullet([f"{k:16} {v}" for k, v in r["lookup_kit"].items()])
            continue
        kv(" | ".join(r)[:40], " ".join(f"{k}={str(v)[:60]}" for k, v in r.items())[:170])
    if a.json:
        save_json(a.json, res)


if __name__ == "__main__":
    main()
