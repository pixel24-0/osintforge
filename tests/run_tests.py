#!/usr/bin/env python3
# tests/run_tests.py — offline unit tests for every parseable unit + a live
# smoke test (--live) against example.com using only public, rate-limited
# endpoints. Exit code 0 = green.

import json
import os
import re
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


class TestOffline(unittest.TestCase):
    # --- parser / helper units -------------------------------------------------
    def test_dns_packet_build(self):
        from core import net
        qid, q = net._dns_query_bytes("example.com", "A")
        self.assertEqual(len(q), 29)
        self.assertEqual(q[-4:], b"\x00\x01\x00\x01")

    def test_dns_parse_soa_value(self):
        # a tiny handcrafted MX answer packet
        import struct
        from core import net
        name = b"\x07example\x03com\x00"
        hdr = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
        qsec = name + b"\x00\x0f\x00\x01"
        rr = (b"\xc0\x0c" + struct.pack(">HHIH", 15, 1, 300, 11) +
              struct.pack(">H", 0) + b"\x04mail\x02ir\x00")
        data = hdr + qsec + rr
        n, rt, val, _ = net._parse_rr(data, 12 + len(qsec))  # answer starts after question
        self.assertEqual(val, "0 mail.ir")
        self.assertEqual(rt, 15)

    def test_whois_field_filter(self):
        from modules import whois_module as w
        text = "\n".join(["Registry Data", "Registrar: Test Corp",
                          "Creation Date: 1995-08-14T04:00:00Z", "junk line"])
        import io
        import unittest.mock as mock
        from core import net as _net
        with mock.patch.object(_net, "whois_raw", return_value=text):
            f = w._whois_findings("example.com")
        self.assertTrue(any("Registrar: Test Corp" == x.get("whois", "").replace("Registrar:", "Registrar:").strip() or "Registrar" in str(x) for x in f))

    def test_email_permutations(self):
        from modules.emailosint import permutations
        p = permutations("ali", "rezaei", "example.com")
        self.assertIn("ali.rezaei@example.com", p)
        self.assertIn("arezaei@example.com", p)

    def test_email_syntax_check(self):
        from modules.emailosint import check_address
        self.assertEqual(check_address("bad-email")["syntax"], "INVALID")

    def test_phone_parse_ir(self):
        from modules.phone import parse
        p = parse("+98 912 345 6789")
        self.assertEqual(p["country_code"], "98")
        self.assertIn("mobile", p["line_type_guess"])
        p2 = parse("0935 111 2233")
        self.assertEqual(p2["country"], "Iran")

    def test_takeover_fingerprints_shape(self):
        from modules.takeover import FINGERPRINTS
        for name, pats, sig, verdict in FINGERPRINTS:
            self.assertTrue(pats and sig and verdict)

    def test_crypto_addr_validation(self):
        from modules.crypto import btc_addr_valid
        self.assertTrue(btc_addr_valid("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"))
        self.assertFalse(btc_addr_valid("not-an-address"))

    def test_dorks_engine_urls(self):
        from modules.dorks import _g, _gh
        self.assertIn("google.com/search", _g("site:example.com"))
        self.assertIn("github.com/search", _gh("secret"))

    def test_metadata_office_props(self):
        from modules.metadata import office_props
        import zipfile
        path = "/tmp/zk_test_office.docx"
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("docProps/core.xml",
                       "<cp:coreProperties><dc:creator>FARBOD"
                       "</dc:creator></cp:coreProperties>")
        props = office_props(path)
        self.assertEqual(props.get("creator"), "FARBOD")
        os.remove(path)

    def test_jpeg_exif_no_crash_on_plain(self):
        from modules.metadata import jpeg_exif
        path = "/tmp/zk_test_plain.jpg"
        with open(path, "wb") as f:
            f.write(b"\xff\xd8\xff\xe0" + b"JFIF padding" + b"\x00" * 40)
        self.assertIn(jpeg_exif(path), (None, {}, ""))
        os.remove(path)

    def test_registry_consistency(self):
        from modules.registry import MODULES, ORDER
        self.assertEqual(set(MODULES), set(ORDER))
        for name, (mod, _t, desc) in MODULES.items():
            self.assertTrue(os.path.exists(
                os.path.join(ROOT, "modules", mod + ".py")),
                f"{name} -> modules/{mod}.py missing")

    def test_report_html(self):
        from core.report import Report
        r = Report("example.com")
        r.add("dnsrecon", "deep DNS recon", 0.1,
              [{"record": "A", "values": ["93.184.216.34"]}])
        html = r.to_html()
        self.assertIn("93.184.216.34", html)
        self.assertIn("osintforge report", html)
        j = r.to_json()
        self.assertEqual(j["sections"][0]["findings"][0]["record"], "A")

    def test_tor_onion_guard(self):
        from core import net
        with self.assertRaises(net.NetError):
            net.tor_onion_fetch("not-an-onion.example")

    def test_usernames_sites_templates(self):
        from modules.usernames import SITES
        for name, tpl, miss, hit in SITES:
            self.assertIn("{u}", tpl, f"{name} template broken")

    # --- every module imports cleanly & standalone parse ------------------------
    def test_modules_import(self):
        from modules.registry import MODULES
        for name, (mod, _t, _d) in MODULES.items():
            m = __import__(f"modules.{mod}", fromlist=["run"])
            self.assertTrue(callable(getattr(m, "run", None)),
                            f"{name}: no run()")


class TestStandaloneCLI(unittest.TestCase):
    def test_help_runs(self):
        for script in ("osintforge.py", "modules/dnsrecon.py",
                       "modules/webscan.py", "modules/phone.py"):
            r = subprocess.run([sys.executable, script, "--help"],
                               capture_output=True, text=True, cwd=ROOT,
                               timeout=30)
            self.assertEqual(r.returncode, 0, f"{script} --help failed")


class TestLiveSmoke(unittest.TestCase):
    """Networked checks — only run with --live (CI uses offline mode)."""
    LIVE = "--live" in sys.argv

    def test_live_dns(self):
        if not self.LIVE:
            self.skipTest("offline mode")
        from core import net
        self.assertEqual(net.dns_doh("example.com", "A")[0].startswith("93."), True)

    def test_live_subdomain_source(self):
        if not self.LIVE:
            self.skipTest("offline mode")
        from modules import subdomains
        hosts, label = subdomains._crtsh("example.com")
        self.assertTrue(any("example.com" in h for h in hosts), "crt.sh empty")

    def test_live_ip(self):
        if not self.LIVE:
            self.skipTest("offline mode")
        from modules.ipinfo import run
        res = run("1.1.1.1")
        self.assertTrue(any("country" in x for x in res))


def main():
    unittest.main(argv=[sys.argv[0]] + [a for a in sys.argv[1:] if a != "--live"])


if __name__ == "__main__":
    main()
