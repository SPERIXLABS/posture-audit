import unittest

from posture_audit.cli import (
    audit_domain,
    evaluate_dmarc,
    evaluate_headers,
    evaluate_spf,
    normalize_domain,
    render_markdown,
    render_table,
    wkd_hash,
)


class PostureAuditTests(unittest.TestCase):
    def test_normalize_domain(self):
        self.assertEqual(normalize_domain("https://SPERIXLABS.ORG/trust/"), "sperixlabs.org")
        self.assertEqual(normalize_domain("example.com:443."), "example.com")

    def test_wkd_hash(self):
        # RFC / OpenPGP WKD z-base-32 SHA-1 hash for "security"
        self.assertEqual(wkd_hash("security"), "t5s8ztdbon8yzntexy6oz5y48etqsnbb")

    def test_spf_validation(self):
        self.assertEqual(evaluate_spf([]).status, "GAP")
        self.assertEqual(evaluate_spf(['"v=spf1 include:a ~all"', '"v=spf1 include:b ~all"']).status, "GAP")
        self.assertEqual(evaluate_spf(['"v=spf1 +all"']).status, "GAP")
        self.assertEqual(evaluate_spf(['"v=spf1 include:icloud.com ~all"']).status, "PASS")

    def test_dmarc_validation(self):
        self.assertEqual(evaluate_dmarc([]).status, "GAP")
        self.assertEqual(evaluate_dmarc(['"v=DMARC1; p=none; rua=mailto:a@b.c"']).status, "WARN")
        # Regression: sp=reject must NOT mask organizational p=none
        self.assertEqual(evaluate_dmarc(['"v=DMARC1; p=none; sp=reject"']).status, "WARN")
        self.assertEqual(evaluate_dmarc(['"v=DMARC1; p=quarantine; sp=reject"']).status, "WARN")
        self.assertEqual(evaluate_dmarc(['"v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s"']).status, "PASS")

    def test_headers_validation(self):
        good = {
            "strict-transport-security": "max-age=63072000; includeSubDomains; preload",
            "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
            "x-content-type-options": "nosniff",
            "referrer-policy": "strict-origin-when-cross-origin",
        }
        self.assertEqual(evaluate_headers(200, good).status, "PASS")
        # Regression: HSTS max-age=0 disables HSTS and must not PASS
        zero_hsts = dict(good, **{"strict-transport-security": "max-age=0"})
        self.assertEqual(evaluate_headers(200, zero_hsts).status, "WARN")
        self.assertEqual(evaluate_headers(200, {}).status, "GAP")
        self.assertEqual(evaluate_headers(None, {}).status, "GAP")

    def test_degraded_and_expired_edge_cases(self):
        # All DNS empty, TLS failing, expired security.txt
        report = audit_domain(
            "broken.example",
            wkd_email="sec@broken.example",
            dig_fn=lambda q, n: [],
            fetch_fn=lambda url, m="HEAD": (
                (200, {}, "Contact: mailto:sec@broken.example\nExpires: 2020-01-01T00:00:00Z\n")
                if url.endswith("security.txt")
                else (None, {}, "")
            ),
            tls_fn=lambda d: {"ok": False, "error": "connection refused"},
        )
        by_id = {c["id"]: c for c in report["checks"]}
        self.assertEqual(by_id["TLS-TRANSPORT"]["status"], "GAP")
        self.assertEqual(by_id["WEB-HEADERS"]["status"], "GAP")
        self.assertEqual(by_id["TRUST-SECTXT"]["status"], "WARN")
        self.assertIn("expired", by_id["TRUST-SECTXT"]["evidence"].lower())
        self.assertEqual(by_id["TRUST-WKD"]["status"], "WARN")

    def test_tls_expiring_or_legacy_tls11_flags_gap(self):
        report = audit_domain(
            "legacy.example",
            dig_fn=lambda q, n: ['"v=STSv1; id=1"'] if n.startswith("_mta-sts.") else [],
            fetch_fn=lambda url, m="HEAD": (200, {}, "version: STSv1\nmode: testing\n") if "mta-sts" in url else (200, {}, ""),
            tls_fn=lambda d: {"ok": True, "protocol": "TLSv1.2", "days_left": 5, "issuer": "TestCA", "tls11_rejected": False},
        )
        by_id = {c["id"]: c for c in report["checks"]}
        self.assertEqual(by_id["TLS-TRANSPORT"]["status"], "GAP")
        self.assertEqual(by_id["EMAIL-MTASTS"]["status"], "WARN")

    def test_full_mocked_audit_and_renderers(self):
        def fake_dig(qtype, name):
            table = {
                ("TXT", "example.org"): ['"v=spf1 -all"'],
                ("TXT", "_dmarc.example.org"): ['"v=DMARC1; p=reject"'],
                ("CNAME", "sig1._domainkey.example.org"): ["sig1.dkim.provider.example."],
                ("CAA", "example.org"): ['0 issue "letsencrypt.org"'],
                ("TXT", "_mta-sts.example.org"): ['"v=STSv1; id=1"'],
                ("TXT", "_smtp._tls.example.org"): ['"v=TLSRPTv1; rua=mailto:sec@example.org"'],
                ("DNSKEY", "example.org"): ["257 3 13 ABCDEF"],
            }
            return table.get((qtype, name), [])

        def fake_fetch(url, method="HEAD"):
            if url.endswith("/.well-known/mta-sts.txt"):
                return 200, {}, "version: STSv1\nmode: enforce\nmax_age: 604800\n"
            if url.endswith("/.well-known/security.txt"):
                return 200, {}, "Contact: mailto:security@example.org\n"
            if "/.well-known/openpgpkey/hu/" in url:
                return 200, {}, ""
            return (
                200,
                {
                    "strict-transport-security": "max-age=63072000",
                    "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
                    "x-content-type-options": "nosniff",
                    "referrer-policy": "no-referrer",
                },
                "",
            )

        def fake_tls(domain):
            return {"ok": True, "protocol": "TLSv1.3", "days_left": 60, "issuer": "Let's Encrypt", "tls11_rejected": True}

        report = audit_domain(
            "example.org",
            wkd_email="security@example.org",
            dig_fn=fake_dig,
            fetch_fn=fake_fetch,
            tls_fn=fake_tls,
        )
        self.assertEqual(report["summary"]["gap"], 0)
        self.assertEqual(report["summary"]["warn"], 0)
        self.assertEqual(report["summary"]["pass"], 11)
        self.assertIn("example.org", render_table(report))
        self.assertIn("| **PASS** |", render_markdown(report))


if __name__ == "__main__":
    unittest.main()
