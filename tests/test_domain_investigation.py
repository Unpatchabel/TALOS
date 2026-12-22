import json
import tempfile
import unittest
from pathlib import Path

from core.domain_investigation import (
    create_domain_case, fetch_dns, fetch_domain_registration,
    list_domain_cases, load_domain_case, normalize_domain,
    save_domain_case,
)
from core.ip_investigation import update_case


class DomainInvestigationTests(unittest.TestCase):
    def test_validation_prevents_non_domain_queries(self):
        for value in ("https://example.org/path", "localhost", "a.local", "*.example.org", "8.8.8.8", "-bad.org"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                normalize_domain(value)
        self.assertEqual(normalize_domain("  EXAMPLE.ORG. "), "example.org")
        self.assertEqual(normalize_domain("münich.example.org"), "xn--mnich-kva.example.org")

        def unexpected(_url):
            self.fail("Invalid input must not reach public services")

        with self.assertRaises(ValueError):
            fetch_dns("http://localhost/", unexpected)
        with self.assertRaises(ValueError):
            fetch_domain_registration("10.0.0.1", unexpected)

    def test_nxdomain_is_recorded_without_a_threat_verdict(self):
        dns = fetch_dns("missing.example.org", lambda _url: {"Status": 3})
        self.assertTrue(all(status == "NXDOMAIN" for status in dns["response_status"].values()))
        self.assertTrue(all(not answers for answers in dns["records"].values()))
        self.assertEqual(create_domain_case(dns)["verdict"], "Insufficient evidence")

    def test_dns_provenance_and_registration_bootstrap(self):
        calls = []

        def fake_fetch(url):
            calls.append(url)
            if url.endswith("dns.json"):
                return {"services": [
                    [["org"], ["https://rdap.example.org"]],
                    [["example.org"], ["https://rdap.example.net"]],
                ]}
            if "/domain/" in url:
                return {"objectClassName": "domain", "ldhName": "example.org", "handle": "DOM-1",
                        "status": ["active"], "events": [
                            {"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"},
                            {"eventAction": "expiration", "eventDate": "2030-01-01T00:00:00Z"},
                        ]}
            if "type=A&" in url or url.endswith("type=A"):
                return {"Status": 0, "Answer": [{"type": 1, "data": "93.184.215.14"},
                                                 {"type": 28, "data": "ignore-wrong-type"}]}
            return {"Status": 0}

        dns = fetch_dns("example.org", fake_fetch)
        registration = fetch_domain_registration("example.org", fake_fetch)
        self.assertEqual(dns["records"]["A"], ["93.184.215.14"])
        self.assertEqual(dns["records"]["MX"], [])
        self.assertEqual(registration["registration_date"], "2020-01-01T00:00:00Z")
        self.assertEqual(calls[-1], "https://rdap.example.net/domain/example.org")
        case = create_domain_case(dns, registration)
        self.assertEqual(case["verdict"], "Insufficient evidence")
        self.assertEqual(case["indicator"], {"type": "domain", "value": "example.org"})
        self.assertNotIn("abuse_confidence_score", json.dumps(case))

    def test_partial_rdap_failure_and_local_case_round_trip(self):
        dns = {"domain": "example.org", "records": {}, "retrieved_at": "now"}
        case = create_domain_case(dns, registration_error="No HTTPS RDAP service")
        self.assertEqual(case["source_limitations"]["rdap"], "No HTTPS RDAP service")
        with self.assertRaises(ValueError):
            update_case(case, "Observed", "", "Malicious", "Because", "Review")
        update_case(case, "Observed", "ticket-19", "Suspicious", "Confirmed query in logs", "Review endpoint")
        with tempfile.TemporaryDirectory() as directory:
            db = Path(directory) / "domains.sqlite3"
            save_domain_case(case, db)
            self.assertEqual(list_domain_cases(db)[0]["domain"], "example.org")
            restored = load_domain_case(case["id"], db)
            self.assertEqual(restored["evidence_reference"], "ticket-19")
            self.assertNotIn("rdap_registration", restored["source_facts"])


if __name__ == "__main__":
    unittest.main()
