import json
import tempfile
import unittest
from pathlib import Path

from core.ip_investigation import (
    create_case, fetch_registration, hunt_queries, list_cases, load_case,
    normalize_public_ip, save_case, update_case,
)


class IPInvestigationTests(unittest.TestCase):
    def test_invalid_and_nonpublic_ips_never_reach_enrichment(self):
        for value in ("127.0.0.1", "10.0.0.1", "192.0.2.1", "bad", "8.8.8.8:80"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                normalize_public_ip(value)

    def test_authoritative_lookup_keeps_registration_separate_from_verdict(self):
        calls = []

        def fake_fetch(url):
            calls.append(url)
            if url.endswith("ipv4.json"):
                return {"services": [
                    [["0.0.0.0/0"], ["https://rdap.example.org"]],
                    [["8.0.0.0/8"], ["https://rdap.example.net"]],
                ]}
            return {
                "objectClassName": "ip network", "name": "Example allocation",
                "handle": "EXAMPLE-8", "startAddress": "8.8.8.0",
                "endAddress": "8.8.8.255", "country": "US",
            }

        registration = fetch_registration("8.8.8.8", fake_fetch)
        self.assertEqual(calls[-1], "https://rdap.example.net/ip/8.8.8.8")
        self.assertEqual(registration["handle"], "EXAMPLE-8")
        case = create_case(registration)
        self.assertEqual(case["verdict"], "Insufficient evidence")
        self.assertIn("not maliciousness", registration["disclaimer"])
        self.assertIn('RemoteIP == "8.8.8.8"', hunt_queries("8.8.8.8")["Defender XDR — DeviceNetworkEvents"])

    def test_substantive_verdict_requires_evidence_and_case_reopens(self):
        registration = {
            "ip": "8.8.8.8", "source_url": "https://rdap.example.net/ip/8.8.8.8",
            "disclaimer": "Registration only",
        }
        case = create_case(registration)
        with self.assertRaises(ValueError):
            update_case(case, "Observed traffic", "", "Malicious", "Because", "Review")
        update_case(case, "Observed traffic", "log-42", "Suspicious", "Repeated connection attempts", "Check host")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cases.sqlite3"
            save_case(case, path)
            self.assertEqual(list_cases(path)[0]["ip"], "8.8.8.8")
            self.assertEqual(load_case(case["id"], path)["evidence_reference"], "log-42")
            self.assertEqual(load_case(case["id"], path)["verdict"], "Suspicious")
            json.dumps(load_case(case["id"], path))


if __name__ == "__main__":
    unittest.main()
