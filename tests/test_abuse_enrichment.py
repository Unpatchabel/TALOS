import json
import unittest
from urllib.error import HTTPError

from core.abuse_enrichment import fetch_abuse_report
from core.ip_investigation import create_case


class _Response:
    def __init__(self, payload):
        self.payload = json.dumps({"data": payload}).encode()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def read(self, size):
        return self.payload[:size]


class AbuseEnrichmentTests(unittest.TestCase):
    def test_lookup_preserves_provenance_and_does_not_export_key(self):
        calls = []

        def opener(request, timeout):
            calls.append((request.full_url, request.get_header("Key"), timeout))
            return _Response({
                "ipAddress": "8.8.8.8", "abuseConfidenceScore": 5,
                "totalReports": 2, "numDistinctUsers": 2,
                "lastReportedAt": "2026-09-25T00:00:00+00:00",
            })

        report = fetch_abuse_report("8.8.8.8", "my-test-key", opener=opener)
        self.assertEqual(calls, [("https://api.abuseipdb.com/api/v2/check?ipAddress=8.8.8.8&maxAgeInDays=90", "my-test-key", 10)])
        self.assertEqual(report["abuse_confidence_score"], 5)
        self.assertEqual(report["window_days"], 90)
        case = create_case({"ip": "8.8.8.8"})
        case["source_facts"]["abuseipdb"] = report
        self.assertEqual(case["verdict"], "Insufficient evidence")
        self.assertNotIn("my-test-key", json.dumps(case))

    def test_invalid_or_nonpublic_input_makes_no_request(self):
        def unexpected(*_args, **_kwargs):
            self.fail("Network must not be called")

        for ip, key in (("127.0.0.1", "key"), ("8.8.8.8", ""), ("8.8.8.8", "key\r\nInjected: value")):
            with self.subTest(ip=ip, key=key), self.assertRaises(ValueError):
                fetch_abuse_report(ip, key, opener=unexpected)

    def test_mismatched_ip_and_provider_limit_are_explicit(self):
        with self.assertRaisesRegex(ValueError, "different IP"):
            fetch_abuse_report("8.8.8.8", "key", opener=lambda *_args, **_kwargs: _Response({
                "ipAddress": "1.1.1.1", "abuseConfidenceScore": 0, "totalReports": 0,
            }))

        def rate_limited(request, timeout):
            raise HTTPError(request.full_url, 429, "Rate limit", {}, None)

        with self.assertRaisesRegex(ValueError, "rate limit"):
            fetch_abuse_report("8.8.8.8", "key", opener=rate_limited)


if __name__ == "__main__":
    unittest.main()
