import json
import unittest
from urllib.error import HTTPError

from core.domain_assessment import fetch_dns_controls, fetch_http_assessment
from core.scan_progress import scan_progress_html


class FakeResponse:
    def __init__(self, payload):
        self.raw = json.dumps(payload).encode()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def read(self, limit):
        return self.raw[:limit]


class DomainAssessmentTests(unittest.TestCase):
    def test_mdn_score_is_attributed_without_claiming_a_vulnerability(self):
        seen = []

        def opener(request, timeout):
            seen.append((request.full_url, request.get_method(), timeout))
            return FakeResponse({"score": 105, "grade": "A+", "tests_passed": 10,
                                 "tests_failed": 0, "scanned_at": "2026-09-27T10:00:00Z",
                                 "details_url": "https://developer.mozilla.org/en-US/observatory/analyze?host=example.org"})

        result = fetch_http_assessment("example.org", opener)
        self.assertEqual(seen, [("https://observatory-api.mdn.mozilla.net/api/v2/scan?host=example.org", "POST", 40)])
        self.assertEqual(result["score"], 105)
        self.assertEqual(result["grade"], "A+")
        self.assertIn("not a domain-wide vulnerability rating", result["disclaimer"])

    def test_provider_error_and_invalid_score_do_not_become_grade(self):
        with self.assertRaises(ValueError):
            fetch_http_assessment("example.org", lambda *_args, **_kwargs: FakeResponse({
                "score": True, "grade": "A+", "details_url": "https://developer.mozilla.org/x"}))

        def unavailable(request, timeout):
            raise HTTPError(request.full_url, 422, "Unprocessable", {}, None)

        with self.assertRaisesRegex(ValueError, "could not assess"):
            fetch_http_assessment("example.org", unavailable)

    def test_dns_controls_keep_only_targeted_records(self):
        def lookup(url):
            if "_dmarc" in url:
                return {"Status": 0, "Answer": [{"type": 16, "data": '"v=DMARC1; p=reject"'}]}
            if "type=CAA" in url:
                return {"Status": 0, "Answer": [{"type": 257, "data": '0 issue "letsencrypt.org"'}]}
            return {"Status": 0, "Answer": [
                {"type": 16, "data": '"v=spf1 -all"'},
                {"type": 16, "data": '"google-site-verification=private"'},
            ]}

        result = fetch_dns_controls("example.org", lookup)
        self.assertEqual(result["records"]["SPF"], ['"v=spf1 -all"'])
        self.assertEqual(result["records"]["DMARC"], ['"v=DMARC1; p=reject"'])
        self.assertEqual(len(result["records"]["CAA"]), 1)
        self.assertNotIn("google-site-verification", json.dumps(result))

    def test_circular_progress_counts_completed_stages_and_escapes_target(self):
        rendered = scan_progress_html("<img src=x>", 25, "DNS complete", elapsed_seconds=12)
        self.assertIn('class="check done">DNS</span>', rendered)
        self.assertIn('class="check pending">RDAP</span>', rendered)
        self.assertIn('--progress:25%', rendered)
        self.assertIn('&lt;img src=x&gt;', rendered)
        self.assertNotIn('<img src=x>', rendered)
        self.assertIn('id="clock"', rendered)
        self.assertIn('id="state">SCANNING PUBLIC SOURCES</div>', rendered)
        self.assertIn('SCAN FINISHED', scan_progress_html("example.org", 70, "Done", complete=True))
        self.assertIn('--progress:100%', scan_progress_html("example.org", 70, "Done", complete=True))
        self.assertIn('--progress:99%', scan_progress_html("example.org", 100, "Waiting"))
        transitioning = scan_progress_html("example.org", 100, "Done", complete=True, previous_percent=70)
        self.assertIn('--progress:70%', transitioning)
        self.assertIn('initial=70,target=100', transitioning)


if __name__ == "__main__":
    unittest.main()
