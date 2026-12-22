import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from core.intelligence_feed import (FEEDS, PUBLIC_FEEDS, fetch_feed, fetch_bytes,
                                    parse_nvd, parse_rss, refresh_sources, source_status)

RSS = b'<rss><channel><item><title>Fixture advisory</title><description>Fixture phishing email</description><link>https://example.org/fixture</link><guid>fixture</guid></item></channel></rss>'

class RecoveryTests(unittest.TestCase):
    def test_otx_optional(self):
        self.assertEqual(len(PUBLIC_FEEDS),9)
        self.assertNotIn("otx_pulses", PUBLIC_FEEDS)
        with patch.dict(os.environ, {"OTX_API_KEY": ""}):
            with self.assertRaisesRegex(ValueError, "not configured"):
                fetch_feed("otx_pulses", lambda url: self.fail("no request expected"))
        with patch.dict(os.environ, {"OTX_API_KEY": "example-test-key"}):
            rows, warning = fetch_feed("otx_pulses", lambda url: json.dumps({"results":[{"id":"fixture","name":"Fixture pulse","description":"Phishing email","indicators":[]}]}).encode())
            self.assertEqual(rows[0]["source_id"],"otx_pulses")
            self.assertEqual(rows[0]["source_metadata"]["indicator_count"],0)
            self.assertIn("first", warning)
            self.assertNotIn("example-test-key", json.dumps(rows))
    def test_cvss_metadata(self):
        record = parse_nvd({"vulnerabilities":[{"cve":{"id":"CVE-2099-12345","descriptions":[{"lang":"en","value":"Fixture vulnerability"}],"metrics":{"cvssMetricV31":[{"source":"fixture","type":"Primary","cvssData":{"baseScore":7.5,"baseSeverity":"HIGH","version":"3.1"}}]}}}]}, FEEDS["nvd_cve"]["url"])[0]
        self.assertEqual(record["source_metadata"]["cvss"]["score"], 7.5)
        self.assertEqual(record["source_metadata"]["cvss"]["metric_source"], "fixture")
    def test_refresh_history_retains_last_success(self):
        with tempfile.TemporaryDirectory() as temp:
            db = Path(temp)/"cache.sqlite3"
            refresh_sources(["ncsc_reports"], db, fetch=lambda url: RSS)
            old = source_status(db)["ncsc_reports"]
            def fail(url): raise OSError("fixture failure")
            refresh_sources(["ncsc_reports"], db, fetch=fail)
            new = source_status(db)["ncsc_reports"]
            self.assertEqual(new["last_success"], old["last_success"])
            self.assertEqual(new["stored_count"],1)
            self.assertTrue(new["error"])
    def test_utf16_dtd_rejected(self):
        with self.assertRaises(ValueError):
            parse_rss('<!DOCTYPE rss><rss/>'.encode("utf-16"),"ncsc_reports",FEEDS["ncsc_reports"]["url"])
    def test_unapproved_endpoint_rejected(self):
        with self.assertRaises(ValueError):
            fetch_bytes("https://example.org/")

if __name__=="__main__":
    unittest.main()
