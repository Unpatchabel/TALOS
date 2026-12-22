import csv
import io
import tempfile
import unittest
from pathlib import Path

from core.intelligence_feed import FEEDS, parse_kev, parse_nvd, parse_rss, persist_records, list_records, refresh_sources, source_status
from core.intelligence_nlp import analyze_record
from core.intelligence_scenarios import build_intelligence_scenario
from core.intelligence_eval import LABELS, annotation_template, evaluate_annotations


KEV = {"dateReleased": "2026-09-26", "vulnerabilities": [{
    "cveID": "CVE-2026-12345", "vendorProject": "Example Co", "product": "Gateway",
    "vulnerabilityName": "Gateway Remote Code Execution Vulnerability", "dateAdded": "2026-09-26",
    "shortDescription": "Attackers exploit an exposed server. No confirmed actor attribution.",
    "requiredAction": "Apply vendor mitigations.", "knownRansomwareCampaignUse": "Unknown",
}]}


class IntelligencePipelineTests(unittest.TestCase):
    def test_three_feed_formats_and_provenance(self):
        kev = parse_kev(KEV)[0]
        self.assertEqual(kev["cve_ids"], ["CVE-2026-12345"])
        self.assertIn("cisa", kev["source_id"])
        nvd = parse_nvd({"vulnerabilities": [{"cve": {
            "id": "CVE-2026-12345", "published": "2026-09-26T10:00:00.000", "vulnStatus": "Analyzed",
            "descriptions": [{"lang": "en", "value": "A vulnerability allows code execution."}]}}]}, FEEDS["nvd_cve"]["url"])[0]
        self.assertEqual(nvd["source_id"], "nvd_cve")
        self.assertEqual(nvd["source_url"], "https://nvd.nist.gov/vuln/detail/CVE-2026-12345")
        rss = b'<rss><channel><item><title>Phishing alert</title><guid>x1</guid><link>https://example.org/story</link><description>&lt;b&gt;Phishing email&lt;/b&gt; observed.</description><pubDate>Sat, 26 Sep 2026 10:00:00 GMT</pubDate></item></channel></rss>'
        parsed = parse_rss(rss, "ncsc_reports", FEEDS["ncsc_reports"]["url"])[0]
        self.assertEqual(parsed["text"], "Phishing email observed.")
        self.assertEqual(parsed["published_at"], "2026-09-26T10:00:00+00:00")
        with self.assertRaises(ValueError):
            parse_rss(b'<!DOCTYPE rss><rss/>', "ncsc_reports", "https://example.org")

    def test_classification_and_source_fact_boundary(self):
        record = parse_kev(KEV)[0]
        analysis = analyze_record(record)
        self.assertIn("Vulnerability Exploitation", analysis["categories"])
        self.assertIn("Public-facing service", analysis["entities"]["vector_mentions"])
        self.assertEqual(analysis["entities"]["actor_mentions"], [])
        self.assertTrue(any(hit["excerpt"] for hit in analysis["evidence"]))
        scene = build_intelligence_scenario(record, analysis, "Healthcare", "Advanced")
        self.assertEqual(scene["source_facts"]["source_text"], record["text"])
        self.assertEqual(scene["fictional_exercise"]["sector"], "Healthcare")
        self.assertIn("fictional", scene["type"])
        self.assertIn("no LLM", scene["generation_method"])
        negative = dict(record, source_metadata={}, text="No evidence of active exploitation has been reported.",
                        title="Vendor advisory")
        self.assertNotIn("Vulnerability Exploitation", analyze_record(negative)["categories"])

    def test_refresh_isolated_failures_and_sqlite_deduplication(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "intel.sqlite3"
            record = parse_kev(KEV)[0]
            persist_records([record], db)
            persist_records([record], db)
            self.assertEqual(len(list_records(db)), 1)
            result = refresh_sources(["ncsc_reports", "cert_eu_advisories"], db, fetch=lambda url: (
                b'<rss><channel><item><title>Phishing alert</title><guid>x1</guid><link>https://example.org/story</link><description>Phishing email observed.</description></item></channel></rss>'
                if "ncsc.gov.uk" in url else (_ for _ in ()).throw(OSError("feed unavailable"))))
            self.assertEqual(result[0]["count"], 1)
            self.assertIn("feed unavailable", result[1]["error"])
            self.assertEqual(len(list_records(db)), 2)
            self.assertEqual(source_status(db)["cert_eu_advisories"]["imported_count"], 0)

    def test_reviewed_annotation_metrics(self):
        record = parse_kev(KEV)[0]
        item = {"record": record, "analysis": analyze_record(record)}
        template = annotation_template([item])
        reader = csv.DictReader(io.StringIO(template))
        row = next(reader)
        for label in LABELS:
            row[label] = "1" if label in item["analysis"]["categories"] else "0"
        output = io.StringIO()
        writer = csv.DictWriter(output, fieldnames=reader.fieldnames)
        writer.writeheader()
        writer.writerow(row)
        result = evaluate_annotations(output.getvalue(), [item])
        self.assertEqual(result["macro_f1_on_supported_labels"], 1)
        self.assertEqual(result["annotated_records"], 1)
        with self.assertRaises(ValueError):
            evaluate_annotations(template, [item])


if __name__ == "__main__":
    unittest.main()
