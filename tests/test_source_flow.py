import unittest
from core.kev_source import parse_catalog
from core.source_scenarios import build_kev_exercise, assess_exposure, add_analyst_mapping

SAMPLE = {
    "catalogVersion": "2026.09", "dateReleased": "2026-09-26T00:00:00.000Z", "count": 1,
    "vulnerabilities": [{
        "cveID": "CVE-2024-12345", "vendorProject": "Example Vendor",
        "product": "Example Product", "vulnerabilityName": "Example flaw",
        "dateAdded": "2026-09-25", "shortDescription": "An example vulnerability.",
        "requiredAction": "Apply the vendor update.", "knownRansomwareCampaignUse": "Unknown",
    }],
}

class SourceFlowTests(unittest.TestCase):
    def test_source_fact_survives_into_exercise_without_attack_claim(self):
        record = parse_catalog(SAMPLE)[0]
        exercise = build_kev_exercise(record, "education")
        self.assertEqual(exercise["source_facts"]["description"], "An example vulnerability.")
        self.assertEqual(exercise["source_facts"]["cve_id"], "CVE-2024-12345")
        self.assertIn("education organization", exercise["hypothetical_context"])
        self.assertIsNone(exercise["attack_mapping"])
        self.assertIn("not a reported incident", exercise["hypothetical_context"])

    def test_malformed_catalog_is_rejected(self):
        with self.assertRaises(ValueError):
            parse_catalog({"dateReleased": "today", "vulnerabilities": [{"cveID": "nonsense"}]})
        with self.assertRaises(ValueError):
            parse_catalog({"dateReleased": "today"})

    def test_exposure_is_analyst_entered_and_kept_separate_from_source(self):
        record = parse_catalog(SAMPLE)[0]
        exposure = assess_exposure("Yes", "Yes", "Internet-facing", "Unpatched")
        worksheet = {"unknowns": "Logs not reviewed", "provenance": "Analyst-entered"}
        exercise = build_kev_exercise(record, "education", exposure, worksheet)
        self.assertEqual(exercise["exposure_assessment"]["status"], "Potential exposure — prioritize verification")
        self.assertEqual(exercise["source_facts"]["description"], record["description"])
        self.assertNotIn("Internet-facing", str(exercise["source_facts"]))
        self.assertEqual(exercise["analyst_worksheet"]["unknowns"], "Logs not reviewed")
        self.assertIsNone(exercise["attack_mapping"])

    def test_mapping_requires_behavior_and_evidence(self):
        exercise = build_kev_exercise(parse_catalog(SAMPLE)[0])
        technique = {"id": "T1190", "name": "Exploit Public-Facing Application", "tactics": ["initial-access"]}
        with self.assertRaises(ValueError):
            add_analyst_mapping(exercise, technique, "possible activity", "")
        self.assertIsNone(exercise["analyst_mapping"])
        add_analyst_mapping(exercise, technique, "Observed exploitation attempt", "log-42")
        self.assertEqual(exercise["analyst_mapping"]["evidence_reference"], "log-42")
        self.assertIsNone(exercise["attack_mapping"])

if __name__ == "__main__":
    unittest.main()
