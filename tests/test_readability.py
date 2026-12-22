import unittest
from core.presentation_text import source_brief, clean_attack_description, clean_timeline
from core.v4 import simulation

SAMBA = ("Serial Number: AV26-1295 Date: December 22, 2026 As of December 22, 2026, "
         "Samba is affected by a vulnerability in the following product: Samba Prior to 4.25.4 "
         "Prior to 4.24.11 Prior to 4.23.15 Prior to 4.22 The Cyber Centre encourages "
         "users and administrators to review the provided web links and apply any necessary updates "
         "as they become available")

class ReadabilityTests(unittest.TestCase):
    def test_flat_advisory(self):
        record={"title":"Samba security advisory", "text":SAMBA}
        lines=source_brief(record)
        self.assertEqual(len(lines),3)
        self.assertIn("Samba",lines[0])
        for version in ("4.25.4","4.24.11","4.23.15","4.22"):
            self.assertIn("Prior to "+version,lines[1])
        self.assertNotIn("Serial Number", " ".join(lines))
        self.assertEqual(record["text"],SAMBA)
    def test_generic_long_advisory(self):
        text="A vulnerability " + "details "*100
        self.assertEqual(source_brief({"title":"Advisory","text":text})[0],"Advisory.")
    def test_multiple_product_versions_not_conflated(self):
        text=SAMBA.replace("following product:","following products:")
        self.assertNotIn("Affected versions", " ".join(source_brief({"text":text})))
    def test_attack_description(self):
        phrase="A [technique](https://attack.mitre.org/techniques/T1566/).(Citation: Example) Another sentence."
        self.assertEqual(clean_attack_description(phrase),"A technique. Another sentence.")
    def test_legacy_case_stamp(self):
        self.assertEqual(clean_timeline("09:00 | Case 480c4d | Verify inventory."),"Verify inventory.")
        events=simulation({"critical_services":"billing","classification":"Phishing"},{"id":"480c4d"},"mail logs","owner","continuity")
        self.assertEqual(len(events),3)
        self.assertTrue(all("Case 480c4d" not in s for s in events))
