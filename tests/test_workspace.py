import unittest
from copy import deepcopy
from core.intelligence_nlp import analyze_record
from core.local_ai import evidence_passages, generate, DEFAULT_MODEL
from core.hybrid_intelligence import hybrid_review
from core.intelligence_scenarios import build_v23_scenario
from core.mission_engine import stages,assessment,new_attempt,submit_decision
from core.report_archive import pdf_report
from core.research_eval import freeze_corpus
from test_v23 import record
from test_local_ai import Fake,OUTPUT

class WorkbenchTests(unittest.TestCase):
    def review(self,text):
        r=record(text=text,source="canada_alerts")
        b=analyze_record(r)
        return r,b,hybrid_review(r,b,evidence_passages(r).values())
    def test_confirmed_wild_exploitation_and_updates(self):
        r,b,h=self.review("Vulnerabilities affecting Example software are being exploited in the wild. Administrators should apply the necessary updates.")
        self.assertIn("Vulnerability Exploitation",b["categories"])
        self.assertTrue(h["structured_fields"]["mitigation"])
        self.assertIn("affirmative exploitation",h["structured_fields"]["exploitation_status"])
        self.assertEqual(h["attack_candidates"],[])
    def test_uncertain_exploitation_not_promoted(self):
        for text in ["A flaw could be exploited in the wild.","A flaw has not been exploited in the wild.",
                     "Whether the issue is exploited in the wild remains unknown.","No evidence of confirmed exploitation was reported.",
                     "A vulnerability could allow code execution."]:
            with self.subTest(text=text):
                _,b,h=self.review(text)
                self.assertNotIn("Vulnerability Exploitation",b["categories"])
                self.assertNotIn("Vulnerability Exploitation",h["categories"])
    def test_hybrid_false_negative_regression(self):
        r,b,h=self.review("Vendor advisory states the vulnerability is exploited in the wild.")
        p=evidence_passages(r)["E02"]
        result=hybrid_review(r,b,evidence_passages(r).values(),{"category_hypotheses":[{"label":"Vulnerability Exploitation","evidence":p}]})
        self.assertIn("Vulnerability Exploitation",result["categories"])
        self.assertEqual(result["ai_judgments"][0]["status"],"retained evidence signal")
    def test_kev_metadata_not_claimed_as_cited_passage(self):
        r=record(text="Successful exploitation could allow arbitrary code execution.")
        p=evidence_passages(r)["E02"]
        result=hybrid_review(r,analyze_record(r),evidence_passages(r).values(),{"category_hypotheses":[{"label":"Vulnerability Exploitation","evidence":p}]})
        self.assertIn("Vulnerability Exploitation",result["categories"])
        self.assertEqual(result["ai_judgments"][0]["status"],"unaccepted AI hypothesis")
    def test_case_insensitive_entity_restores_source(self):
        r=record(text="Phishing email observed in a test exercise. No local telemetry supplied.",source="ncsc_reports")
        data=deepcopy(OUTPUT)
        data["entity_mentions"]=[{"kind":"vector","mention":"PHISHING email","evidence_id":"E02"}]
        result=generate(r,analyze_record(r),DEFAULT_MODEL,"Healthcare","Advanced",Fake(data))
        m=result["hybrid"]["structured_fields"]["model_exact_mentions"][0]
        self.assertEqual(m["mention"],"Phishing email")
        self.assertEqual(m["model_mention"],"PHISHING email")
    def test_mission_decisions_and_scoring(self):
        r=record()
        e=build_v23_scenario(r,analyze_record(r),"Healthcare","Advanced")
        state=new_attempt(e)
        for i,stage in enumerate(stages(e)):
            chosen=next(c[0] for c in stage["choices"] if c[2]==(i!=1))
            state=submit_decision(e,state,chosen,"Example rationale")
        result=assessment(e,state)
        self.assertEqual(result["correct"],2)
        self.assertTrue(result["complete"])
        self.assertEqual(len(state["answers"]),3)
        self.assertTrue(state["completed_at"])
        e["training_attempt"]=state
        self.assertTrue(pdf_report(e).startswith(b"%PDF"))
        with self.assertRaises(ValueError):submit_decision(e,state,"verify")
    def test_mismatch_and_invalid_decision(self):
        r=record();e=build_v23_scenario(r,analyze_record(r))
        state=new_attempt(e)
        with self.assertRaises(ValueError):submit_decision(e,state,"invalid")
        changed=deepcopy(e);changed["generated_at"]="changed"
        with self.assertRaises(ValueError):submit_decision(changed,state,"verify")
    def test_development_cases_excluded(self):
        r=record();r["cve_ids"]=["CVE-2026-146857"]
        second=record(2)
        result=freeze_corpus([{"record":r},{"record":second}])
        self.assertEqual(result["excluded_development_records"],1)
        self.assertEqual(len(result["records"]),1)

if __name__=="__main__":unittest.main()
