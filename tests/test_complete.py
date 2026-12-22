import unittest,json,tempfile
from pathlib import Path
from datetime import date
from unittest.mock import patch
from core.v4 import matches
from core.intelligence_nlp import analyze_record
from core.intelligence_feed import refresh_sources
from core.hybrid_intelligence import hybrid_review
from core.research_eval import evaluate_survey,freeze_corpus
from core.local_ai import evidence_passages

class Complete(unittest.TestCase):
    def setUp(self):
        self.r=dict(id="example",title="Research overview",text="How to assess vulnerabilities across industries",source_id="ncsc_reports",source_metadata={},cve_ids=[],published_at="2026-10-01")
    def test_general(self):
        self.assertFalse(analyze_record(self.r)["categories"])
    def test_advisory(self):
        self.r["text"]="Research identified a vulnerability fixed in version 2."
        self.assertIn("Vulnerability Disclosure",analyze_record(self.r)["categories"])
    def test_hold(self):
        self.r["text"]="Unconfirmed reports of exploitation in the wild."
        b=analyze_record(self.r)
        b["categories"]=["Vulnerability Exploitation"]
        self.assertTrue(hybrid_review(self.r,b,evidence_passages(self.r).values())["held_for_review"])
    def test_filter(self):
        self.r["text"]="Hospital phishing email"
        item=dict(record=self.r,analysis=analyze_record(self.r))
        self.assertTrue(matches(item,date(2026,10,1),None,["Healthcare"],["Phishing"],"Unconfirmed"))
        self.assertFalse(matches(item,None,date(2026,9,30),[],[],"All"))
    def test_pilot(self):
        self.r["id"]=json.loads(Path("core/pilot_exclusions.json").read_text())["ids"][0]
        self.assertFalse(freeze_corpus([dict(record=self.r)])["records"])
    def test_retry(self):
        with tempfile.TemporaryDirectory() as d,patch("time.sleep"),patch("core.intelligence_feed.fetch_feed",side_effect=[TimeoutError(),([],None)]) as fetch:
            out=refresh_sources(["ncsc_reports"],Path(d)/"x.db")
            self.assertEqual(fetch.call_count,2)
            self.assertIn("retry",out[0]["warning"])
    def test_ratings(self):
        from core.research_eval import survey_template
        raw=survey_template([])+"a,r,student,5,4,4,5,4,3,ok\n"
        self.assertEqual(evaluate_survey(raw)["students"]["mean_per_respondent"]["usability_1_to_5"],3)
