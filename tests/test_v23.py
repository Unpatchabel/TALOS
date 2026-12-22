import csv, io, json, tempfile, unittest
from copy import deepcopy
from pathlib import Path
from core.intelligence_feed import parse_github, fetch_feed, SOURCE_ORGS, PUBLIC_FEEDS, persist_records,list_records
from core.intelligence_nlp import analyze_record,TAXONOMY
from core.local_ai import evidence_passages,source_fingerprint,generate,DEFAULT_MODEL,LocalAIError
from core.hybrid_intelligence import hybrid_review,related_records
from core.intelligence_scenarios import build_v23_scenario
from core.report_archive import save_report,load_report,list_reports,pdf_report
from core.research_eval import freeze_corpus,gold_template,run_benchmark,evaluate_benchmark,evaluate_survey
from test_local_ai import Fake,OUTPUT

def record(i=1, text="Mitel-style fixture vulnerability allows an authenticated attacker with administrative privileges to execute arbitrary operating system commands. Apply vendor mitigations.",source="cisa_kev"):
    return {"id":f"rec-{i}","source_id":source,"source":"Synthetic test fixture","source_url":"https://example.invalid/advisory",
            "feed_url":"https://example.invalid/feed","title":"Fixture advisory "+str(i),"text":text,"published_at":"2026-12-01",
            "retrieved_at":"2026-12-02","cve_ids":[f"CVE-2099-{1000+i}"],"source_metadata":{"known_exploited":source=="cisa_kev"}}


def review(r,out=None):
    return hybrid_review(r,analyze_record(r),evidence_passages(r).values(),out)


class V23Tests(unittest.TestCase):
    def test_v22_failure_rejected(self):
        r=record(); p=evidence_passages(r)["E02"]
        result=review(r,{"category_hypotheses":[{"label":"Supply Chain","evidence":p}]})
        self.assertNotIn("Supply Chain",result["categories"])
        self.assertIn("Vulnerability Exploitation",result["categories"])
        self.assertEqual(result["ai_judgments"][0]["status"],"unaccepted AI hypothesis")
        self.assertTrue(result["structured_fields"]["prerequisites"])
        self.assertTrue(result["structured_fields"]["potential_impact"])
        self.assertEqual(result["attack_candidates"],[])
    def test_hybrid_alternative_phrase(self):
        r=record(text="A fraudulent login page was reported.",source="ncsc_reports")
        result=review(r,{"category_hypotheses":[{"label":"Phishing","evidence":evidence_passages(r)["E02"]}]})
        self.assertNotIn("Phishing",analyze_record(r)["categories"])
        self.assertIn("Phishing",result["categories"])
    def test_negation_and_zero_day_boundary(self):
        r=record(text="No evidence of phishing. A recently disclosed vulnerability was reported.",source="ncsc_reports")
        labels=analyze_record(r)["categories"]
        self.assertNotIn("Phishing",labels)
        self.assertNotIn("Zero-Day Exploit",labels)
        self.assertIn("Zero-Day Exploit",analyze_record(dict(r,text="A zero-day exploit was reported."))["categories"])
    def test_mapping_requires_behavior_or_identifier(self):
        r=record(text="A phishing email was reported.",source="ncsc_reports")
        m=review(r)["attack_candidates"]
        self.assertTrue(any(x["id"]=="T1566" for x in m))
        self.assertTrue(all(x["evidence"]["quote"] in r["text"] for x in m))
        self.assertFalse(review(dict(r,text="No evidence of phishing email."))["attack_candidates"])
        self.assertFalse(review(dict(r,text="See T9999."))["attack_candidates"])
    def test_changed_metadata_changes_fingerprint(self):
        r=record(); other=dict(r,source_metadata={})
        self.assertNotEqual(source_fingerprint(r),source_fingerprint(other))
    def test_distinct_feed_organizations(self):
        self.assertEqual(len({SOURCE_ORGS[k] for k in PUBLIC_FEEDS}),8)
    def test_github_parser_withdrawal_and_stable_id(self):
        fixture={"ghsa_id":"GHSA-abcd-1234-efgh","summary":"Example vulnerability","description":"Public disclosure.","published_at":"2026-12-02"}
        a=parse_github([fixture],"https://api.github.com/advisories")[0]
        b=parse_github([dict(fixture,cve_id="CVE-2099-1234")],"https://api.github.com/advisories")[0]
        self.assertEqual(a["id"],b["id"])
        self.assertEqual(b["cve_ids"],["CVE-2099-1234"])
        self.assertFalse(parse_github([dict(fixture,withdrawn_at="2026-12-01")],"https://api.github.com/advisories"))
    def test_canada_feed_query(self):
        raw=b'<rss><channel><item><title>Fixture</title><description>Fixture warning</description><link>https://example.org/fixture</link></item></channel></rss>'
        def fetch(url):
            self.assertIn("feed=alerts_advisories&lang=en",url); return raw
        result,_=fetch_feed("canada_alerts",fetch)
        self.assertEqual(result[0]["source_id"],"canada_alerts")
    def test_related_is_not_confirmation(self):
        r=record(); other=dict(record(2,source="nvd_cve"),cve_ids=r["cve_ids"])
        related=related_records(r,[{"record":other}])
        self.assertEqual(related[0]["shared_cves"],r["cve_ids"])
        self.assertIn("not independent confirmation",related[0]["status"])
    def test_all_scenario_contexts_pdf_archive(self):
        from core.intelligence_scenarios import SECTORS, DEPTHS
        r=record(); base=analyze_record(r)
        for sector in SECTORS:
            for depth in DEPTHS:
                x=build_v23_scenario(r,base,sector,depth)
                f=x["fictional_exercise"]
                self.assertNotIn("fictional",f["organization"].lower())
                self.assertEqual(len(f["injects"]),3)
                self.assertEqual(f["sector"],sector)
                self.assertEqual(len(f["decision_prompts"]),3)
                self.assertEqual(x["source_facts"]["source_text"],r["text"])
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"reports.sqlite3"; report=build_v23_scenario(r,base,"Healthcare","Advanced")
            key=save_report(report,path)
            self.assertEqual(save_report(report,path),key)
            self.assertEqual(len(list_reports(path)),1)
            self.assertEqual(load_report(key,path),report)
            self.assertTrue(pdf_report(report).startswith(b"%PDF"))
    def test_model_entity_verification(self):
        r=record(text="Phishing email observed in a test exercise. No local telemetry supplied.",source="ncsc_reports")
        data=deepcopy(OUTPUT)
        data["entity_mentions"]=[{"kind":"vector","mention":"Phishing email","evidence_id":"E02"},
                                 {"kind":"actor","mention":"Unmentioned actor","evidence_id":"E02"}]
        ai=generate(r,analyze_record(r),DEFAULT_MODEL,"Healthcare","Advanced",Fake(data))
        self.assertEqual(len(ai["hybrid"]["structured_fields"]["model_exact_mentions"]),1)
        self.assertEqual(ai["llm_output"]["model_entity_mentions"][1]["status"],"unsupported mention")
    def test_ai_supplement_and_pdf(self):
        r=record(text="Phishing email observed in a test exercise. No local telemetry supplied.",source="ncsc_reports")
        ai=generate(r,analyze_record(r),DEFAULT_MODEL,"Healthcare","Advanced",Fake())
        exercise=build_v23_scenario(r,analyze_record(r),"Healthcare","Advanced",ai)
        self.assertEqual(exercise["ai_research_output"],ai)
        exercise["include_reviewed_ai_supplement"]=True
        self.assertTrue(pdf_report(exercise).startswith(b"%PDF"))
        with self.assertRaises(ValueError):
            build_v23_scenario(r,analyze_record(r),"Finance","Advanced",ai)
    def test_reanalysis_legacy_store(self):
        r=record()
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"intel.sqlite3"
            persist_records([r],path)
            import sqlite3
            from contextlib import closing
            with closing(sqlite3.connect(path)) as db,db:
                db.execute("UPDATE records SET analysis='{}'")
            self.assertIn("rules v4",list_records(path)[0]["analysis"]["method"])
    def test_frozen_study_compare_and_failure_coverage(self):
        corpus=freeze_corpus([{"record":record(i,text=f"Phishing email reported in notice {i}.",source="ncsc_reports")} for i in range(1,5)])
        def fake_generator(r,b,m,s,d):
            if r["id"]=="rec-2":raise LocalAIError("fixture offline")
            return generate(r,b,m,s,d,Fake())
        benchmark=run_benchmark(corpus,generator=fake_generator)
        reader=csv.DictReader(io.StringIO(gold_template(corpus))); rows=list(reader)
        # Synthetic labels only; not a real study or performance claim.
        for row in rows:
            for lab in TAXONOMY: row[lab]="1" if lab=="Phishing" else "0"
            row["actor_mentions"]="[]"
        def encode(rows):
            f=io.StringIO();w=csv.DictWriter(f,fieldnames=reader.fieldnames);w.writeheader();w.writerows(rows);return f.getvalue()
        result=evaluate_benchmark(corpus,benchmark,encode(rows))
        self.assertEqual(result["annotated_records"],3)
        self.assertAlmostEqual(result["llm_structural_coverage"],2/3)
        self.assertEqual(result["methods"]["hybrid"]["micro"]["recall"],1)
        self.assertEqual(result["entity_extraction"]["actor_mentions"]["assessed_records"],3)
        with self.assertRaises(ValueError): evaluate_benchmark(corpus,benchmark,encode(rows[:-1]))
        rows[1]["record_sha256"]="bad"
        with self.assertRaises(ValueError): evaluate_benchmark(corpus,benchmark,encode(rows))
    def test_equal_cve_dedup_and_tamper(self):
        r=record(); corpus=freeze_corpus([{"record":r},{"record":dict(record(2),cve_ids=r["cve_ids"])}])
        self.assertEqual(len(corpus["records"]),1)
        bad=deepcopy(corpus);bad["records"][0]["record"]["text"]="changed"
        with self.assertRaises(ValueError):gold_template(bad)
    def test_survey_distinguishes_participants(self):
        data="response_id,report_id,role,realism_1_to_5,relevance_1_to_5,coherence_1_to_5,utility_1_to_5\na,x,practitioner,4,4,4,5\nb,x,student,5,5,5,5\nc,x,practitioner,2,3,2,3\n"
        result=evaluate_survey(data)
        self.assertEqual(result["practitioners"]["realistic_or_highly_realistic_fraction"],.5)
        self.assertEqual(result["students"]["respondents"],1)
        with self.assertRaises(ValueError):evaluate_survey(data+"a,x,practitioner,4,4,4,5\n")

if __name__=="__main__": unittest.main()
