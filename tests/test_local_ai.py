"""Synthetic test double, not actual LLM inference or evaluation."""
import json
import unittest
from copy import deepcopy
from core.local_ai import (generate, list_models, validate_output, LocalAIError,
                           source_fingerprint, DEFAULT_MODEL, BASE_URL, _request, evidence_passages, evidence_schema)
from core.intelligence_nlp import analyze_record

RECORD={"id":"fixture","title":"Synthetic phishing notice","text":"Phishing email observed in a test exercise. No local telemetry supplied.",
        "source":"Fixture","source_url":"https://example.invalid","source_metadata":{},"cve_ids":[]}
OUTPUT={"summary":"The source mentions phishing email.","summary_evidence_id":"E02",
        "categories":[{"label":"Phishing","evidence_id":"E02"}],
        "unknowns":["Whether local mailboxes received the message."],
        "scenario":{"title":"Fictional triage","brief":"A fictional analyst reviews a public warning.",
                    "decisions":["Review email logs.","Check reporting channels.","Notify responsible staff."],
                    "defensive_actions":["Preserve relevant records.","Confirm local exposure before response."]}}

class Fake:
    def __init__(self,output=OUTPUT):
        self.output=deepcopy(output)
        self.calls=[]
    def __call__(self,path,payload=None,timeout=5):
        self.calls.append((path,payload,timeout))
        if path=="/api/tags":
            return {"models":[{"name":DEFAULT_MODEL,"digest":"fixture-digest","size":2000,"details":{"family":"fixture"}},
                              {"name":"remote:cloud","digest":"fixture-cloud","size":2000},{"name":"other","digest":"x","size":0}]}
        return {"done":True,"model":DEFAULT_MODEL,"message":{"content":json.dumps(self.output)},
                "eval_count":42,"prompt_eval_count":100}

class LocalAITests(unittest.TestCase):
    def test_contract_and_traceability(self):
        fake=Fake()
        result=generate(RECORD,analyze_record(RECORD),DEFAULT_MODEL,"Healthcare","Advanced",fake)
        self.assertEqual(result["inference"]["model_digest"],"fixture-digest")
        self.assertEqual(result["source"]["input_sha256"],source_fingerprint(RECORD))
        self.assertEqual(result["comparison"]["shared_labels"],["Phishing"])
        self.assertEqual(result["llm_output"]["summary_evidence"]["start"],0)
        self.assertEqual(result["llm_output"]["summary_evidence"]["quote"],RECORD["text"])
        self.assertEqual(result["llm_output"]["summary_evidence"]["evidence_id"],"E02")
        self.assertEqual(fake.calls[1][1]["format"]["properties"]["summary_evidence_id"]["enum"],["E01","E02"])
        self.assertEqual(len(result["inference"]["attempts"]),1)
        self.assertEqual(fake.calls[1][0],"/api/chat")
        self.assertFalse(fake.calls[1][1]["stream"])
        self.assertNotIn("tools",fake.calls[1][1])
        self.assertNotIn(RECORD["source_url"],fake.calls[1][1]["messages"][1]["content"])
    def test_bad_reference_rejected(self):
        data=deepcopy(OUTPUT); data["summary_evidence_id"]="E99"
        with self.assertRaisesRegex(LocalAIError,"unknown evidence identifier"):
            validate_output(data,RECORD)
    def test_invalid_category_rejected(self):
        data=deepcopy(OUTPUT); data["categories"][0]["label"]="unsupported"
        with self.assertRaises(LocalAIError): validate_output(data,RECORD)
    def test_duplicate_category_rejected(self):
        data=deepcopy(OUTPUT); data["categories"]*=2
        with self.assertRaises(LocalAIError): validate_output(data,RECORD)
    def test_extra_key_rejected(self):
        data=deepcopy(OUTPUT);data["attack_mapping"]="T1234"
        with self.assertRaises(LocalAIError): validate_output(data,RECORD)
    def test_bad_scenario_rejected(self):
        data=deepcopy(OUTPUT);data["scenario"]["decisions"]=[]
        with self.assertRaises(LocalAIError): validate_output(data,RECORD)
    def test_only_local_models(self):
        self.assertEqual(list(list_models(Fake())),[DEFAULT_MODEL])
        with self.assertRaises(LocalAIError):
            generate(RECORD,analyze_record(RECORD),"remote:cloud","Healthcare","Advanced",Fake())
    def test_unknown_endpoint_refused(self):
        with self.assertRaises(LocalAIError): _request("/api/pull")
        self.assertEqual(BASE_URL,"http://127.0.0.1:11434")
    def test_invalid_transport_result(self):
        fake=Fake()
        def transport(path,payload=None,timeout=5):
            if path=="/api/tags": return fake(path,payload,timeout)
            return {"done":True,"message":{"content":"not json"}}
        with self.assertRaises(LocalAIError):
            generate(RECORD,analyze_record(RECORD),DEFAULT_MODEL,"Healthcare","Advanced",transport)
    def test_truncated_response_refused(self):
        fake=Fake()
        def transport(path,payload=None,timeout=5):
            if path=="/api/tags": return fake(path,payload,timeout)
            return {"done":True,"done_reason":"length","message":{"content":json.dumps(OUTPUT)}}
        with self.assertRaises(LocalAIError):
            generate(RECORD,analyze_record(RECORD),DEFAULT_MODEL,"Healthcare","Advanced",transport)
    def test_all_spans_are_exact_and_bounded(self):
        record=dict(RECORD,title="  Unicode — source  ",text=("  Repeated text with a sentence. "+"x"*570+"\n")*12)
        fields={"title":record["title"][:300],"text":record["text"][:5200]}
        passages=evidence_passages(record)
        for p in passages.values():
            self.assertEqual(fields[p["field"]][p["start"]:p["end"]],p["quote"])
            self.assertLessEqual(len(p["quote"]),320)
            self.assertTrue(p["quote"].strip())
        for field,text in fields.items():
            covered=set()
            for p in passages.values():
                if p["field"]==field:
                    covered.update(range(p["start"],p["end"]))
            self.assertTrue(all(i in covered for i,ch in enumerate(text) if not ch.isspace()))
        self.assertEqual(evidence_schema(passages)["properties"]["summary_evidence_id"]["enum"],list(passages))
    def test_empty_source_rejected(self):
        with self.assertRaises(LocalAIError): evidence_passages(dict(RECORD,title=" ",text=" "))
    def test_legacy_quote_schema_rejected(self):
        data=deepcopy(OUTPUT);data["summary_quote"]=data.pop("summary_evidence_id")
        with self.assertRaises(LocalAIError): validate_output(data,RECORD)
    def test_invalid_category_reference_rejected(self):
        data=deepcopy(OUTPUT);data["categories"][0]["evidence_id"]="E00"
        with self.assertRaises(LocalAIError): validate_output(data,RECORD)
    def test_retry_repair(self):
        fake=Fake()
        n=0
        def transport(path,payload=None,timeout=5):
            nonlocal n
            if path=="/api/tags": return fake(path,payload,timeout)
            n+=1
            response=fake(path,payload,timeout)
            if n==1:
                data=deepcopy(OUTPUT);data["summary_evidence_id"]="E99"
                response["message"]["content"]=json.dumps(data)
            return response
        result=generate(RECORD,analyze_record(RECORD),DEFAULT_MODEL,"Healthcare","Advanced",transport)
        self.assertEqual(n,2)
        self.assertEqual([a["status"] for a in result["inference"]["attempts"]],["rejected","accepted"])
        self.assertEqual(result["inference"]["options"]["seed"],43)
        self.assertIn("repair_instruction",fake.calls[-1][1]["messages"][1]["content"])
    def test_persistent_invalid_result_rejected_after_two_calls(self):
        data=deepcopy(OUTPUT);data["summary_evidence_id"]="E99"
        fake=Fake(data)
        with self.assertRaisesRegex(LocalAIError,"Both model attempts rejected"):
            generate(RECORD,analyze_record(RECORD),DEFAULT_MODEL,"Healthcare","Advanced",fake)
        self.assertEqual([c[0] for c in fake.calls],["/api/tags","/api/chat","/api/chat"])
    def test_transport_failure_not_retried(self):
        fake=Fake()
        calls=[]
        def transport(path,payload=None,timeout=5):
            calls.append(path)
            if path=="/api/tags": return fake(path,payload,timeout)
            raise LocalAIError("offline")
        with self.assertRaisesRegex(LocalAIError,"offline"):
            generate(RECORD,analyze_record(RECORD),DEFAULT_MODEL,"Healthcare","Advanced",transport)
        self.assertEqual(calls,["/api/tags","/api/chat"])
    def test_duplicate_json_keys_rejected(self):
        fake=Fake()
        def transport(path,payload=None,timeout=5):
            if path=="/api/tags": return fake(path,payload,timeout)
            return {"done":True,"message":{"content":'{"summary":"a","summary":"b"}'}}
        with self.assertRaisesRegex(LocalAIError,"Duplicate"):
            generate(RECORD,analyze_record(RECORD),DEFAULT_MODEL,"Healthcare","Advanced",transport)
    def test_user_reported_record_style(self):
        record=dict(RECORD,title="Mitel MiCollab SQL Injection Vulnerability",
            text="Mitel MiCollab contains a SQL injection vulnerability in the Audio, Web and Video Conferencing (AWV) component. "
                 "Required action: Apply mitigations in accordance with vendor instructions. "
                 "Stakeholders are responsible for evaluating each asset's internet exposure.")
        passages=evidence_passages(record)
        reference=next(k for k,p in passages.items() if "Required action" in p["quote"])
        data=deepcopy(OUTPUT)
        data["summary"]="The advisory recommends following vendor instructions."
        data["summary_evidence_id"]=reference
        data["categories"]=[]
        validated=validate_output(data,record)
        e=validated["summary_evidence"]
        self.assertEqual(record["text"][e["start"]:e["end"]],e["quote"])
        self.assertEqual(validated["category_hypotheses"],[])
    def test_invalid_unicode_output(self):
        data=deepcopy(OUTPUT);data["summary"]="Bad " + chr(0xD800)
        with self.assertRaises(LocalAIError): validate_output(data,RECORD)
    def test_fallback_scenario_still_available(self):
        from core.intelligence_scenarios import build_intelligence_scenario
        record=dict(RECORD,published_at="fixture",retrieved_at="fixture",feed_url="https://example.invalid")
        baseline=analyze_record(record)
        data=deepcopy(OUTPUT);data["summary_evidence_id"]="E99"
        with self.assertRaises(LocalAIError):
            generate(record,baseline,DEFAULT_MODEL,"Healthcare","Advanced",Fake(data))
        scenario=build_intelligence_scenario(record,baseline,"Healthcare","Advanced")
        self.assertIn("no LLM",scenario["generation_method"])
        self.assertEqual(scenario["source_facts"]["record_id"],record["id"])
    def test_source_changes_fingerprint(self):
        updated=dict(RECORD,text="Other fixture")
        self.assertNotEqual(source_fingerprint(RECORD),source_fingerprint(updated))

if __name__=="__main__":
    unittest.main()
