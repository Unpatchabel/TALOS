"""Offline UI acceptance smoke: synthetic records, mock Ollama, temp databases."""
import json
import os
from tempfile import TemporaryDirectory
from pathlib import Path
from unittest.mock import patch

def main():
    with TemporaryDirectory() as tmp, patch.dict(os.environ,{"TALOS_DISABLE_BACKGROUND_REFRESH":"1","AOTIS_FEED_DB":str(Path(tmp)/"intel.sqlite3"),"AOTIS_REPORT_DB":str(Path(tmp)/"reports.sqlite3")}):
        from streamlit.testing.v1 import AppTest
        from core.intelligence_feed import persist_records
        from core.local_ai import DEFAULT_MODEL, generate, list_models
        from core.mission_engine import stages
        from core.report_archive import list_reports,load_report
        record={"id":"fixture","source_id":"ncsc_reports","source":"Synthetic fixture","source_url":"https://example.invalid/report","feed_url":"https://example.invalid/feed",
                "title":"Fixture phishing notice","text":"Phishing email reported. No local evidence has been provided.","published_at":"2026-12-01","retrieved_at":"2026-12-02",
                "cve_ids":[],"source_metadata":{}}
        def fake_transport(path,payload=None,timeout=5):
            if path=="/api/tags": return {"models":[{"name":DEFAULT_MODEL,"digest":"fixture","size":123}]}
            output={"summary":"The public source reports phishing email.","summary_evidence_id":"E02","categories":[{"label":"Phishing","evidence_id":"E02"}],
                    "unknowns":["Whether any local mailboxes received the message."],"scenario":{"title":"Fictional training","brief":"A fictional hospital analyst receives a report.",
                    "decisions":["Review mail reporting.","Check approved identity logs.","Contact service owner."],"defensive_actions":["Preserve records.","Escalate conditionally."]}}
            return {"done":True,"model":DEFAULT_MODEL,"message":{"content":json.dumps(output)}}
        def gen(r,b,m,s,d):return generate(r,b,m,s,d,transport=fake_transport)
        def assert_clean(at,label):
            if at.exception:raise RuntimeError(label+": "+"; ".join(e.message for e in at.exception))
            print("PASS:",label,flush=True)
        at=AppTest.from_file(str(Path(__file__).resolve().parent.parent/"app.py"),default_timeout=35)
        at.session_state["page_nav"]="Threat Intelligence"
        at.run();assert_clean(at,"empty Oracle")
        persist_records([record])
        at.run();assert_clean(at,"Oracle with stored record and source controls")
        at.text_input(key="ws_search").set_value("unknown fixture").run();assert_clean(at,"Oracle empty search")
        at.text_input(key="ws_search").set_value("phishing").run();assert_clean(at,"Oracle matching search")
        at.button(key="ws_to_forge").click().run();assert_clean(at,"Oracle → Forge selection handoff")
        assert at.session_state["active_record"]=="fixture"
        import ui.workbench as ui
        with patch.object(ui,"list_models",lambda:list_models(fake_transport)),patch.object(ui,"generate",gen):
            at.button(key="intel_ai_check").click().run();assert_clean(at,"Forge model discovery")
            at.button(key="intel_ai_generate").click().run();assert_clean(at,"Forge mock local AI briefing")
            assert at.session_state["intel_ai_output"]["inference"]["model_digest"]=="fixture"
        at.button(key="ws_launch_mission").click().run();assert_clean(at,"Forge → Arena exercise creation")
        assert not any(w.label=="Reasoning (optional; ungraded)" for w in at.text_area)
        assert not any("09:00 | Case" in str(w.value) for w in at.markdown)
        exercise=at.session_state["intel_exercise"]
        assert exercise["ai_research_output"]["inference"]["model_digest"]=="fixture"
        for i,stage in enumerate(stages(exercise)):
            # Pick 2 supported decisions and one incorrect decision.
            answer=next(c[0] for c in stage["choices"] if c[2]==(i!=1))
            radio=next(r for r in at.radio if r.label=="Choose your response")
            radio.set_value(answer).run()
            at.button(key="ws_mission_submit").click().run();assert_clean(at,"Arena decision "+str(i+1))
            at.button(key="ws_mission_continue").click().run();assert_clean(at,"Arena feedback "+str(i+1))
        attempt=at.session_state["mission_attempt"]
        assert len(attempt["answers"])==3 and sum(a["correct"] for a in attempt["answers"])==2
        at.button(key="intel_save").click().run();assert_clean(at,"completed mission PDF and archive save")
        reports=list_reports();assert len(reports)==1 and load_report(reports[0]["id"])["training_attempt"]["completed_at"]
        at.button(key="nav_Reports").click().run();assert_clean(at,"archive retrieval and exports")
        at.button(key="nav_Research Lab").click().run();assert_clean(at,"research controls separate")
        at.button(key="v23_freeze").click().run();assert_clean(at,"frozen study downloads")
        for name in ["IOC Investigation","ATT&CK Explorer","Tabletop Simulator"]:
            at.button(key="nav_"+name).click().run();assert_clean(at,name)
        at.button(key="nav_ATT&CK Explorer").click().run()
        at.text_input(key="attack_query").set_value("T1566")
        at.button(key="attack_search_button").click().run()
        assert_clean(at,"Codex citation-free technique description")
        assert any("Phishing" in str(w.value) for w in at.markdown)
        assert not any("(Citation:" in str(w.value) for w in at.markdown)
        at.button(key="nav_IOC Investigation").click().run()
        indicator=next(w for w in at.text_input if w.label=="Public IP, domain, URL or file hash")
        indicator.set_value("https://chat.deepseek.com/")
        from core.domain_investigation import fetch_dns
        with patch("core.domain_investigation.fetch_dns",lambda host:fetch_dns(host,lambda url:{"Status":0})), \
             patch("core.domain_investigation.fetch_domain_registration",side_effect=ValueError("fixture offline")), \
             patch("core.domain_assessment.fetch_dns_controls",side_effect=ValueError("fixture offline")), \
             patch("core.domain_assessment.fetch_http_assessment",side_effect=ValueError("fixture offline")):
            at.button(key="ip_lookup").click().run()
            assert_clean(at,"URL routes to domain host and preserves partial evidence")
            assert at.session_state["page_nav"]=="Domain Investigation"
            assert at.session_state["domain_case"]["indicator"]["value"]=="chat.deepseek.com"
        at.button(key="nav_IOC Investigation").click().run()
        next(w for w in at.text_input if w.label=="Public IP, domain, URL or file hash").set_value("a"*64)
        at.button(key="ip_lookup").click().run();assert_clean(at,"hash lookup with no stored match")
        assert at.session_state["hash_result"]["matches"]==[]
        with patch("core.incident_refresh.incident_snapshot",lambda:([],"Test fixture")):
            at.button(key="nav_Dashboard").click().run();assert_clean(at,"Citadel with globe and actual local sample")
        # Verify rules-only handoff and model failure recovery path.
        at.button(key="ws_home_"+record["id"]).click().run();assert_clean(at,"Citadel → Forge handoff")
        from core.local_ai import LocalAIError
        with patch.object(ui,"list_models",lambda:list_models(fake_transport)),patch.object(ui,"generate",side_effect=LocalAIError("fixture offline")):
            at.button(key="intel_ai_check").click().run()
            at.button(key="intel_ai_generate").click().run();assert_clean(at,"AI failure preserves rules briefing")
            at.button(key="ws_launch_mission").click().run();assert_clean(at,"rules-only Arena after AI failure")
            assert "ai_research_output" not in at.session_state["intel_exercise"]
        at.button(key="ws_restart_mission").click().run();assert_clean(at,"mission restart")
        assert at.session_state["mission_attempt"]["answers"]==[]
    print("UI smoke used synthetic source, fake local AI and temporary databases; no live model or network results.")
if __name__=="__main__":main()
