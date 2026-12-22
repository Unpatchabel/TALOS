"""TALOS analyst workbench. Streamlit presentation only, existing core owns data."""
from collections import Counter
from copy import deepcopy
from html import escape
from datetime import date
import json
import math
import streamlit as st
import pandas as pd
import altair as alt
from core.intelligence_feed import FEEDS, PUBLIC_FEEDS, SOURCE_ORGS, list_records, refresh_sources, source_status, lookup_record
from core.local_ai import DEFAULT_MODEL, LocalAIError, list_models, generate, evidence_passages, source_fingerprint
from core.hybrid_intelligence import hybrid_review, related_records
from core.intelligence_scenarios import SECTORS, DEPTHS, build_v23_scenario
from core.report_archive import save_report, list_reports, load_report, pdf_report
from core.intelligence_eval import annotation_template, evaluate_annotations
from core.research_eval import freeze_corpus, gold_template, evaluate_benchmark, survey_template, evaluate_survey
from core.mission_engine import mission_id, stages, new_attempt, submit_decision, assessment


from core.v4 import matches
from core.presentation_text import display_text, simulation_text, sentence_evidence, technical_context, report_for_export, source_brief, clean_timeline
from core.source_scenarios import assess_exposure, add_analyst_mapping
from core.incident_refresh import incident_snapshot
from core.hybrid_intelligence import attack_index

def jump_to_codex(tid):
    st.session_state.codex_jump=tid
    go("ATT&CK Explorer")

def go(page):
    st.session_state.page_nav=page


def select_record(key, page=None):
    st.session_state.active_record=key
    if page: go(page)


def heading(name, title, subtitle):
    st.markdown(f'<header class="ws-header"><div class="ws-name">{escape(name)}</div><h1>{escape(title)}</h1><p>{escape(subtitle)}</p></header>',unsafe_allow_html=True)


def text_block(text, cls="ws-copy"):
    st.markdown(f'<div class="{cls}">{escape(str(text))}</div>',unsafe_allow_html=True)


def chips(values):
    if not values:
        values=["Unclassified"]
    st.markdown('<div class="ws-chips">'+''.join(f'<span>{escape(str(v))}</span>' for v in values)+'</div>',unsafe_allow_html=True)


def stat(label,value,sub=""):
    st.markdown(f'<div class="ws-stat"><small>{escape(label)}</small><strong>{escape(str(value))}</strong><p>{escape(sub)}</p></div>',unsafe_allow_html=True)


def group(key):
    """A shared visual surface; native child controls retain their behavior."""
    return st.container(key="join_"+key)


def row(key):
    """A section or record inside a shared surface."""
    return st.container(key="row_"+key)


def stats_strip(entries):
    parts=[]
    for label,value,sub in entries:
        parts.append(f'<div class="ws-stat"><small>{escape(str(label))}</small><strong>{escape(str(value))}</strong><p>{escape(sub)}</p></div>')
    st.markdown(f'<div class="ws-stats-strip" style="--stat-count:{len(parts)}">'+''.join(parts)+'</div>',unsafe_allow_html=True)


def fact_grid(entries):
    parts=[]
    for label,value,note in entries:
        parts.append('<div class="ws-fact"><small>'+escape(label)+'</small><div>'+escape(str(value))+'</div>'+('<p>'+escape(note)+'</p>' if note else '')+'</div>')
    st.markdown('<div class="ws-facts-grid">'+''.join(parts)+'</div>',unsafe_allow_html=True)


def snapshot():
    items=list_records(limit=1000)
    statuses=source_status()
    orgs={SOURCE_ORGS[k] for k,v in statuses.items() if k in SOURCE_ORGS and v.get("last_success") and v["stored_count"]>0}
    return items,statuses,orgs


def active_item(items):
    return next((i for i in items if i["record"]["id"]==st.session_state.get("active_record")),None)


def filter_items(items, query="", source="All sources", category="All categories"):
    q=query.casefold().strip()
    return [i for i in items if (source=="All sources" or i["record"]["source_id"]==source)
            and (category=="All categories" or category==i["analysis"]["primary_category"] or category in i["analysis"]["categories"])
            and (not q or q in (" ".join([i["record"]["title"],i["record"]["text"],*i["record"].get("cve_ids",[])])).casefold())]


def render_source_controls(statuses,orgs):
    with st.expander(f"Manage feeds · {len(orgs)} successful organizations",expanded=False):
        st.caption("Stored records remain available even when a refresh fails.")
        from pathlib import Path
        from core.intelligence_feed import DB_PATH
        from datetime import datetime,timezone
        try:
            schedule=json.loads(Path(DB_PATH).with_suffix(".schedule.json").read_text(encoding="utf8"))
            due=schedule.get("next_run")
            if due and datetime.fromisoformat(due)>datetime.now(timezone.utc):
                st.caption(f"Last scheduled refresh • {schedule['source']} • due {due[:16]} UTC if terminal remains open")
            else:st.caption("Scheduled collection is not running.")
        except (OSError,ValueError,TypeError,KeyError,AttributeError):
            st.caption("Incident feeds refresh in the background. Other public feeds can be refreshed here.")
        source=st.selectbox("Refresh source",["All public endpoints",*FEEDS],format_func=lambda k:FEEDS[k]["name"] if k in FEEDS else k,key="ws_feed")
        if st.button("Refresh selected feeds",key="ws_refresh",type="primary"):
            with st.spinner("Fetching public intelligence. Each endpoint has a bounded timeout."):
                st.session_state.ws_refresh_result=refresh_sources(None if source=="All public endpoints" else [source])
            st.rerun()
        results=st.session_state.get("ws_refresh_result",[])
        if results:
            st.caption("Last refresh: "+str(sum(x["count"] for x in results))+" records processed (existing records may be updated).")
            for r in results:
                if r["error"]: st.warning(r["name"]+": "+r["error"])
                elif r.get("warning"): st.caption(r["name"]+": "+r["warning"])
        rows=[]
        for k,spec in FEEDS.items():
            v=statuses.get(k,{})
            latest=("Failed" if v.get("error") else ("Succeeded" if v.get("attempted_at") else "Not refreshed"))
            rows.append({"Source":spec["name"],"Latest attempt":latest,"Stored":v.get("stored_count",0),"Last success":v.get("last_success") or "—","Detail":v.get("error") or v.get("warning") or ""})
        st.dataframe(pd.DataFrame(rows),hide_index=True,use_container_width=True)
        st.caption("Bounded recent samples; not a comprehensive threat feed. OTX requires an optional API key.")


def render_citadel(globe_events,globe_status,globe_html,components):
    items,statuses,orgs=snapshot()
    # Wide artwork hero keeps the guardian visible, with text in the dark half.
    with group("hero"):
        st.markdown('<div class="ws-citadel"><div class="ws-hero-copy"><div class="ws-name">THE CITADEL</div><h1 class="ws-brand">TALOS<span>.</span></h1><h2>Intelligence command centre</h2><p>Collect public intelligence, investigate evidence and train your defensive decisions.</p></div></div>',unsafe_allow_html=True)
        r1,r2,r3=st.columns([1,1,1])
        r1.button("Browse threats  →",type="primary",key="ws_citadel_browse",on_click=go,args=("Threat Intelligence",),use_container_width=True)
        resume=active_item(items) is not None
        r2.button("Resume investigation" if resume else "Select a threat",key="ws_citadel_forge",on_click=go,args=("Intelligence Pipeline" if resume else "Threat Intelligence",),use_container_width=True)
        if st.session_state.get("intel_exercise"):
            r3.button("Resume training mission",key="ws_citadel_mission",on_click=go,args=("Mission Simulator",),use_container_width=True)
        else:
            r3.button("Explore the Arena",key="ws_citadel_arena",on_click=go,args=("Mission Simulator",),use_container_width=True)
    stats_strip([
        ("Local records",f"{len(items):,}","Loaded sample · up to 1,000"),
        ("Source organizations",len(orgs),"Successful recorded imports"),
        ("Exploitation signals",sum("Vulnerability Exploitation" in i["analysis"]["categories"] for i in items),"Source assertions · verify locally"),
        ("Saved exercises",len(list_reports()),"Local archive · up to 500"),
    ])
    a,b=st.columns([1.12,1],gap="medium")
    with a:
        with group("citadel_briefing"):
            st.markdown("### Intelligence briefing")
            if not items:
                st.info("No public records yet. Open the Oracle to refresh feeds.")
            else:
                # Prioritize affirmative exploitation signals, then recent local records.
                # No calibrated priority/risk score.
                featured=sorted(items,key=lambda i:"Vulnerability Exploitation" not in i["analysis"]["categories"])[:4]
                for i in featured:
                    r=i["record"]
                    with row("citadel_"+r["id"]):
                        st.caption(r["source"]+"  ·  "+(r["published_at"] or "date unavailable")[:10])
                        text_block(r["title"],"ws-card-title")
                        chips(i["analysis"]["categories"])
                        st.button("Investigate  →",key="ws_home_"+r["id"],on_click=select_record,args=(r["id"],"Intelligence Pipeline"),use_container_width=False)
    with b:
        with group("citadel_visuals"):
            st.markdown("### Public disclosure map")
            @st.fragment(run_every="30s")
            def disclosure_map():
                events,status=incident_snapshot()
                components.html(globe_html(events,status),height=340,scrolling=False)
                st.caption("Latest reported disclosures. Country-level locations only; not a live attack map.")
                if events:
                    with st.expander("Investigate a mapped disclosure"):
                        event=st.selectbox("Public incident",events,format_func=lambda e:e["country"]+" — "+e["title"]+" · "+e["reported"],key="globe_incident")
                        if st.button("Investigate in the Forge  →",key="globe_to_forge"):
                            select_record(event["record_id"],"Intelligence Pipeline")
                            st.rerun()
            disclosure_map()
            counts=Counter(l for i in items for l in i["analysis"]["categories"])
            st.markdown("**Threat signals in stored sample**")
            if counts:
                chart=pd.DataFrame([{"Category":k,"Records":v} for k,v in counts.most_common(7)])
                bars=(alt.Chart(chart).mark_bar(color="#C5A169",cornerRadiusEnd=3)
                      .encode(x=alt.X("Records:Q",title=None,axis=alt.Axis(tickMinStep=1)),
                              y=alt.Y("Category:N",title=None,sort="-x",axis=alt.Axis(labelAngle=0,labelLimit=200)),
                              tooltip=[alt.Tooltip("Category:N"),alt.Tooltip("Records:Q",format=",")])
                      .properties(height=alt.Step(29)))
                st.altair_chart(bars,use_container_width=True)
            else:st.caption("No categories detected.")
            st.caption("Multi-label counts, not incident rates.")
            st.button("Open Research Lab",key="ws_home_research",on_click=go,args=("Research Lab",),use_container_width=False)
    with st.expander("Publication trends and source coverage"):
        st.caption("Stored sample by publication day. Missing dates excluded. Counts measure reporting volume, not attacks.")
        frame=pd.DataFrame([dict(Day=(x["record"].get("published_at") or "")[:10],Source=x["record"]["source"]) for x in items])
        if not frame.empty:
            frame["Day"]=pd.to_datetime(frame["Day"],errors="coerce")
            dated=frame.dropna()
            if not dated.empty:
                st.altair_chart(alt.Chart(dated).mark_bar().encode(x="Day:T",y="count():Q",color="Source:N",tooltip=["Day:T","Source:N","count():Q"]),use_container_width=True)
            st.dataframe(frame["Source"].value_counts().rename("Records"))
    render_source_controls(statuses,orgs)


def render_oracle():
    items,statuses,orgs=snapshot()
    heading("THE ORACLE","Threat intelligence","Search the local intelligence collection. Select a record to review the source and investigate.")
    stats_strip([
        ("Stored sample",len(items),"Records loaded · up to 1,000"),
        ("Source organizations",len(orgs),"Previously successful imports"),
        ("Latest failed feeds",sum(bool(v.get("error")) for v in statuses.values()),"Separate from retained records"),
    ])
    render_source_controls(statuses,orgs)
    if not items:
        st.info("No records are stored yet. Expand Manage feeds and refresh a public source.")
        return
    with group("oracle_filters"):
        query=st.text_input("Search titles, CVEs or source text",key="ws_search",placeholder="e.g. phishing, Mitel, CVE…")
        a,b=st.columns(2)
        source=a.selectbox("Source",["All sources",*FEEDS],format_func=lambda k:FEEDS[k]["name"] if k in FEEDS else k,key="ws_source")
        labels=sorted({l for i in items for l in i["analysis"]["categories"]})
        category=b.selectbox("Threat signal",["All categories","Unclassified",*labels],key="ws_category")
        with st.expander("Dates, sectors and evidence"):
            d,e=st.columns(2)
            start=d.date_input("Published from",value=None)
            end=e.date_input("Published through",value=None)
            sectors=st.multiselect("Sector mentions",sorted({s for x in items for s in x["analysis"]["entities"]["sector_mentions"]}|{"Unspecified"}))
            many=st.multiselect("Also match any of these signals",["Unclassified",*labels])
            status=st.selectbox("Exploitation evidence",["All","KEV assertion","Text signal","Unconfirmed"])
            st.caption("Sector mentions do not establish targeting. Date filters exclude undated items.")
        if start and end and start>end:
            st.warning("Choose a start date before or equal to the end date.")
            return
        found=[x for x in filter_items(items,query,source,category) if matches(x,start,end,sectors,many,status)]
        st.caption(f"{len(found)} matching records")
    if not found:
        st.info("No matching records. Change the search or source filter.")
        return
    active=active_item(found)
    if active is None:
        active=found[0]
        st.session_state.active_record=active["record"]["id"]
    page_size=5
    max_page=max(1, math.ceil(len(found)/page_size))
    sig=(query,source,category,start,end,sectors,many,status)
    if st.session_state.get("ws_filter_sig")!=sig:
        # Keep a selected record from a dashboard handoff visible where possible.
        st.session_state.ws_page=next((idx//page_size+1 for idx,i in enumerate(found) if i["record"]["id"]==active["record"]["id"]),1)
        st.session_state.ws_filter_sig=sig
    if st.session_state.get("ws_page",1)>max_page: st.session_state.ws_page=1
    left,right=st.columns([1,1.42],gap="medium")
    with left:
        with group("oracle_results"):
            if max_page>1:
                page=st.number_input("Results page",min_value=1,max_value=max_page,value=1,step=1,key="ws_page")
            else:page=1
            for i in found[(int(page)-1)*page_size:int(page)*page_size]:
                r=i["record"]; selected=r["id"]==st.session_state.active_record
                with row("oracle_"+r["id"]):
                    st.caption(r["source"]+" · "+(r.get("published_at") or "Unknown date")[:10])
                    text_block(r["title"],"ws-card-title")
                    chips([i["analysis"]["primary_category"]])
                    st.button("Selected" if selected else "Review record",key="ws_record_"+r["id"],type="primary" if selected else "secondary",use_container_width=False,
                              on_click=select_record,args=(r["id"],))
    with right:
        with group("oracle_detail"):
            r=active["record"]; an=active["analysis"]
            st.caption("SELECTED PUBLIC RECORD")
            text_block(r["title"],"ws-selected-title")
            st.caption(r["source"]+" · Published "+(r.get("published_at") or "not supplied")[:10])
            chips(an["categories"])
            if r.get("cve_ids"): chips(r["cve_ids"][:8])
            x,y=st.columns([1.2,1])
            x.button("Investigate in the Forge  →",key="ws_to_forge",type="primary",on_click=select_record,args=(r["id"],"Intelligence Pipeline"),use_container_width=True)
            y.link_button("Original source ↗",r["source_url"],use_container_width=True)
            st.markdown("**Source overview**")
            overview=[line for line in sentence_evidence(r["text"],40) if len(line)<=650]
            for line in list(dict.fromkeys(overview))[:2]:text_block(line)
            if not overview:st.caption("Read the full advisory below for the source details.")
            with st.expander("Full public source and provenance"):
                text_block(r["text"])
                st.caption("Retrieved "+r["retrieved_at"])
            with st.expander("Matched classification evidence"):
                for label,terms in grouped_matches(an).items():text_block(label+": "+", ".join(terms))
            related=related_records(r,items)
            if related:
                st.markdown("**Related public records**")
                st.caption("Shared CVE identifiers; not independent confirmation.")
                for ref in related[:3]:
                    with row("related_"+ref["record_id"]):
                        text_block(ref["title"],"ws-card-title")
                        st.caption(ref["source"])
                        st.button("Investigate related record",key="ws_related_"+ref["record_id"],on_click=select_record,args=(ref["record_id"],"Intelligence Pipeline"),use_container_width=False)


def grouped_matches(analysis):
    grouped={}
    for hit in analysis.get("evidence",[]):
        label=hit["label"]
        match=str(hit.get("match") or hit.get("kind") or "Source evidence").strip()
        if match and match not in grouped.setdefault(label,[]):grouped[label].append(match)
    return grouped

def field_values(fields,name):
    return technical_context(fields,name)


def render_evidence(record,analysis,review,related,ai):
    fields=review["structured_fields"]
    st.markdown("### Intelligence briefing")
    chips(review["categories"])
    status=fields.get("exploitation_status","")
    readable={
        "source metadata asserts known exploitation":"Listed as known exploited",
        "source text contains an affirmative exploitation signal; review context":"Source reports exploitation; check context",
        "not established in extracted source evidence":"No confirmed exploitation in extracted evidence",
        "Conflicting text • manual review required":"Conflicting source claims; review required",
    }.get(status,status)
    st.markdown("**What the source reports**")
    brief=source_brief(record)
    for line in brief:
        text_block("• "+line)
    entries=[("Exploitation status",readable,"Local compromise has not been established")]
    for label,name in [("Potential impact","potential_impact"),("Access required","prerequisites"),("Source recommendation","mitigation"),("Version mentions — verify with vendor","version_mentions")]:
        if name=="version_mentions" and any(line.startswith("Affected versions:") for line in brief):continue
        if name=="mitigation" and any(line.startswith("Recommended action:") for line in brief):continue
        value=field_values(fields,name)
        if value:entries.append((label,value,""))
    fact_grid(entries)
    product=fields.get("product_metadata",{})
    if product.get("vendor") or product.get("product"):
        st.markdown("**Affected product**")
        text_block(" ".join(str(product[k]) for k in ("vendor","product") if product.get(k)))
    if record.get("cve_ids"):
        with st.expander(f"Public vulnerability identifiers ({len(record['cve_ids'])})",expanded=len(record["cve_ids"])<=3):
            chips(record["cve_ids"])
    st.markdown("**Recommended analyst actions**")
    text_block("Confirm that the source applies to your environment. Check relevant assets and versions, consult vendor guidance, and gather evidence before escalating.")
    if review.get("held_for_review"):
        with st.expander("Classification signals held for analyst review"):
            for label,reason in review["held_for_review"].items():st.write(f"{label}: {reason}")
    if ai:
        st.markdown("**Local AI interpretation**")
        st.caption("AI suggestions are checked against the source. An accepted label is not a confirmed incident.")
        for j in review["ai_judgments"]:
            text_block(j["label"]+" — "+("supported by evidence checks" if j["status"]=="retained evidence signal" else "not accepted as an additional AI finding"))
        if not review["ai_judgments"]:st.caption("The model proposed no additional labels.")
    with st.expander("Source and classification evidence"):
        st.link_button("Open original source",record["source_url"])
        st.caption("Retrieved "+record["retrieved_at"])
        st.text_area("Original source text",record["text"],height=220,disabled=True,key="source_evidence_"+record["id"])
        st.markdown("**Evidence behind the labels**")
        for label,terms in grouped_matches(analysis).items():
            st.caption(label)
            text_block(", ".join(terms))
        st.caption("The intelligence data download retains exact excerpts and structured evidence.")
        if ai:
            st.markdown("**AI review details**")
            for j in review["ai_judgments"]:
                st.write(j["label"]+": "+j["reason"])
                st.text(j["evidence"]["quote"])
            inf=ai["inference"]
            st.caption(f"Model: {inf['model']} · {inf['seconds']:.1f} seconds · {inf['prompt_version']}")
            st.download_button("Download full AI research data",json.dumps(ai,indent=2),file_name="talos-ai-"+record["id"]+".json",mime="application/json",key="ws_ai_download")
        st.download_button("Download intelligence data",json.dumps(dict(source=record,review=review),indent=2),file_name="intelligence-"+record["id"]+".json",mime="application/json")
    with st.expander("ATT&CK references and related reports"):
        if not review["attack_candidates"]:st.caption("No technique supported by the available evidence.")
        for m in review["attack_candidates"]:
            st.link_button(m["id"]+" · "+m["name"],m["url"])
            st.button("Open "+m["id"]+" in Codex",key="codex_"+m["id"],on_click=jump_to_codex,args=(m["id"],))
            text_block(m.get("review_guide","Review against authorized logs."))
        for r in related:
            text_block(r["title"],"ws-card-title")
            st.link_button("Read related source ↗",r["source_url"])
        if related:st.caption("Shared vulnerability identifiers connect records; they do not prove an incident.")

def render_asset_worksheet(record):
    """Unique asset-exposure workflow from the former duplicated CISA Lab."""
    if record["source_id"]!="cisa_kev":return
    rid=record["id"]; key="asset_"+rid
    with st.expander("Asset exposure worksheet"):
        st.caption("Record what is known about an asset. The CISA listing does not prove exposure or compromise.")
        with st.form(key):
            a,b=st.columns(2)
            product=a.selectbox("Product present?",["Unknown","Yes","No"])
            affected=a.selectbox("Affected version verified?",["Unknown","Yes","No"])
            exposure=b.selectbox("Network exposure",["Unknown","Internet-facing","Internal only","Offline"])
            patch=b.selectbox("Patch status",["Unknown","Unpatched","Patched","Mitigation applied"])
            unknown=st.text_area("Unknowns and evidence to collect")
            observed=st.text_area("Analyst observations")
            tid=st.text_input("Optional ATT&CK technique ID").strip().upper()
            behavior=st.text_area("Observed behavior supporting technique")
            reference=st.text_input("Evidence reference")
            if st.form_submit_button("Save worksheet"):
                payload={"record_id":rid,"assessment":assess_exposure(product,affected,exposure,patch),"unknowns":unknown,"observations":observed,"analyst_mapping":None}
                if tid or behavior or reference:
                    technique=attack_index().get(tid)
                    if not technique or not behavior.strip() or not reference.strip():
                        st.error("An existing technique, observed behavior and evidence reference are required together.")
                        payload=None
                    else:add_analyst_mapping(payload,technique,behavior,reference)
                if payload:st.session_state[key]=payload
        if key in st.session_state:
            ws=st.session_state[key]
            st.write(ws["assessment"]["status"])
            st.download_button("Export exposure worksheet",json.dumps(ws,indent=2),file_name="talos-exposure-"+rid+".json",mime="application/json")


def make_mission(record,analysis,sector,depth,result,related):
    exercise=build_v23_scenario(record,analysis,sector,depth,result,related)
    worksheet=st.session_state.get("asset_"+record["id"])
    if worksheet:exercise["asset_worksheet"]=deepcopy(worksheet)
    st.session_state.intel_exercise=exercise
    st.session_state.mission_attempt=new_attempt(exercise)
    st.session_state.mission_feedback=False
    st.session_state.mission_nonce=0
    go("Mission Simulator")


def render_forge():
    items,_,_=snapshot()
    heading("THE FORGE","Intelligence analysis","Build an evidence-backed briefing, test a local AI interpretation, and launch a defensive exercise.")
    selected=active_item(items)
    if selected is None and st.session_state.get("active_record"):
        selected=lookup_record(st.session_state["active_record"])
    if selected is None:
        st.info("Choose a public record in the Oracle to start investigating.")
        st.button("Browse intelligence  →",type="primary",key="ws_forge_browse",on_click=go,args=("Threat Intelligence",))
        return
    r,an=selected["record"],selected["analysis"]
    left,right=st.columns([1.6,1],gap="medium")
    with right:
        with group("forge_controls"):
            with row("forge_record"):
                st.caption("ACTIVE PUBLIC RECORD")
                text_block(r["title"],"ws-selected-title")
                st.caption(r["source"]+" · "+(r["published_at"] or "Unknown date")[:10])
                st.button("Change record",key="ws_change_record",on_click=go,args=("Threat Intelligence",),use_container_width=True)
                st.link_button("Original source ↗",r["source_url"],use_container_width=True)
            with row("forge_context"):
                st.markdown("**Exercise context**")
                prefs=st.session_state.get("ws_prefs",{"sector":"Healthcare","depth":"Advanced"})
                sector=st.selectbox("Organization sector",SECTORS,index=SECTORS.index(prefs["sector"]),key="ws_sector")
                depth=st.selectbox("Learning depth",DEPTHS,index=DEPTHS.index(prefs["depth"]),key="ws_depth")
                st.session_state.ws_prefs={"sector":sector,"depth":depth}
                st.caption("Select the training setting.")
            with row("forge_ai"):
                st.markdown("**Local AI**")
                if st.button("Check Ollama",key="intel_ai_check",use_container_width=True):
                    try:
                        st.session_state.intel_ai_models=list_models()
                        st.session_state.pop("intel_ai_connection_error",None)
                    except LocalAIError as e:
                        st.session_state.intel_ai_models={}
                        st.session_state.intel_ai_connection_error=str(e)
                if st.session_state.get("intel_ai_connection_error"):st.warning(st.session_state.intel_ai_connection_error)
                models=list(st.session_state.get("intel_ai_models",{}))
                model=None
                if models:
                    model=st.selectbox("Installed model",models,index=models.index(DEFAULT_MODEL) if DEFAULT_MODEL in models else 0,key="intel_ai_model")
                    if st.button("Run AI analysis  →",key="intel_ai_generate",type="primary",use_container_width=True):
                        st.session_state.pop("intel_ai_output",None)
                        st.session_state.pop("intel_ai_error",None)
                        with st.spinner("Analyzing selected public evidence locally…"):
                            try:
                                st.session_state.intel_ai_output=generate(r,an,model,sector,depth)
                            except LocalAIError as e:
                                st.session_state.intel_ai_error={"fingerprint":source_fingerprint(r),"message":str(e),"model":model,"sector":sector,"depth":depth}
                else:st.caption("Optional. Start Ollama and check for installed models. The rules briefing works offline.")
                error=st.session_state.get("intel_ai_error")
                if error and error["fingerprint"]==source_fingerprint(r) and error.get("model")==model and error.get("sector")==sector and error.get("depth")==depth:
                    st.warning(error["message"]+" — rules briefing remains available.")
            ai=st.session_state.get("intel_ai_output")
            if not (ai and ai["source"]["input_sha256"]==source_fingerprint(r) and ai["exercise_context"]=={"sector":sector,"depth":depth} and (model is None or ai["inference"]["model"]==model)):
                ai=None
            review=ai["hybrid"] if ai else hybrid_review(r,an,evidence_passages(r).values())
            related=related_records(r,items)
            if ai:
                stat("Model result",f"{ai['inference']['seconds']:.1f}s",ai["inference"]["model"]+" · structural success, review required")
            st.button("Launch exercise  →",type="primary",key="ws_launch_mission",use_container_width=True,
                      on_click=make_mission,args=(r,an,sector,depth,ai,related))
    with left:
        with group("forge_briefing"):
            st.caption("SOURCE ANALYSIS · AI + RULES" if ai else "SOURCE ANALYSIS · RULES")
            render_evidence(r,an,review,related,ai)
            render_asset_worksheet(r)


def export_controls(exercise,attempt=None):
    payload=deepcopy(exercise)
    if attempt and assessment(exercise,attempt)["complete"]:payload["training_attempt"]=deepcopy(attempt)
    if st.button("Save to Archive",key="intel_save",type="primary",use_container_width=True):
        rid=save_report(payload)
        st.session_state.ws_last_saved=rid
        st.success("Saved report "+rid)
    c,d=st.columns(2)
    tag=payload["source_facts"]["record_id"]
    c.download_button("Export PDF",pdf_report(payload),file_name=f"training-{tag}.pdf",mime="application/pdf",key="intel_pdf",use_container_width=True)
    d.download_button("Export JSON",json.dumps(report_for_export(payload),indent=2),file_name=f"training-{tag}.json",mime="application/json",key="intel_download",use_container_width=True)


def render_arena():
    heading("THE ARENA","Mission simulator","Practise responding to a simulated incident and review your decisions.")
    exercise=st.session_state.get("intel_exercise")
    if not exercise:
        st.info("Launch a sourced exercise from the Forge or open Tabletop Exercise.")
        a,b=st.columns(2)
        a.button("Open the Forge",key="ws_arena_forge",on_click=go,args=("Intelligence Pipeline",),type="primary",use_container_width=True)
        b.button("Tabletop Exercise",key="ws_arena_history",on_click=go,args=("Tabletop Simulator",),use_container_width=True)
        return
    f=exercise["fictional_exercise"]
    attempt=st.session_state.get("mission_attempt")
    if not attempt or attempt.get("mission_id")!=mission_id(exercise):
        attempt=new_attempt(exercise);st.session_state.mission_attempt=attempt;st.session_state.mission_feedback=False
    score=assessment(exercise,attempt)
    left,right=st.columns([1.55,1],gap="medium")
    with right:
        with group("arena_context"):
            with row("arena_org"):
                st.caption("TRAINING SIMULATION")
                text_block(display_text(f["organization"]),"ws-selected-title");chips([f["sector"],f["depth"],f["classification"]])
                st.caption("Critical services")
                text_block(f["critical_services"])
                st.markdown("**Public source**");text_block(exercise["source_facts"]["title"]);st.link_button("Original source ↗",exercise["source_facts"]["source_url"])
                with st.expander("Source facts and intelligence signals"):
                    text_block(exercise["source_facts"]["source_text"])
                    chips(exercise["hybrid_review"]["categories"])
            with row("arena_status"):
                st.markdown("**Mission status**")
                st.progress(score["answered"]/score["total"],text=f"{score['answered']} of {score['total']} decisions recorded")
                st.caption("Training progress only.")
                if st.button("Restart this exercise",key="ws_restart_mission",use_container_width=True):
                    st.session_state.mission_attempt=new_attempt(exercise)
                    st.session_state.mission_feedback=False
                    st.session_state.mission_nonce=st.session_state.get("mission_nonce",0)+1
                    st.rerun()
                st.button("New intelligence exercise",key="ws_new_mission",on_click=go,args=("Intelligence Pipeline",),use_container_width=True)
                st.button("Tabletop Exercise",key="ws_case_library",on_click=go,args=("Tabletop Simulator",),use_container_width=True)
            with st.expander("Instructor worksheet and export"):
                st.caption("Instructor notes explain the expected reasoning.")
                for note in f["instructor_notes"]:text_block(note)
                if exercise.get("ai_research_output"):
                    draft=exercise["ai_research_output"]["llm_output"]["fictional_scenario"]
                    st.markdown("**AI narrative draft — unreviewed**")
                    text_block(simulation_text(draft["brief"]))
                    for x in draft["decisions"]+draft["defensive_actions"]:text_block(simulation_text(x))
                    exercise["include_reviewed_ai_supplement"]=st.checkbox("Include the reviewed AI supplement in the report.",value=bool(exercise.get("include_reviewed_ai_supplement")),key="ws_review_ai_"+mission_id(exercise))
                if not score["complete"]:export_controls(exercise)
    with left:
        with group("arena_decision"):
            all_stages=stages(exercise)
            st.markdown('<div class="ws-stepper">'+''.join(f'<div class="{"done" if i<score["answered"] else "active" if i==score["answered"] else ""}">{escape(stage["name"])}</div>' for i,stage in enumerate(all_stages))+'</div>',unsafe_allow_html=True)
            if st.session_state.get("mission_feedback") and attempt["answers"]:
                answer=attempt["answers"][-1]
                st.subheader(answer["stage"]+" — decision review")
                st.success(answer["feedback"]) if answer["correct"] else st.warning(answer["feedback"])
                text_block("Your decision: "+answer["choice"])
                if st.button("View debrief  →" if score["complete"] else "Continue  →",key="ws_mission_continue",type="primary",use_container_width=True):
                    st.session_state.mission_feedback=False;st.rerun()
            elif score["complete"]:
                st.subheader("Mission debrief")
                stat("Decision rubric",f"{score['correct']} / {score['total']}","Correct choices · not a model accuracy score")
                for answer in attempt["answers"]:
                    with row("debrief_"+answer["stage"]):
                        text_block(answer["stage"]+" · "+("Supported choice" if answer["correct"] else "Review needed"),"ws-card-title")
                        text_block(answer["choice"]);st.caption(answer["feedback"])
                st.caption(score["rubric"])
                export_controls(exercise,attempt)
            else:
                i=score["answered"]; stage=all_stages[i]
                st.caption(f"DECISION {i+1} OF {score['total']} · SCENARIO UPDATE")
                text_block(simulation_text(stage["inject"]),"ws-inject")
                timeline=exercise["fictional_exercise"].get("simulated_timeline",[])
                if i<len(timeline):
                    st.caption("SIMULATED EVIDENCE")
                    text_block(clean_timeline(timeline[i]))
                st.subheader(stage["question"])
                ids=[a[0] for a in stage["choices"]]; labels={a[0]:a[1] for a in stage["choices"]}
                key=mission_id(exercise)+"_"+str(st.session_state.get("mission_nonce",0))+"_"+str(i)
                choice=st.radio("Choose your response",ids,index=None,format_func=lambda v:labels[v],key="ws_choice_"+key)
                if st.button("Submit decision  →",key="ws_mission_submit",type="primary",disabled=choice is None,use_container_width=True):
                    st.session_state.mission_attempt=submit_decision(exercise,attempt,choice)
                    st.session_state.mission_feedback=True
                    st.rerun()


def render_archive():
    reports=list_reports()
    heading("THE ARCHIVE","Saved reports","Retrieve intelligence worksheets and completed training decisions from the local archive.")
    if not reports:
        st.info("No saved reports. Launch an exercise in the Arena and save it.")
        return
    with group("archive_filters"):
        a,b,c=st.columns([1.4,1,1])
        q=a.text_input("Search title",key="ws_archive_search").casefold()
        sector=b.selectbox("Sector",["All",*sorted({r["sector"] for r in reports})],key="ws_archive_sector")
        category=c.selectbox("Category",["All",*sorted({r["category"] for r in reports})],key="ws_archive_category")
        with st.expander("Date range"):
            d,e=st.columns(2)
            start=d.date_input("Saved on or after",value=date(2000,1,1),key="ws_archive_start")
            end=e.date_input("Saved on or before",value=date.today(),key="ws_archive_end")
    found=[r for r in reports if (sector=="All" or r["sector"]==sector) and (category=="All" or r["category"]==category) and q in r["title"].casefold() and start.isoformat()<=r["created"][:10]<=end.isoformat()]
    if not found:
        st.info("No reports match your filters.");return
    with group("archive_detail"):
        st.caption(f"{len(found)} matching reports")
        rid=st.selectbox("Open report",[r["id"] for r in found],format_func=lambda k:next(r["created"][:10]+" · "+display_text(r["title"]) for r in found if r["id"]==k),key="ws_report")
        x=load_report(rid);f=x["fictional_exercise"]
        text_block(display_text(f["title"]),"ws-selected-title");chips([f["sector"],f["depth"],f["classification"]])
        st.caption(x["source_facts"]["source"]+" · "+x["source_facts"]["published_at"])
        if x.get("training_attempt"):
            a=assessment(x,x["training_attempt"]);st.caption(f"Completed decision rubric: {a['correct']} / {a['total']}")
        for p in f["scene"]:text_block(simulation_text(p))
        a,b,c=st.columns(3)
        a.download_button("Export PDF",pdf_report(x),file_name=f"talos-{rid}.pdf",mime="application/pdf",key="ws_archive_pdf",use_container_width=True)
        b.download_button("Export JSON",json.dumps(report_for_export(x),indent=2),file_name=f"talos-{rid}.json",mime="application/json",key="ws_archive_json",use_container_width=True)
        c.link_button("Original source ↗",x["source_facts"]["source_url"],use_container_width=True)
        with st.expander("Report details"):
            st.markdown("**Public source**")
            st.write(x["source_facts"]["title"])
            st.markdown("**Analysis**")
            chips(x["hybrid_review"]["categories"])
            if x.get("asset_worksheet"):st.write(x["asset_worksheet"]["assessment"]["status"])
            if x.get("training_attempt"):
                st.markdown("**Decisions and feedback**")
                for answer in x["training_attempt"]["answers"]:
                    st.markdown("**"+answer["stage"]+"**")
                    text_block(answer["choice"])
                    st.caption(answer["feedback"])
            st.markdown("**Suggested defensive actions**")
            for action in f["defensive_actions"]:text_block(display_text(action))
            st.caption("PDF contains the concise report. JSON retains the detailed evidence and research data.")
        st.caption("Saved snapshots preserve the original analysis version. They are not rewritten when extraction rules change.")


def render_research():
    heading("RESEARCH LAB","Evaluation","Freeze a study, label independently, compare methods, and collect actual scenario ratings.")
    stored=list_records(limit=1000); reports=list_reports()
    tab1,tab2,tab3=st.tabs(["Classification study","Quick rules diagnostic","Training realism"])
    with tab1:
        with group("research_freeze"):
            st.markdown("### Freeze a research corpus")
            if not stored:st.info("Collect intelligence in the Oracle before preparing a study.")
            else:
                st.caption("Source rotation excludes pilot cases. Label before reviewing predictions. Check positive examples per category before drawing conclusions.")
                n=st.number_input("Maximum study records",min_value=5,max_value=250,value=20,step=5,key="v23_study_size")
                if st.button("Freeze study corpus",key="v23_freeze",type="primary"):st.session_state.v23_corpus=freeze_corpus(stored,int(n))
                corpus=st.session_state.get("v23_corpus")
                if corpus:
                    if not corpus["records"]:st.warning("No eligible records in this sample.")
                    else:
                        st.caption(f"{len(corpus['records'])} frozen records after exclusions and deduplication")
                        a,b=st.columns(2)
                        a.download_button("Corpus JSON",json.dumps(corpus,indent=2),file_name="study-v23-corpus.json",mime="application/json",key="v23_corpus_dl",use_container_width=True)
                        b.download_button("Gold annotation CSV",gold_template(corpus),file_name="study-v23-gold.csv",mime="text/csv",key="v23_gold_dl",use_container_width=True)
                        st.caption("Save the corpus file under reports/ and run the benchmark from the project root. Complete human labels before reviewing predictions.")
                        st.caption("Use the benchmark instructions in the user guide to generate predictions.")
        with group("research_evaluate"):
            st.markdown("### Evaluate frozen results")
            cfile=st.file_uploader("Frozen corpus JSON",type=["json"],key="v23_eval_corpus")
            pfile=st.file_uploader("Benchmark predictions JSON",type=["json"],key="v23_eval_predictions")
            gfile=st.file_uploader("Reference annotations CSV",type=["csv"],key="v23_eval_gold")
            split=st.selectbox("Evaluation split",["test","development"],key="v23_eval_split")
            if cfile and pfile and gfile:
                try:
                    m=evaluate_benchmark(json.loads(cfile.getvalue()),json.loads(pfile.getvalue()),gfile.getvalue(),split)
                    st.caption(f"{m['annotated_records']} annotated {split} records · model structural coverage: {m['llm_structural_coverage']}")
                    cols=st.columns(len(m["methods"]))
                    for col,(k,v) in zip(cols,m["methods"].items()):
                        with col:stat(k+" macro F1",f"{v['macro_f1_supported']:.3f}" if v["macro_f1_supported"] is not None else "N/A")
                    if "label_support" in m:
                        st.caption(f"{sum(v>0 for v in m['label_support'].values())} of {len(m['label_support'])} categories have positive reference examples. Verify annotation provenance.")
                        st.dataframe(pd.DataFrame([dict(Method=k,**v["micro"],exact_match=v["exact_match"]) for k,v in m["methods"].items()]),hide_index=True)
                        if m["errors"]:
                            with st.expander("Review missed and extra labels"): st.dataframe(pd.DataFrame(m["errors"]),hide_index=True)
                    with st.expander("Detailed metrics"):st.caption("Detailed per-class and entity metrics are available in the evaluation JSON export.")
                    st.download_button("Export evaluation JSON",json.dumps(m,indent=2),file_name="v23-evaluation.json",mime="application/json")
                except (ValueError,UnicodeError) as e:st.warning(str(e))
    with tab2:
        with group("research_diagnostic"):
            st.caption("Diagnostic only, not a controlled held-out evaluation. Label each record manually using 0 or 1.")
            if stored:
                st.download_button("Annotation template",annotation_template(stored),file_name="talos-annotation-template.csv",mime="text/csv",key="intel_annotations_download")
                annotated=st.file_uploader("Completed annotation CSV",type="csv",key="intel_annotations_upload")
                if annotated:
                    try:
                        result=evaluate_annotations(annotated.getvalue(),stored)
                        stat("Macro F1 (supported labels)",f"{result['macro_f1_on_supported_labels']:.3f}" if result["macro_f1_on_supported_labels"] is not None else "N/A")
                        st.caption(result["note"]);st.dataframe(pd.DataFrame(result["per_label"]).T)
                    except ValueError as e:st.warning(str(e))
            else:st.info("Collect records first.")
    with tab3:
        with group("research_realism"):
            st.caption("Voluntary anonymous ratings; 4 or 5 = realistic/highly realistic. Obtain university approval if required.")
            if reports:st.download_button("Survey template",survey_template([r["id"] for r in reports]),file_name="talos-realism-survey.csv",mime="text/csv")
            ratings=st.file_uploader("Actual reviewer ratings",type=["csv"],key="realism_survey")
            if ratings:
                try:
                    result=evaluate_survey(ratings.getvalue()); value=result["practitioners"]["realistic_or_highly_realistic_fraction"]
                    stat("Practitioner realism",f"{value:.1%}" if value is not None else "N/A")
                    st.caption("View the full summary in the downloadable report.");st.download_button("Export survey summary",json.dumps(result,indent=2),file_name="talos-survey-summary.json",mime="application/json")
                except ValueError as e:st.warning(str(e))
