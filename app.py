from html import escape
import json
import time
from urllib.parse import quote
from datetime import date, timedelta, datetime, timezone
from pathlib import Path
import streamlit as st
import streamlit.components.v1 as components
from ui.workbench import render_citadel, render_oracle, render_forge, render_arena, render_archive, render_research

from core.kev_source import fetch_catalog
from core.source_scenarios import build_kev_exercise, assess_exposure, add_analyst_mapping
from core.incident_refresh import start_refresh, incident_snapshot
from core.indicator_router import classify_indicator, hash_mentions
from core.intelligence_feed import list_records
from core.presentation_text import display_text, simulation_text, clean_attack_description
from core.globe import globe_html
from core.scan_progress import scan_progress_html
from core.ip_investigation import (
    VERDICTS, create_case, fetch_registration, list_cases, load_case, save_case, update_case,
)
from core.abuse_enrichment import fetch_abuse_report
from core.domain_investigation import (
    create_domain_case, fetch_dns, fetch_domain_registration,
    list_domain_cases, load_domain_case, normalize_domain, save_domain_case,
)
from core.domain_assessment import fetch_dns_controls, fetch_http_assessment

from core.attack_search import (
    search_by_id,
    search_by_keyword,
    get_attack_id,
    get_tactics,
    get_technique_count,
)

from core.scenario_engine import (
    MODES,
    LEVELS,
    create_exercise,
    grade_exercise,
)

# ----------------------------------------------------------
# PAGE CONFIG
# ----------------------------------------------------------

st.set_page_config(
    page_title="TALOS",
    page_icon="assets/logo.png",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ----------------------------------------------------------
# SANCTUM THEME — local static wallpaper, no external requests
# ----------------------------------------------------------

ASSET_ROOT = Path(__file__).resolve().parent / "assets"

if (ASSET_ROOT.parent / "static" / "sanctum.png").is_file():
    # Streamlit's static serving is enabled in .streamlit/config.toml.
    # Relative URL also respects deployments under a base path.
    st.markdown('<style>:root{--talos-wallpaper:url("app/static/sanctum.png");}</style>',
                unsafe_allow_html=True)
for name in ("styles.css", "workspace.css"):
    css = ASSET_ROOT / name
    if css.is_file():
        st.markdown("<style>"+css.read_text(encoding="utf-8")+"</style>",unsafe_allow_html=True)

# ----------------------------------------------------------
# SIDEBAR
# ----------------------------------------------------------


def go_to_page(target):
    # Streamlit runs button callbacks before rebuilding the sidebar.
    st.session_state.page_nav = target


def module_header(number, name, title, description, metric_label, metric_value, metric_note):
    """Shared page header for the Sanctum-themed modules."""
    st.markdown(
        f'<div class="module-eyebrow">{escape(number)} / {escape(name)}</div>'
        f'<div class="module-hero"><div><span class="module-kicker">TALOS</span>'
        f'<h1>{escape(title)}</h1><p>{escape(description)}</p></div>'
        f'<div class="module-hero-stat"><span>{escape(metric_label)}</span>'
        f'<strong>{escape(str(metric_value))}</strong><small>{escape(metric_note)}</small></div></div>',
        unsafe_allow_html=True,
    )


st.sidebar.markdown('<div class="ws-nav-brand">TALOS<span>.</span><small>Intelligence workspace</small></div>',unsafe_allow_html=True)
if "page_nav" not in st.session_state:
    st.session_state.page_nav = "Dashboard"

# Stable internal route IDs preserve older page callbacks.
primary_nav = [
    ("Dashboard","Citadel · Command"),
    ("Threat Intelligence","Oracle · Intelligence"),
    ("Intelligence Pipeline","Forge · Analysis"),
    ("Mission Simulator","Arena · Simulation"),
    ("ATT&CK Explorer","Codex · ATT&CK"),
    ("Reports","Archive · Reports"),
    ("Research Lab","Research Lab"),
]
for target,label in primary_nav:
    st.sidebar.button(label,key="nav_"+target,type="primary" if st.session_state.page_nav==target else "secondary",
                      use_container_width=True,on_click=go_to_page,args=(target,))
with st.sidebar.expander("Investigation tools & case library",expanded=st.session_state.page_nav in ("IOC Investigation","Domain Investigation","Tabletop Simulator","OSINT Scenario Lab")):
    for target,label in [("IOC Investigation","Indicator investigation"),
                         ("Tabletop Simulator","Tabletop Exercise")]:
        st.button(label,key="nav_"+target,type="primary" if st.session_state.page_nav==target else "secondary",
                  use_container_width=True,on_click=go_to_page,args=(target,))
st.sidebar.caption("Local workspace · V23 Sanctum")
page = st.session_state.page_nav
start_refresh()

# ----------------------------------------------------------
# DASHBOARD
# ----------------------------------------------------------

if page == "Dashboard":

    globe_events,globe_status=incident_snapshot()
    render_citadel(globe_events,globe_status,globe_html,components)

# ----------------------------------------------------------
# ANALYST WORKBENCH
# ----------------------------------------------------------
elif page == "Threat Intelligence":
    render_oracle()
elif page == "Intelligence Pipeline":
    render_forge()
elif page == "Mission Simulator":
    render_arena()
elif page == "Research Lab":
    render_research()
elif page == "Reports":
    render_archive()

# ----------------------------------------------------------
# IOC INVESTIGATION
# ----------------------------------------------------------

elif page == "IOC Investigation":
    module_header(
        "00", "THE INVESTIGATION", "Investigate an indicator",
        "Enter an IP address, domain, website URL or file hash to review available evidence.",
        "WORKFLOW", "INDICATOR → CASE", "Public source lookup · analyst decision",
    )
    st.markdown(
        '<div class="module-note">IP checks use public registration; domain and URL checks assess the host. '
        'File hashes are searched in stored intelligence. A match is not proof of compromise.</div>',
        unsafe_allow_html=True,
    )
    st.markdown('<div class="module-section"><span>01 / INTAKE</span><h2>Start with an indicator</h2></div>', unsafe_allow_html=True)
    with st.form("ip_intake"):
        ip_input = st.text_input("Public IP, domain, URL or file hash", placeholder="8.8.8.8 or https://example.org/")
        lookup = st.form_submit_button("INVESTIGATE  →", key="ip_lookup")
    pending_ip=st.session_state.pop("pending_ip",None)
    if lookup or pending_ip:
        st.session_state.ip_case = None
        st.session_state.pop("hash_result",None)
        try:
            kind,target=classify_indicator(pending_ip or ip_input)
            if kind=="domain":
                st.session_state.pending_domain=target
                go_to_page("Domain Investigation")
                st.rerun()
            elif kind=="hash":
                st.session_state.hash_result={"hash":target,"matches":hash_mentions(target,list_records(limit=1000))}
            else:
                with st.spinner("Checking public IP registration"):
                    st.session_state.ip_case = create_case(fetch_registration(target))
        except (ValueError, OSError, RuntimeError, json.JSONDecodeError) as exc:
            st.error(f"Lookup failed: {exc}")
    hash_result=st.session_state.get("hash_result")
    if hash_result:
        st.markdown("### File hash intelligence")
        st.text(hash_result["hash"])
        st.caption("Exact hash lookup in the latest 1,000 stored public records, not an external file reputation scan.")
        if not hash_result["matches"]:
            st.info("No matching stored record. This does not establish that the file is safe.")
        for item in hash_result["matches"][:20]:
            r=item["record"]
            st.write(r["title"])
            st.link_button("Public source ↗",r["source_url"])
            if st.button("Investigate in the Forge",key="hash_to_forge_"+r["id"]):
                st.session_state.active_record=r["id"]
                go_to_page("Intelligence Pipeline")
                st.rerun()

    saved = list_cases()
    if saved:
        with st.expander(f"Saved local cases ({len(saved)} most recent)"):
            choice = st.selectbox(
                "Open a previous case", saved,
                format_func=lambda c: f"{c['updated_at'][:16]} · {c['ip']} · {c['verdict']}",
                key="ip_saved_choice",
            )
            if st.button("OPEN SAVED CASE  →", key="ip_open_case"):
                st.session_state.ip_case = load_case(choice["id"])
                st.session_state.pop("hash_result",None)

    case = st.session_state.get("ip_case")
    if case:
        registration = case["source_facts"]["rdap_registration"]
        st.markdown('<div class="module-section"><span>02 / ENRICHMENT</span><h2>Registration context</h2></div>', unsafe_allow_html=True)
        st.markdown(
            f'<div class="module-source-card"><span>RDAP REGISTRATION · NOT A REPUTATION CHECK</span>'
            f'<h3>{escape(registration["ip"])}</h3>'
            f'<p><b>Network</b> {escape(registration["name"] or "Not supplied")}'
            f' · <b>Handle</b> {escape(registration["handle"] or "Not supplied")}'
            f' · <b>Country</b> {escape(registration["country"] or "Not supplied")}</p>'
            f'<p><b>Range</b> {escape(registration["start_address"])} – {escape(registration["end_address"])}</p>'
            f'<div class="module-source-meta">Retrieved {escape(registration["retrieved_at"])}'
            f' · <a href="{escape(registration["source_url"], quote=True)}" target="_blank" rel="noopener noreferrer">RDAP record ↗</a>'
            f' · <a href="{escape(registration["bootstrap_url"], quote=True)}" target="_blank" rel="noopener noreferrer">IANA service registry ↗</a></div></div>',
            unsafe_allow_html=True,
        )
        st.caption(registration["disclaimer"])
        st.markdown('<div class="module-section"><span>03 / THREAT CONTEXT</span><h2>Community reports</h2></div>', unsafe_allow_html=True)
        st.markdown(
            '<div class="module-note">Optional AbuseIPDB CHECK lookup for this IP. '
            'Reports and confidence scores are external community signals, not proof of activity in your environment. '
            '<a href="https://www.abuseipdb.com/pricing" target="_blank" rel="noopener noreferrer">'
            'Check provider plan terms ↗</a> before commercial use.</div>',
            unsafe_allow_html=True,
        )
        with st.form(f"ip_abuse_{case['id']}"):
            api_key = st.text_input("AbuseIPDB API key", type="password", help="Used for this request only; it is not saved in the case or JSON export.")
            check_reports = st.form_submit_button("CHECK COMMUNITY REPORTS  →", key="ip_abuse_lookup")
        if check_reports:
            try:
                with st.spinner("Checking provider reports"):
                    report = fetch_abuse_report(registration["ip"], api_key)
                case["source_facts"]["abuseipdb"] = report
                case["updated_at"] = datetime.now(timezone.utc).isoformat()
                save_case(case)
                st.success("Provider context added to the local case.")
            except (ValueError, OSError) as exc:
                st.error(f"Provider lookup failed: {exc}")
        report = case["source_facts"].get("abuseipdb")
        if report:
            st.markdown(
                f'<div class="module-source-card"><span>ABUSEIPDB · COMMUNITY REPORTS · {escape(str(report["window_days"]))} DAYS</span>'
                f'<h3>{escape(str(report["abuse_confidence_score"]))} / 100</h3>'
                f'<p><b>Reports</b> {escape(str(report["total_reports"]))}'
                f' · <b>Distinct reporters</b> {escape(str(report.get("distinct_reporters") if report.get("distinct_reporters") is not None else "Not supplied"))}'
                f' · <b>Last report</b> {escape(str(report.get("last_reported_at") or "Not supplied"))}</p>'
                f'<p>{escape(report["disclaimer"])}</p>'
                f'<div class="module-source-meta">Retrieved {escape(report["retrieved_at"])}'
                f' · <a href="{escape(report["source_url"], quote=True)}" target="_blank" rel="noopener noreferrer">Provider record ↗</a></div></div>',
                unsafe_allow_html=True,
            )
        st.markdown('<div class="module-section"><span>04 / LOCAL EVIDENCE</span><h2>Analyst worksheet</h2></div>', unsafe_allow_html=True)
        st.markdown(
            '<div class="module-minor-title">ANALYST-ENTERED EVIDENCE · SEPARATE FROM RDAP FACTS</div>',
            unsafe_allow_html=True,
        )
        with st.form(f"ip_analysis_{case['id']}"):
            observation = st.text_area("What did you observe in your own logs or case?", value=case["analyst_observation"], height=110)
            evidence = st.text_input("Evidence reference (log ID, ticket, or report)", value=case["evidence_reference"])
            verdict = st.selectbox("Analyst verdict", VERDICTS, index=VERDICTS.index(case["verdict"]))
            rationale = st.text_area("Reason for your verdict", value=case["rationale"], height=100)
            next_action = st.text_area("Next investigation or response step", value=case["next_action"], height=100)
            save = st.form_submit_button("SAVE CASE  →", key="ip_save")
        if save:
            try:
                update_case(case, observation, evidence, verdict, rationale, next_action)
                save_case(case)
                st.success("Case saved locally with your evidence and verdict.")
            except (ValueError, OSError) as exc:
                st.error(str(exc))
        st.markdown('<div class="module-section"><span>05 / HUNTING DIRECTION</span><h2>Check local telemetry</h2></div>', unsafe_allow_html=True)
        query_cards = "".join(
            f'<div class="ip-query-panel"><h3>{escape(title)}</h3>'
            '<div class="ip-query-code">'
            + "".join(f'<div class="ip-query-line">{escape(line)}</div>' for line in query.splitlines())
            + '</div></div>'
            for title, query in case["hunt_queries"].items()
        )
        st.markdown(
            '<div class="module-source-card ip-hunt-card"><span>HUNT QUERY TEMPLATES</span>'
            '<p>These are templates. Confirm that your environment collects these tables '
            'and fields before running them.</p>'
            f'{query_cards}</div>',
            unsafe_allow_html=True,
        )
        st.download_button(
            "DOWNLOAD CASE JSON  ↓", json.dumps(case, indent=2),
            file_name=f"TALOS-IP-{registration['ip'].replace(':', '_')}-{case['id'][:8]}.json",
            mime="application/json", key="ip_download",
        )
        st.caption(case["limitations"])
    elif not hash_result:
        st.markdown(
            '<div class="module-prompt"><span>AWAITING INDICATOR</span>'
            '<p>Enter a public indicator to start a case.</p></div>',
            unsafe_allow_html=True,
        )

# ----------------------------------------------------------
# DOMAIN INVESTIGATION
# ----------------------------------------------------------

elif page == "Domain Investigation":
    module_header(
        "01", "DOMAIN INTELLIGENCE", "Investigate a domain",
        "Research public domain configuration and record a source-backed analyst case.",
        "WORKFLOW", "DOMAIN → ASSESS", "DNS · RDAP · HTTP Observatory",
    )
    st.markdown(
        '<div class="module-note">The scan requests public DNS and RDAP data, then asks MDN HTTP Observatory '
        'to assess the website configuration. MDN contacts the website and may return a recent cached result. '
        'Its score is not a vulnerability count or an incident verdict.</div>',
        unsafe_allow_html=True,
    )
    st.markdown('<div class="module-section"><span>01 / INTAKE</span><h2>Start with a domain</h2></div>', unsafe_allow_html=True)
    st.button("Back to indicator lookup",on_click=go_to_page,args=("IOC Investigation",))
    with st.form("domain_intake"):
        domain_input = st.text_input("Public domain or website URL", placeholder="example.org")
        domain_lookup = st.form_submit_button("SCAN DOMAIN  →", key="domain_lookup")
    pending_domain=st.session_state.pop("pending_domain",None)
    if domain_lookup or pending_domain:
        st.session_state.domain_case = None
        scan_display = None
        try:
            kind,domain_target=classify_indicator(pending_domain or domain_input)
            if kind!="domain":
                if kind=="ip":
                    st.session_state.pending_ip=domain_target
                    go_to_page("IOC Investigation")
                    st.rerun()
                raise ValueError("Use indicator lookup for file hashes.")
            st.caption(f"Checking host {domain_target}; the URL path and query are not scanned.")
            started = time.monotonic()
            scan_display = st.empty()
            progress_state = {"last": 1}

            def show_scan(percent, stage, complete=False):
                with scan_display:
                    components.html(scan_progress_html(domain_target, percent, stage,
                                      time.monotonic() - started, complete=complete,
                                      previous_percent=progress_state["last"]),
                                    height=320, scrolling=False)
                progress_state["last"] = percent

            show_scan(1, "Reading public DNS records")
            with st.status("Assessing domain sources", expanded=True) as scan_status:
                st.write("Reading public DNS records")
                dns = fetch_dns(domain_target)
                show_scan(25, "DNS records collected · checking registration")
                st.write("Checking registration through IANA RDAP")
                try:
                    rdap = fetch_domain_registration(dns["domain"])
                    rdap_error = None
                except (ValueError, OSError, RuntimeError, json.JSONDecodeError) as exc:
                    rdap, rdap_error = None, str(exc)
                show_scan(50, "Registration step finished · checking DNS controls")
                st.write("Checking SPF, DMARC, and CAA publication")
                try:
                    controls, controls_error = fetch_dns_controls(domain_target), None
                except (ValueError, OSError, RuntimeError, json.JSONDecodeError) as exc:
                    controls, controls_error = None, str(exc)
                show_scan(70, "DNS controls step finished · requesting HTTP assessment")
                st.write("Requesting MDN HTTP Observatory website assessment")
                try:
                    http, http_error = fetch_http_assessment(domain_target), None
                except (ValueError, OSError, RuntimeError, json.JSONDecodeError) as exc:
                    http, http_error = None, str(exc)
                domain_case = create_domain_case(dns, rdap, rdap_error)
                if controls:
                    domain_case["source_facts"]["dns_controls"] = controls
                if http:
                    domain_case["source_facts"]["http_observatory"] = http
                for source, error in (("dns_controls", controls_error), ("http_observatory", http_error)):
                    if error:
                        domain_case["source_limitations"][source] = error
                domain_case["scan_duration_seconds"] = round(time.monotonic() - started, 1)
                st.session_state.domain_case = domain_case
                scan_status.update(label="Source assessment complete", state="complete", expanded=False)
            show_scan(100, "Assessment finished · review source findings below", complete=True)
        except (ValueError, OSError, RuntimeError, json.JSONDecodeError) as exc:
            if scan_display is not None:
                scan_display.empty()
            st.error(f"Domain lookup failed: {exc}")

    previous_domains = list_domain_cases()
    if previous_domains:
        with st.expander(f"Saved domain cases ({len(previous_domains)} most recent)"):
            chosen_domain = st.selectbox(
                "Open a previous domain case", previous_domains,
                format_func=lambda c: f"{c['updated_at'][:16]} · {c['domain']} · {c['verdict']}",
                key="domain_saved_choice",
            )
            if st.button("OPEN DOMAIN CASE  →", key="domain_open_case"):
                st.session_state.domain_case = load_domain_case(chosen_domain["id"])

    domain_case = st.session_state.get("domain_case")
    if domain_case:
        dns = domain_case["source_facts"]["dns"]
        registration = domain_case["source_facts"].get("rdap_registration")
        if not (domain_lookup or pending_domain):
            components.html(scan_progress_html(dns["domain"], 100, "Saved source assessment · review findings below",
                                               domain_case.get("scan_duration_seconds", 0), complete=True),
                            height=320, scrolling=False)
        http = domain_case["source_facts"].get("http_observatory")
        st.markdown('<div class="module-section"><span>02 / WEBSITE ASSESSMENT</span><h2>HTTP hardening score</h2></div>', unsafe_allow_html=True)
        if http:
            st.markdown(
                f'<div class="module-source-card"><span>MDN HTTP OBSERVATORY · PROVIDER SCORE</span>'
                f'<h3>{escape(http["grade"])} · {escape(str(http["score"]))} / 145</h3>'
                f'<p><b>Tests passed</b> {escape(str(http["tests_passed"]))}'
                f' · <b>Tests failed</b> {escape(str(http["tests_failed"]))}'
                f' · <b>Provider scan</b> {escape(http["scanned_at"] or "Not supplied")}</p>'
                f'<p>{escape(http["disclaimer"])}</p>'
                f'<div class="module-source-meta">Retrieved {escape(http["retrieved_at"])}'
                f' · <a href="{escape(http["source_url"], quote=True)}" target="_blank" rel="noopener noreferrer">Full MDN findings ↗</a></div></div>',
                unsafe_allow_html=True,
            )
        else:
            st.markdown(
                f'<div class="module-prompt"><span>HTTP SCORE UNAVAILABLE</span><p>'
                f'{escape(domain_case.get("source_limitations", {}).get("http_observatory") or "No scored assessment was run for this saved case.")}'
                '</p></div>', unsafe_allow_html=True,
            )
        ssl_labs_url = f'https://www.ssllabs.com/ssltest/analyze.html?d={quote(dns["domain"])}&hideResults=on'
        headers_url = f'https://securityheaders.com/?q={quote(dns["domain"])}&hide=on'
        st.markdown(
            '<div class="module-note">Manual deeper checks · '
            f'<a href="{escape(ssl_labs_url, quote=True)}" target="_blank" rel="noopener noreferrer">SSL Labs TLS assessment ↗</a>'
            ' · '
            f'<a href="{escape(headers_url, quote=True)}" target="_blank" rel="noopener noreferrer">Security Headers ↗</a>'
            '. These services are not part of the TALOS score; opening a link submits the domain to that provider.</div>',
            unsafe_allow_html=True,
        )
        st.markdown('<div class="module-section"><span>03 / DNS</span><h2>Resolver observation</h2></div>', unsafe_allow_html=True)
        dns_lines = "".join(
            f'<p><b>{escape(kind)}</b> · {escape(", ".join(values) if values else "No answer")}'
            f' · {escape(dns["response_status"][kind])}</p>'
            for kind, values in dns["records"].items()
        )
        st.markdown(
            f'<div class="module-source-card"><span>GOOGLE PUBLIC DNS · A / AAAA / MX / NS / CNAME</span>'
            f'<h3>{escape(dns["domain"])}</h3>{dns_lines}'
            f'<div class="module-source-meta">Retrieved {escape(dns["retrieved_at"])}'
            f' · <a href="{escape(dns["source_urls"]["A"], quote=True)}" target="_blank" rel="noopener noreferrer">Resolver query ↗</a></div></div>',
            unsafe_allow_html=True,
        )
        st.caption(dns["disclaimer"])
        controls = domain_case["source_facts"].get("dns_controls")
        if controls:
            controls_lines = "".join(
                f'<p><b>{escape(kind)}</b> · {escape(", ".join(values) if values else "No record observed")}</p>'
                for kind, values in controls["records"].items()
            )
            st.markdown(
                '<div class="module-source-card"><span>DNS CONFIGURATION · SPF / DMARC / CAA</span>'
                f'{controls_lines}<div class="module-source-meta">Retrieved {escape(controls["retrieved_at"])}'
                f' · <a href="{escape(controls["source_urls"]["DMARC"], quote=True)}" target="_blank" rel="noopener noreferrer">Resolver query ↗</a></div></div>',
                unsafe_allow_html=True,
            )
            st.caption(controls["disclaimer"])
        elif domain_case.get("source_limitations", {}).get("dns_controls"):
            st.caption("DNS control lookup unavailable: " + domain_case["source_limitations"]["dns_controls"])
        st.markdown('<div class="module-section"><span>04 / REGISTRATION</span><h2>Registry context</h2></div>', unsafe_allow_html=True)
        if registration:
            st.markdown(
                f'<div class="module-source-card"><span>RDAP · NOT A REPUTATION CHECK</span>'
                f'<h3>{escape(registration["ldh_name"])}</h3>'
                f'<p><b>Handle</b> {escape(registration["handle"] or "Not supplied")}'
                f' · <b>Status</b> {escape(", ".join(registration["status"]) or "Not supplied")}</p>'
                f'<p><b>Registered</b> {escape(registration["registration_date"] or "Not supplied")}'
                f' · <b>Expires</b> {escape(registration["expiration_date"] or "Not supplied")}</p>'
                f'<div class="module-source-meta">Retrieved {escape(registration["retrieved_at"])}'
                f' · <a href="{escape(registration["source_url"], quote=True)}" target="_blank" rel="noopener noreferrer">RDAP record ↗</a>'
                f' · <a href="{escape(registration["bootstrap_url"], quote=True)}" target="_blank" rel="noopener noreferrer">IANA registry ↗</a></div></div>',
                unsafe_allow_html=True,
            )
            st.caption(registration["disclaimer"])
        else:
            st.markdown(
                f'<div class="module-prompt"><span>RDAP UNAVAILABLE</span>'
                f'<p>{escape(domain_case["source_limitations"].get("rdap") or "No registration record available.")}</p></div>',
                unsafe_allow_html=True,
            )
        st.markdown('<div class="module-section"><span>05 / LOCAL EVIDENCE</span><h2>Analyst worksheet</h2></div>', unsafe_allow_html=True)
        with st.form(f"domain_analysis_{domain_case['id']}"):
            domain_observation = st.text_area("What did you observe in your own logs or case?", value=domain_case["analyst_observation"], height=110)
            domain_evidence = st.text_input("Evidence reference (log ID, ticket, or report)", value=domain_case["evidence_reference"])
            domain_verdict = st.selectbox("Analyst verdict", VERDICTS, index=VERDICTS.index(domain_case["verdict"]))
            domain_rationale = st.text_area("Reason for your verdict", value=domain_case["rationale"], height=100)
            domain_action = st.text_area("Next investigation or response step", value=domain_case["next_action"], height=100)
            domain_save = st.form_submit_button("SAVE DOMAIN CASE  →", key="domain_save")
        if domain_save:
            try:
                update_case(domain_case, domain_observation, domain_evidence, domain_verdict, domain_rationale, domain_action)
                save_domain_case(domain_case)
                st.success("Domain case saved locally with your evidence and verdict.")
            except (ValueError, OSError) as exc:
                st.error(str(exc))
        st.markdown('<div class="module-section"><span>06 / HUNTING DIRECTION</span><h2>Check local telemetry</h2></div>', unsafe_allow_html=True)
        domain_queries = "".join(
            f'<div class="ip-query-panel"><h3>{escape(title)}</h3><div class="ip-query-code">'
            + "".join(f'<div class="ip-query-line">{escape(line)}</div>' for line in query.splitlines())
            + '</div></div>' for title, query in domain_case["hunt_queries"].items()
        )
        st.markdown(
            '<div class="module-source-card ip-hunt-card"><span>HUNT QUERY TEMPLATE</span>'
            '<p>Confirm your environment collects these fields; review results in context.</p>'
            f'{domain_queries}</div>', unsafe_allow_html=True,
        )
        st.download_button(
            "DOWNLOAD DOMAIN CASE JSON  ↓", json.dumps(domain_case, indent=2),
            file_name=f"TALOS-DOMAIN-{dns['domain']}-{domain_case['id'][:8]}.json",
            mime="application/json", key="domain_download",
        )
        st.caption(domain_case["limitations"])
    else:
        st.markdown(
            '<div class="module-prompt"><span>AWAITING DOMAIN</span>'
            '<p>Enter a public domain to start a sourced local case.</p></div>',
            unsafe_allow_html=True,
        )

# ----------------------------------------------------------
# ATT&CK EXPLORER
# ----------------------------------------------------------

elif page == "ATT&CK Explorer":
    st.markdown(
        f"""<div class="attack-eyebrow">02 / THE CODEX &nbsp;·&nbsp; MITRE ATT&amp;CK</div>
        <div class="attack-hero">
            <div><span class="attack-kicker">BUNDLED TECHNIQUE REFERENCE</span>
                <h1>ATT&amp;CK <em>Explorer.</em></h1>
                <p>Search techniques by identifier or keyword. Open a result to read its
                description and mapped tactics.</p></div>
            <div class="attack-hero-stat"><span>TECHNIQUES IN THIS BUNDLE</span>
                <strong>{get_technique_count():,}</strong><small>Local dataset · not a live feed</small></div>
        </div>""",
        unsafe_allow_html=True,
    )

    if "attack_mode" not in st.session_state:
        st.session_state.attack_mode = "Technique ID"

    def choose_attack_mode(target):
        st.session_state.attack_mode = target
        st.session_state.attack_results = None
        st.session_state.attack_query = ""

    st.markdown(
        '<div class="attack-search-heading"><span>QUERY CONSOLE</span>'
        '<h2>Search the library</h2></div>',
        unsafe_allow_html=True,
    )
    id_col, keyword_col, _ = st.columns([1.6, 1.1, 3.3], gap="small")
    for column, target, key in (
        (id_col, "Technique ID", "attack_mode_id"),
        (keyword_col, "Keyword", "attack_mode_keyword"),
    ):
        with column:
            st.button(
                target.upper(), key=key, use_container_width=True,
                type="primary" if st.session_state.attack_mode == target else "secondary",
                on_click=choose_attack_mode, args=(target,),
            )

    if st.session_state.get("codex_jump"):
        tid=st.session_state.pop("codex_jump")
        st.session_state.attack_mode="Technique ID"
        st.session_state.attack_query=tid
        st.session_state.attack_results=search_by_id(tid)
        st.session_state.attack_term=tid
    mode = st.session_state.attack_mode
    placeholder = "T1566 or T1566.001" if mode == "Technique ID" else "phishing, persistence, credential access..."
    st.text_input("Search term", placeholder=placeholder, key="attack_query")
    if st.button("RUN SEARCH  →", key="attack_search_button", use_container_width=True):
        query = st.session_state.attack_query.strip()
        if query:
            st.session_state.attack_results = (
                search_by_id(query) if mode == "Technique ID" else search_by_keyword(query)
            )
            st.session_state.attack_term = query
        else:
            st.session_state.attack_results = None
            st.info("Enter a technique ID or keyword to search the bundled reference.")

    results = st.session_state.get("attack_results")
    if results is not None:
        st.markdown(
            f'<div class="attack-results-heading"><span>QUERY RESULTS</span>'
            f'<h2>{len(results):,} match{"es" if len(results) != 1 else ""}</h2>'
            f'<p>Showing up to 10 techniques for “{escape(st.session_state.attack_term)}”.</p></div>',
            unsafe_allow_html=True,
        )
        if not results:
            st.markdown(
                '<div class="attack-empty">No matching technique in the bundled dataset. '
                'Try another identifier or a broader keyword.</div>',
                unsafe_allow_html=True,
            )
        for tech in results[:10]:
            attack_id = escape(get_attack_id(tech))
            name = escape(tech.get("name") or "Unnamed technique")
            description = escape(clean_attack_description(tech.get("description") or "No description available.")).replace("\n\n", "</p><p>").replace("\n", "<br>")
            tactics = get_tactics(tech)
            tactic_html = "".join(
                f"<span>{escape(tactic.replace('-', ' ').title())}</span>" for tactic in tactics
            ) or "<span>No tactic listed</span>"
            st.markdown(
                f'<details class="attack-result"><summary><span class="attack-result-id">{attack_id}</span>'
                f'<strong>{name}</strong><span class="attack-open">OPEN RECORD ↗</span></summary>'
                f'<div class="attack-result-body"><div class="attack-tactics">{tactic_html}</div>'
                f'<p>{description}</p></div></details>',
                unsafe_allow_html=True,
            )

# ----------------------------------------------------------
# TABLETOP SIMULATOR
# ----------------------------------------------------------

elif page == "Tabletop Simulator":
    st.markdown(
        '<div class="module-eyebrow">03 / THE ARENA</div>'
        '<div class="module-hero tabletop-hero"><div>'
        '<span class="module-kicker">TALOS</span>'
        '<h1>Tabletop Simulator</h1>'
        '<p>Practise your response to documented cyber incidents.</p>'
        '</div><div class="tabletop-mode-card"><span>THREE WAYS TO LEARN</span>'
        '<strong>TRAINING</strong><strong>PREPARATION</strong><strong>EXAM</strong>'
        '<small>Choose a level and role below.</small></div></div>',
        unsafe_allow_html=True,
    )

    roles = {
        "Student": "Basic cybersecurity awareness and terminology.",
        "IT Support": "Endpoint triage and service continuity.",
        "Junior SOC Analyst": "Alert triage and first investigative steps.",
        "Junior Pentester": "Attack paths and basic defensive evidence.",
        "SOC Analyst": "Evidence analysis and incident investigation.",
        "Pentester": "Attack path reasoning and safe validation.",
        "Senior SOC Analyst": "Complex investigations and escalation.",
        "Senior Pentester": "Advanced intrusion-path reasoning.",
        "Threat Hunter": "Hypothesis-driven hunting and detection.",
        "Incident Responder": "Containment, recovery, and communication."
    }
    for key, default in (("tabletop_mode", "Training"), ("tabletop_difficulty", "Easy"),
                         ("tabletop_role", "Student"), ("tabletop_run", 0)):
        if key not in st.session_state:
            st.session_state[key] = default

    def set_tabletop_choice(key, value):
        st.session_state[key] = value
        st.session_state.pop("exercise", None)
        st.session_state.pop("tabletop_result", None)

    st.markdown('<div class="module-section"><span>01 / ASSESSMENT MODE</span><h2>Choose how to practice</h2></div>', unsafe_allow_html=True)
    mode_cols = st.columns(3, gap="small")
    mode_descriptions = {
        "Training": "One decision with immediate explanation.",
        "Preparation": "Three decisions with guidance before scoring.",
        "Exam": "Three decisions, no hints, scored at submission."
    }
    for col, mode in zip(mode_cols, MODES):
        with col:
            st.button(mode.upper(), key=f"tabletop_mode_{mode.lower()}",
                      type="primary" if st.session_state.tabletop_mode == mode else "secondary",
                      use_container_width=True, on_click=set_tabletop_choice,
                      args=("tabletop_mode", mode))
            st.caption(mode_descriptions[mode])

    st.markdown('<div class="module-section"><span>02 / CHALLENGE LEVEL</span><h2>Choose a difficulty</h2></div>', unsafe_allow_html=True)
    level_cols = st.columns(3, gap="small")
    for col, level in zip(level_cols, LEVELS):
        with col:
            st.button(level.upper(), key=f"tabletop_level_{level.lower()}",
                      type="primary" if st.session_state.tabletop_difficulty == level else "secondary",
                      use_container_width=True, on_click=set_tabletop_choice,
                      args=("tabletop_difficulty", level))

    st.markdown('<div class="module-section"><span>03 / ANALYST PERSPECTIVE</span><h2>Choose your role</h2></div>', unsafe_allow_html=True)
    guide_rows = ''.join(f'<tr><td><b>{escape(name)}</b></td><td>{escape(description)}</td></tr>'
                         for name, description in roles.items())
    st.markdown('<details class="module-guide"><summary>VIEW ROLE GUIDE <span>⌄</span></summary>'
                f'<table>{guide_rows}</table></details>', unsafe_allow_html=True)
    role_items = list(roles)
    for start in range(0, len(role_items), 2):
        role_cols = st.columns(2, gap="small")
        for col, name in zip(role_cols, role_items[start:start + 2]):
            with col:
                st.button(name, key=f"tabletop_role_{role_items.index(name)}",
                          type="primary" if st.session_state.tabletop_role == name else "secondary",
                          use_container_width=True, on_click=set_tabletop_choice,
                          args=("tabletop_role", name))

    st.markdown('<div class="tabletop-guide-note">Real incident facts are sourced below. '
                'Training simulation. '
                'Curated cases, not live incident reports.</div>', unsafe_allow_html=True)

    if st.button(f"START {st.session_state.tabletop_mode.upper()} CASE  →", key="tabletop_generate"):
        previous = st.session_state.get("tabletop_last_case")
        exercise = create_exercise(st.session_state.tabletop_difficulty,
                                   st.session_state.tabletop_mode,
                                   st.session_state.tabletop_role,
                                   previous_id=previous)
        st.session_state.exercise = exercise
        st.session_state.tabletop_last_case = exercise["case"]["id"]
        st.session_state.tabletop_run += 1
        st.session_state.pop("tabletop_result", None)

    exercise = st.session_state.get("exercise")
    if exercise:
        case = exercise["case"]
        st.markdown('<div class="module-section"><span>04 / CASE FILE</span>'
                    f'<h2>{escape(case["title"])}</h2></div>', unsafe_allow_html=True)
        facts_html = ''.join(f'<li>{escape(fact)}</li>' for fact in case["facts"])
        st.markdown(
            '<div class="tabletop-facts"><span>DOCUMENTED INCIDENT · '
            f'{escape(case["country"])} · {case["year"]}</span><ul>{facts_html}</ul>'
            f'<a href="{escape(case["source_url"], quote=True)}" target="_blank" '
            f'rel="noopener noreferrer">Read the {escape(case["source_name"])} ↗</a></div>',
            unsafe_allow_html=True,
        )
        paragraphs = ''.join(f'<p>{escape(simulation_text(paragraph))}</p>' for paragraph in exercise["scene"])
        st.markdown('<article class="tabletop-story"><span>TRAINING SIMULATION</span>'
                    f'{paragraphs}</article>', unsafe_allow_html=True)
        st.markdown('<div class="module-section"><span>05 / DECISION POINT</span>'
                    '<h2>What would you do?</h2></div>', unsafe_allow_html=True)

        answers = []
        with st.form(key=f"tabletop_form_{st.session_state.tabletop_run}"):
            for index, question in enumerate(exercise["questions"]):
                answers.append(st.radio(
                    f"{index + 1}. {question['prompt']}", range(4),
                    format_func=lambda choice, q=question: q["options"][choice],
                    index=None, key=f"tabletop_answer_{st.session_state.tabletop_run}_{index}",
                ))
                if exercise["mode"] == "Preparation":
                    st.caption(f"Guidance: {question['hint']}")
            submitted = st.form_submit_button("SUBMIT DECISIONS  →")
        if submitted:
            try:
                st.session_state.tabletop_result = grade_exercise(exercise, answers)
            except ValueError as exc:
                st.warning(str(exc))

        result = st.session_state.get("tabletop_result")
        if result:
            st.markdown(
                f'<div class="tabletop-score"><span>{escape(exercise["mode"].upper())} RESULT</span>'
                f'<strong>{result["score"]} / {result["total"]}</strong>'
                '<small>Review the reasoning below. This is a case-based practice score.</small></div>',
                unsafe_allow_html=True,
            )
            for index, review in enumerate(result["review"], 1):
                status = "CORRECT" if review["correct"] else "REVIEW"
                st.markdown(
                    f'<div class="tabletop-review"><span>{index:02d} / {status}</span>'
                    f'<strong>{escape(review["answer"])}</strong>'
                    f'<p>{escape(review["explanation"])}</p></div>',
                    unsafe_allow_html=True,
                )
    else:
        st.markdown('<div class="role-box">Select a mode, difficulty, and role, then start a case.</div>',
                    unsafe_allow_html=True)
# ----------------------------------------------------------
# SOURCE-GROUNDED OSINT SCENARIOS
# ----------------------------------------------------------

elif page == "OSINT Scenario Lab":
    st.info("CISA intelligence and the asset exposure worksheet are now in Oracle and Forge.")
    st.button("Open the Oracle",on_click=go_to_page,args=("Threat Intelligence",),type="primary")
