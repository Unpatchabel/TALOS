"""AOTIS / TALOS: offline investigation and ATT&CK study workspace."""
import base64
from pathlib import Path
import random
import streamlit as st
from core.attack_search import (DatasetError, get_all_techniques, get_attack_id,
                                get_tactics, get_technique_count, search_by_id, search_by_keyword)
from core.pipeline import investigate, report_json, report_text
from core.scenario_engine import ROLE_LEVELS, generate_quiz, generate_scenario

BASE = Path(__file__).resolve().parent
st.set_page_config(page_title='AOTIS | TALOS', page_icon=str(BASE / 'assets/logo.png'), layout='wide')
# Only repository-controlled assets enter HTML/CSS; user data uses plain text widgets.
st.markdown('<style>' + (BASE / 'assets/styles.css').read_text() + '</style>', unsafe_allow_html=True)
background = base64.b64encode((BASE / 'assets/banner.png').read_bytes()).decode('ascii')
st.markdown(f'<style>.stApp {{background: linear-gradient(#080b10ed,#080b10ed), url(data:image/png;base64,{background}) center/cover fixed;}}</style>', unsafe_allow_html=True)
st.sidebar.title('TALOS / AOTIS')
st.sidebar.caption('Offline prototype • no external indicator submission')
page = st.sidebar.radio('Go to', ['Dashboard', 'IOC Investigation', 'ATT&CK Explorer', 'Tabletop Simulator', 'Reports'])
try:
    technique_count = get_technique_count()
except DatasetError as exc:
    st.error(str(exc))
    st.stop()

if page == 'Dashboard':
    st.title('AOTIS')
    st.subheader('Threat intelligence foundations. Evidence before conclusions.')
    st.write('Validate indicators, record local context, explore Enterprise ATT&CK and practice analyst reasoning in the TALOS workspace.')
    a, b, c = st.columns(3)
    a.metric('Active ATT&CK techniques', technique_count)
    b.metric('Exercises this session', st.session_state.get('exercise_count', 0))
    c.metric('Investigation notes', int('report' in st.session_state))
    st.info('No live threat feed, reputation provider or AI model is connected. Investigation notes describe syntax and local properties, not maliciousness.')
    st.subheader('Suggested study topics')
    st.write('T1566 — Phishing; T1567 — Exfiltration Over Web Service. These are study references, not current threat alerts.')

elif page == 'IOC Investigation':
    st.header('IOC Investigation')
    st.caption('One IPv4/IPv6 address, domain, HTTP(S) URL, MD5, SHA-1 or SHA-256 digest. Nothing is resolved or fetched.')
    st.warning('Do not submit credentials or sensitive URL query strings. Downloaded notes contain the normalized indicator.')
    with st.form('investigation'):
        value = st.text_input('Indicator', max_chars=2048)
        submit = st.form_submit_button('Analyze locally')
    if submit:
        st.session_state.pop('report', None)
        try:
            st.session_state.report = investigate(value)
        except ValueError as exc:
            st.error(str(exc))
    if 'report' in st.session_state:
        st.text(report_text(st.session_state.report))
        st.caption('Open Reports to download these notes.')

elif page == 'ATT&CK Explorer':
    st.header('MITRE ATT&CK Explorer')
    mode = st.radio('Search Mode', ['Technique ID', 'Keyword'])
    query = st.text_input('Enter ATT&CK ID or keyword', max_chars=200)
    inactive = st.checkbox('Include revoked and deprecated techniques')
    tactic = st.selectbox('Tactic filter', ['All'] + sorted({t for x in get_all_techniques() for t in x['tactics']}))
    if st.button('Search'):
        results = search_by_id(query, inactive) if mode == 'Technique ID' else search_by_keyword(query, inactive)
        st.session_state.search_results = [t for t in results if tactic == 'All' or tactic in get_tactics(t)]
    results = st.session_state.get('search_results')
    if results is not None:
        st.caption(f'{len(results)} results. Results reflect your last Search submission.')
        offset = st.number_input('Result offset', min_value=0, max_value=max(0, len(results) - 1), value=0, step=20)
        for tech in results[int(offset):int(offset) + 20]:
            st.subheader(f"{get_attack_id(tech)} — {tech.get('name')}")
            if tech.get('revoked') or tech.get('x_mitre_deprecated'):
                st.warning('Historical technique: revoked or deprecated.')
            st.caption('Tactics: ' + ', '.join(get_tactics(tech)))
            st.text(tech.get('description', 'No description available.'))
            st.caption('Reference: https://attack.mitre.org/techniques/' + get_attack_id(tech).replace('.', '/') + '/')
            st.divider()

elif page == 'Tabletop Simulator':
    st.header('Tabletop Simulator')
    st.caption('Synthetic, template-based exercises. No incidents, observed IOCs or AI generation are implied.')
    role = st.selectbox('Training Role', list(ROLE_LEVELS))
    st.caption('Roles provide familiar labels; questions are basic triage prompts, not calibrated proficiency tests.')
    if st.button('Generate Random Exercise'):
        selected = random.choice(get_all_techniques())
        try:
            st.session_state.exercise = {'scenario': generate_scenario(selected), 'quiz': generate_quiz(selected, role)}
            st.session_state.exercise_count = st.session_state.get('exercise_count', 0) + 1
            st.session_state.pop('quiz_answer', None)
        except (OSError, ValueError, KeyError):
            st.error('Cannot load exercise templates. Verify data/scenario_templates.json.')
    exercise = st.session_state.get('exercise')
    if exercise:
        st.text(exercise['scenario'])
        quiz = exercise['quiz']
        st.caption('Exercise role: ' + quiz['role'])
        answer = st.radio(quiz['question'], quiz['options'], index=None, key='quiz_answer')
        if st.button('Submit Answer'):
            if answer is None:
                st.warning('Select an answer first.')
            elif answer == quiz['answer']:
                st.success('Correct for this training prompt.')
                st.write(quiz['explanation'])
            else:
                st.warning('Review: ' + quiz['answer'])
                st.write(quiz['explanation'])

elif page == 'Reports':
    st.header('Investigation notes')
    report = st.session_state.get('report')
    if report is None:
        st.info('Analyze an indicator in IOC Investigation to create notes. No investigation has run in this session.')
    else:
        st.text(report_text(report))
        st.download_button('Download JSON', report_json(report), 'aotis-investigation.json', 'application/json')
        st.download_button('Download text', report_text(report), 'aotis-investigation.txt', 'text/plain')
        if st.button('Clear investigation'):
            st.session_state.pop('report', None)
            st.rerun()
    st.caption('Only the latest investigation is kept in this browser session. No server-side report files or case database are created.')
