**V23 Final — 321 release** — Start with the [final release instructions and verification](docs/FINAL-RELEASE.md). The [architecture and research protocol](docs/COMPLETE.md) describes the preceding release. Earlier notes below are historical.

# TALOS V23 — Sanctum Edition

**AI-Driven OSINT Threat Intelligence and Scenario Generation System** — BSc Cybersecurity research prototype. TALOS is its bronze-and-obsidian Streamlit analyst interface.

TALOS converts public intelligence into source-linked defensive training material. The project does **not** execute attacks, monitor local telemetry automatically, verify compromise, or claim validated threat attribution. Public intelligence is not a verdict on an organization's risk.

## Upgrade an existing V23 installation

This is a complete application bundle, including the V23.1 workbench. Stop Streamlit, back up your V23 folder, and extract the ZIP directly into that folder with overwrite enabled. The ZIP contains **no user SQLite databases, credentials, generated reports or model files**. Your previously collected records and saved reports remain in the existing installation.

The new wallpaper is served locally from `static/sanctum.png` via the bundled `.streamlit/config.toml`. Run from the application directory. The original banner and logo are retained as legacy artwork. The application remains a local, single-user research prototype.

## Windows quick start

Open PowerShell in the project folder containing `app.py` and `requirements.txt`.

```powershell
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python -m scripts.smoke_ui
python -m streamlit run app.py --server.address 127.0.0.1
```

After installing dependencies, double-click `START-TALOS.bat` to launch from the correct folder. This is a single-user local prototype; do not expose it to the internet.

For local AI, install and start Ollama separately. If Llama 3.2 3B is already installed, do not download it again.

```powershell
ollama list
ollama pull llama3.2:3b
```

The deterministic pipeline has no Ollama dependency. An installed non-cloud model is optional. No paid API is required.

## Analyst workspace

- **The Citadel**: command centre, automatically refreshed worldwide public disclosure globe and stored intelligence metrics.
- **The Oracle**: search/filter the bounded local threat collection; feed management is collapsed; inspect public records and related CVEs.
- **The Forge**: analyze the selected record, inspect structured source evidence, optionally run local Ollama, and launch a sourced exercise.
- **The Arena**: play three staged defensive decisions with feedback, optional ungraded rationale and a final instructor-authored choice rubric. Save a completed mission or an instructor worksheet to the archive. The historical tabletop case library remains accessible.
- **The Codex**: existing MITRE ATT&CK Explorer.
- **The Archive**: prior and new saved reports, filters and PDF/JSON exports; report snapshots retain their original classifier version.
- **Research Lab**: frozen study/annotations/benchmark, quick rules diagnostic, and voluntary practitioner ratings.
- Existing IP/domain investigation and CISA KEV lab remain available in the sidebar tools section.

V23 Sanctum incorporates the V23.1 workspace changes and a visual redesign, not a database migration. See [workspace release notes](docs/V23.1-WORKSPACE.md). Do not reuse the Mitel/Vaadin development cases in held-out evaluation. The new corpus freeze excludes their known CVEs.

## Source coverage

Seven public endpoints from six organizations: CISA KEV, NIST NVD, UK NCSC, two CERT-EU feeds, GitHub public reviewed advisories and the Canadian Cyber Centre alerts Atom feed. AlienVault OTX is an eighth optional endpoint, requiring an environment-provided key.

- GitHub documentation: https://docs.github.com/en/rest/security-advisories/global-advisories
- Canadian Cyber Centre: https://www.cyber.gc.ca/en/contact-cyber-centre (advertised RSS feed redirects to its Atom API; V23 uses that exact observed endpoint)

Feeds are bounded recent samples, not complete archives. Timeouts and HTTP failures preserve previously stored records. Foreground periodic monitoring, independent of Streamlit:

```powershell
python -m scripts.refresh_intelligence --interval-minutes 60
```

Keep the terminal open. Stop with Ctrl+C. There is no background Windows service.

## Architecture

`core/intelligence_feed.py` → SQLite normalized records → `core/intelligence_nlp.py` → source evidence references → optional local `core/local_ai.py` → `core/hybrid_intelligence.py` → `core/intelligence_scenarios.py` → persistent reports and PDF/JSON. The ATT&CK candidate index is built from the bundled local STIX snapshot and excludes revoked/deprecated patterns; it is not a full semantic ATT&CK mapper. Related-source retrieval uses shared CVEs; it is not independent corroboration or vector-search RAG.

Rules are intentionally conservative mention detectors. The hybrid gate accepts AI candidates only with independent phrase/metadata support, not mere agreement. It can miss paraphrases, negated/conditional claims or source relationships. The raw LLM is a pretrained model invoked locally for contextual extraction and drafting; no model was fine-tuned.

## Files and privacy

- `data/intelligence.sqlite3`: public normalized records and fetch history.
- `data/reports.sqlite3`: saved exercise and AI research output.
- `data/investigations.sqlite3`, `data/domain_investigations.sqlite3`: existing local cases.
- `reports/`: CLI benchmark, smoke and evaluation exports.
- No user database or credential is packaged in the release. Existing DBs are preserved by overlay installation.
- Public record text and fictional settings are sent to loopback Ollama only; raw model text is untrusted. No remote model API or model tools. Public lookups in existing IP/domain modules may disclose the queried indicator to public providers.

## Existing modules

Dashboard (bronze guardian/globe), IOC Investigation, Domain Investigation, OSINT Scenario Lab, ATT&CK Explorer and Tabletop Simulator are retained. Existing provider assessment grades are not vulnerability or compromise verdicts. IP investigation covers public IP registration and optional reputation; domain investigation covers public DNS/RDAP and provider web configuration assessment. URL/hash investigation is outside the final proposal's core source-to-training path and not implemented as an IOC scanner.

Historical releases: [V21](docs/V21.md), [V22](docs/V22-LOCAL-AI.md), [Windows fix](docs/V22-WINDOWS-FIX.md).

## Research integrity

Proposal targets: ≥5 working distinct organizations, held-out classification F1 ≥0.75, and ≥70% practitioners rating scenarios realistic/highly realistic. **No classification F1, NLP accuracy or practitioner realism result is claimed without independently reviewed data.** The supplied synthetic tests validate software contracts only. Real V23 Ollama execution and final Windows verification must be run on the target machine.
