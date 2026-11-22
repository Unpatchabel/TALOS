# Verification record

Executed during recovery on **21 November 2026**, Linux x86_64, Python 3.12.
Exact installed versions are in [test-environment.txt](evidence/test-environment.txt).
Results describe this snapshot; they are not an ongoing security guarantee.

| Check | Result | Evidence / scope |
|---|---|---|
| Fresh installation | PASS | Separate clean virtual environment, `requirements-lock.txt`; `pip check` reported no broken requirements |
| Python compilation | PASS | `compileall` over app, core, scripts and tests |
| Preserved archive syntax | PASS | All seven `.py.txt` source references parse with Python AST; not executed |
| Unit + UI tests | PASS: 38 | [pytest output](evidence/pytest.txt); Streamlit 1.67.0 AppTest, pytest 9.2.0 |
| IOC edge cases | PASS | IPv4/IPv6, IDNA, hash hex validation, URL case/port/userinfo, controls, malformed values and length limits |
| Pipeline | PASS | Unknown verdict, no automatic mappings, attributed observations, text/JSON round-trip; connection helpers blocked in test |
| ATT&CK | PASS | 858 total, 697 active; exact ID/keyword search, historical toggle, unique technique IDs and malformed/missing bundle handling |
| Exercises | PASS | Generation checked for every active technique and each role; unsupported tactic labeled; no validated-difficulty claim |
| UI interactions | PASS | All five pages, investigation creation and clearing, export controls, stale-result clearing, search persistence, quiz reset/feedback |
| Dataset checksum | PASS | SHA-256 `fc783039f17fba646f79448f1322996457c658a9474f6d14c3bc924a2cf1c97d`; 25,842 objects |
| Server startup | PASS | Clean runtime environment; HTTP 200 at health and root endpoints; [startup result](evidence/startup.json), [server log](evidence/startup.log) |
| Unix launcher syntax | PASS | `bash -n run.sh`; launcher missing-environment behavior checked separately |
| Bandit 1.9.4 | REVIEWED: 3 low, 0 medium/high | [Raw results](evidence/bandit.json). B311 warns about non-cryptographic random choices for technique/event/industry selection. No secret/security decision depends on unpredictability; accepted, not suppressed |
| Dependency audit | PASS after tool update | [pip-audit 2.10.1 results](evidence/dependency-audit.json): no known advisories returned for final installed environment |
| Targeted snapshot secret scan | No signatures found | [Scan report](secret-scan.json). Regex for private keys, GitHub tokens, AWS key IDs and literal secret assignments; not a full entropy scanner |
| Markdown targets | PASS | Local file destinations exist, including images; external URLs and rendered layout are not covered by this check |
| Image inspection | REVIEWED | Banner/logo visually inspected; no credentials or personal identifiers visible. Artwork ownership remains unverified |
| External enrichment | NOT RUN / NOT IMPLEMENTED | No provider adapters, credentials or live IOC queries |
| AI evaluation | NOT RUN / NOT IMPLEMENTED | No model, model performance measurements or accuracy claims |
| Original Git history | NOT RUN | No history in archive; instructions in RELEASE.md |
| M1/macOS and Windows | NOT RUN | Install instructions provided; native platform checks still required |
| Browser/accessibility and memory profiling | NOT RUN | AppTest checks behavior, not rendered browser appearance, screen-reader access or hardware performance |

## Dependency audit detail

The first environment-wide audit reported 12 advisory records against the virtual
environment's preinstalled `pip` 25.0.1 (some records repeat the same advisory).
This was tooling, not an imported application dependency. Upgrading to pip 26.3
and rerunning the audit returned no known vulnerabilities. Installation instructions
include upgrading pip. The runtime lock does not pin the package installer itself.

## What the tests do not establish

These tests do not measure threat detection accuracy, reputation quality, analyst
skill, learning outcomes or real incident response effectiveness. The sample report
uses reserved `.invalid` data. HTTP startup checks do not execute a browser session;
AppTest separately exercises page execution and widget behavior. Export control
presence and pure serialization are tested; a native browser download was not run.
