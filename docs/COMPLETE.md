# TALOS V23 Sanctum Complete | Engine V4

## Windows installation
Stop Streamlit and the collection terminal. Back up your V23 folder, including data and reports. Extract the ZIP beside app.py with overwrite enabled. It contains no live databases, annotations, reports, environment files or keys. Preserve any local source changes separately. From this directory run:

    python -m pip install -r requirements.txt
    python -m unittest discover -s tests -v
    python -m scripts.smoke_ui
    python -m streamlit run app.py --server.address 127.0.0.1

START-TALOS.bat also starts the dashboard. For rollback stop both processes and restore the backup. Keep the old directory until you can retrieve a saved report. The program reanalyzes stored source records on read. Saved exercise snapshots retain their previous content.

## Architecture and scope
Public API/RSS → bounded ingestion and SQLite refresh history → context rules and entities → optional loopback Ollama → independent phrase checks and review holds → fictional tabletop → local report archive and PDF/JSON.
Citadel shows publication volume for the latest loaded sample (up to 1,000). The chart excludes invalid dates and cannot estimate real-world attack frequency. Oracle combines filters with AND, with OR within each multiselect. Sector mentions can be incidental. Records sharing CVEs may describe the same issue.
Forge retains the baseline and supports analyst review of uncertain signals. The rules handle limited vocabulary. A general discussion or conflicting statement can still be misinterpreted. Codex uses bundled ATT&CK references, with specific guidance for four pattern-mapped techniques and generic review guidance for other ID mentions. Arena uses three simulated updates, deterministic decisions and optional AI text. Instructor scoring applies only to selected answers. Exported reports can include supplied source text and unreviewed drafts. Inspect before sharing.

## Collection check
In one separate PowerShell terminal run python -m scripts.refresh_intelligence --interval-minutes 60
Keep it open. Refresh the dashboard to see the recorded next run in Manage feeds. The time is an estimate, not a heartbeat. Sleep starts after processing. An abrupt stop may leave stale status. Never run two timers for one database. A transient connection failure, timeout or 502–504 gets one retry. Confirm at least two cycles and inspect last successes. Provider outages, optional OTX credentials, rate limits and first-page sampling constrain coverage.

## Research protocol
Keep pilot files unchanged. New freezes skip earlier pilot IDs, matching case-folded bodies and shared CVEs. Other duplicates or related articles can remain. The default sample rotates sources and reserves one quarter for development. Inspect class support independently. Collect a wider range of reports if categories lack positives. Source rotation cannot guarantee class balance.

    python -m scripts.benchmark prepare --limit 100 --prefix reports/fresh-v4

Use --exclude reports/another-corpus.json to omit another frozen study. Record inclusion rules and planned primary F1 averaging before looking at predictions. Independently annotate the frozen source text, one 0 or 1 per category. Entity columns take JSON arrays of strings, [] for verified absence, blank for unassessed. The entity score covers the rule extractor. Read docs/V23.md for category definitions. Evaluate on test only after development is complete.

    python -m scripts.benchmark run --corpus reports/fresh-v4-corpus.json --model llama3.2:3b --output reports/fresh-v4-predictions.json
    python -m scripts.benchmark evaluate --corpus reports/fresh-v4-corpus.json --annotations reports/fresh-v4-gold.csv --predictions reports/fresh-v4-predictions.json --output reports/fresh-v4-results.json

For another installed model change --model and use new filenames. Compare identical splits, per-class support, micro F1, exact match, recorded latency and abstentions. Supported macro F1 may average different classes by method. Failed generations abstain, with rules fallback. For an engine comparison run the same frozen corpus with your backed-up V23 code and distinct output paths. CLI runs refuse to overwrite previous outputs.

Use approved consent procedures. Have reviewers read original evidence and exported reports. Use one anonymous ID per participant, one row per report, role student or practitioner. Rate realism, relevance, coherence, utility, factual accuracy and usability from 1 to 5. Compare the fraction of practitioners averaging at least 4 on realism against 70%. Review free text separately and keep raw responses private.

## Proposal and test evidence
| Aim | Shipped | Remaining evidence |
|---|---|---|
| Collection | Public connectors, foreground timer, history, retry | Sustained live monitoring on Windows |
| NLP | V4 rules, local LLM, hybrid and split evaluation | Fresh human labels, F1 target 0.75, model comparison |
| Scenario | Fictional timeline, response decisions, reference candidates | Practitioner ratings and source accuracy |
| Dashboard | Filters, trends, exports and research metrics | End-user usability study |

Offline unit tests and Streamlit smoke logs are in docs/evidence/complete*. The UI smoke uses temporary data and mocked inference. Chromium exercised trends, expanded filters, Forge to Codex, simulation and Lab. The previous pilot's 15 test examples produced rules micro F1 0.96 on replay and 1.00 with V4 rules. The error informed development and labels were AI-assisted. Treat this as regression evidence only. No fresh model run, sustained collection, native Windows performance, independent penetration test or survey results are claimed. Prior release notes and logs are historical.
