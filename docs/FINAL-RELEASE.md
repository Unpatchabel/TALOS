# TALOS V23 — Final 321 release

This release applies the approved usability and content changes to the Sanctum Complete build. The wallpaper, stylesheet, typography, colour palette and branding artwork are unchanged. Navigation entries were consolidated only where functionality overlapped.

## Installation on Windows

Stop the running Streamlit process with Ctrl+C, back up the existing V23 folder, and put TALOS-V23-Final-321.zip inside V23. Open PowerShell there:

```powershell
cd "$HOME\OneDrive\Desktop\TALOS\V23"
Expand-Archive -LiteralPath ".\TALOS-V23-Final-321.zip" -DestinationPath $PWD.Path -Force
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python -m scripts.smoke_ui
python -m streamlit run app.py --server.address 127.0.0.1
```

No runtime database, credentials, report files or local models are shipped. Existing records, archived reports and Ollama installation should be retained by overlaying the bundle rather than deleting the folder. Keep a backup first.

## Approved changes

- Terminal commands belong in documentation, not analyst-facing pages.
- Archive reports render as readable sections, with JSON and PDF exports retained.
- The combined indicator investigation accepts public IPs, domains, HTTP(S) URLs and MD5/SHA-1/SHA-256 hashes. For URLs, the existing domain investigation checks the host only; it does not fetch the submitted URL. Hashes search locally collected source text; no external hash reputation lookup is claimed.
- Historical tabletop exercises are now named Tabletop Exercise. Distinct historical scenarios remain available.
- Narrative wording is direct and concise, without repeated disclaimers inside the story. The training simulation is identified outside the narrative, so generated exercise details are not misrepresented as actual incidents.
- TALOS is the displayed product name. Internal compatibility fields and exact public source text are preserved.
- Duplicate investigation entry points have been consolidated. The overlapping CISA lab has been incorporated into the Oracle/Forge/Arena workflow, including its asset-exposure worksheet.
- The Citadel globe now combines public disclosures from BreachCensus and the ICCSO confirmed incident index. Markers use documented country-level locations, not attacker locations or inferred targets. Examples are linked to the underlying public records.
- An independent incident refresh starts on launch, with an automatic check every ten minutes. Dashboard updates are checked every 30 seconds. The freshest available publisher records are shown, not guaranteed real-time attack telemetry. Retained records and last successful check remain available during feed outages.
- Forge briefings use readable sentences and categorized fields; exact source evidence and full source text are available separately. Original evidence, related intelligence, research evaluation and exports remain accessible.

## Verification

- 100 automated unit tests passed.
- 28 UI smoke checks passed using temporary databases, synthetic records and a fake local model. No live local model was used by those UI checks.
- Live collection check on 2026-12-22: 100 ICCSO and 100 BreachCensus records imported into a temporary database; the globe's 100 displayed recent disclosures covered 45 countries.
- Existing visual assets were compared byte-for-byte with the preceding release.
- Full Windows installation and live Ollama inference must be verified on the target computer. Interactive browser rendering was not re-tested because a compatible browser executable was not available in the test environment. Existing Streamlit deprecation warnings may still appear.

Evidence: [unit tests](evidence/final-321-tests.txt), [UI smoke](evidence/final-321-smoke.txt), [live source check](evidence/final-321-live.txt), [visual asset hashes](evidence/final-321-assets.sha256).

## Demonstration

1. Open Oracle and search Mitel MiCollab or another collected public record.
2. Select the source and open Forge; read the concise briefing, then expand evidence if needed.
3. Optionally run the installed local model; the evidence-backed rules path remains usable without it.
4. Create a training exercise, complete the Arena decisions and save the report.
5. Open Archive and download the PDF. Open Citadel to inspect the recent public disclosures and their links. Wait for the initial background collection and the next dashboard update if records are not present.

## Data and limits

ICCSO incident tracker: https://iccso.org.uk/incident-tracker/ (public data, attributed under CC BY 4.0). BreachCensus records are disclosure records and their jurisdiction is not proof of attack origin. Neither record counts nor country markers are a measure of national cyber risk. Feed availability and completeness depend on external publishers; cached collection is bounded. No score or classification accuracy is asserted without independent reviewed annotations. Training simulations are not verified local incidents.
