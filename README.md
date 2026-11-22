# AOTIS — AI-Driven OSINT Threat Intelligence System

**An offline threat intelligence prototype with IOC investigation notes,
MITRE ATT&CK exploration and synthetic analyst exercises.**

AOTIS is my final-year BSc Cyber Security project. The TALOS interface provides
one workspace for checking an indicator, understanding what the available data
actually says, and deciding what evidence to collect next.

The project name describes the research direction. **This version does not run an
AI model, collect live OSINT or determine whether an indicator is malicious.** It
implements the local foundations needed before those claims would be defensible.

![TALOS artwork](assets/banner.png)

## What works

- Classify and normalize IPv4/IPv6 addresses, domains, HTTP(S) URLs and
  MD5/SHA-1/SHA-256 digests. URL path and query case are preserved.
- Produce source-labeled observations from syntax and local address properties.
  Reputation remains unknown; there are no invented risk scores.
- Export the latest investigation as JSON or plain text, with limitations and
  suggested evidence collection steps.
- Search the bundled Enterprise ATT&CK dataset by ID or keyword, filter by tactic,
  and optionally include revoked/deprecated entries.
- Generate synthetic tactic-level tabletop exercises using active techniques as
  study references. Exercise counts reflect the current session.

See the [before/after functionality matrix](docs/FUNCTIONALITY.md) for the exact
boundary between implemented and planned work.

## Why this project

An indicator alone is not a threat verdict. A valid domain, an unfamiliar IP or a
hash string needs provenance and behavioral context before it can support a
security decision. AOTIS makes that distinction visible rather than filling gaps
with reputation numbers or unsupported ATT&CK mappings.

```mermaid
flowchart TD
    A["IOC input"] --> B["Validate and normalize"]
    B --> C["Local syntax and address context"]
    C --> D["Observations, unknown assessment and next steps"]
    D --> E["JSON or text investigation notes"]
    F["Bundled Enterprise ATT&CK"] --> G["Search and tactic filtering"]
    F --> H["Synthetic tabletop exercises"]
```

The Explorer and tabletop system are separate from the IOC workflow. No behavior
was supplied with a bare IOC, so the report records no technique mapping.

## Run locally

Use Python 3.12 from the project directory:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements-lock.txt
python scripts/verify_dataset.py
./run.sh
```

Open `http://127.0.0.1:8501`. Windows commands, configuration, dependency notes and
a complete walkthrough are in the [installation guide](docs/INSTALL.md).
No API key, model download or external account is needed.

The application uses Python, Streamlit and the standard library. No extra AI
infrastructure is required. The bundled dataset stays local and loads once per
process. Mac M1/8 GB is the target development machine; this release was tested
on Linux/Python 3.12, not on that hardware.

## Demonstration

Enter `https://EXAMPLE.invalid/Case?Sample=Yes` in IOC Investigation. The normalized
host becomes `example.invalid`, while `/Case?Sample=Yes` remains intact. Open
Reports to download the result. This is explicitly **sample input**, not an
observed malicious domain. A generated [sample JSON](docs/sample-investigation.json)
shows the report schema and unknown assessment.

Search `T1059.001` in the Explorer. Then generate a tabletop exercise and explain
which additional logs would be needed to establish its study technique. The
template prompt alone is not evidence that the technique occurred.

## Data and attribution

The supplied STIX bundle contains 25,842 objects and 858 attack patterns, including
historical techniques. The default UI excludes revoked and deprecated techniques.
The exact bytes are recorded in [the dataset manifest](data/dataset-manifest.json)
and checked by `scripts/verify_dataset.py`.

MITRE ATT&CK® data is attributed to The MITRE Corporation. This work is reproduced
and distributed with the permission of The MITRE Corporation.
See [MITRE's license](data/MITRE-LICENSE.txt), [terms of use](https://attack.mitre.org/resources/terms-of-use/)
and [dataset notes](docs/DATASET.md). AOTIS is not endorsed by MITRE.
The upstream release/commit and original download date were not recorded in the
archive; this project does not invent them from object modification dates.

## Tests and review evidence

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
python -m compileall -q app.py core scripts tests
python scripts/verify_dataset.py
```

The tests cover IOC edge cases, offline report behavior, ATT&CK filtering, every
active technique's exercise generation and Streamlit navigation/state handling.
See [verification results](docs/VERIFICATION.md), [security findings](docs/SECURITY.md)
and the [prioritized changelog](docs/CHANGELOG.md). Passing tests do not establish
intelligence accuracy, educational effectiveness or production readiness.

## Limits and next work

- No live collection, reputation provider, WHOIS/DNS lookup or automated attribution.
- No trained model or LLM; summaries are deterministic text assembled from observations.
- No behavioral evidence ingestion or automatic evidence-backed ATT&CK mapping yet.
- Exercises are generic training prompts, not validated incidents or skill assessments.
- Only the latest investigation is retained in a browser session; there is no case database.
- This is a local single-analyst prototype without authentication or public hosting controls.

The [roadmap](docs/ROADMAP.md) prioritizes source records and one consent-based
provider adapter before AI summarization. The archived scripts are preserved as
[learning references](archive/learning/README.md), not advertised integrations.

## Academic and public release notes

Author: **Abel Tony Ben**, BSc Cyber Security (Hons), University of West London.
This is a capstone prototype, not a production threat intelligence service.
The recovery adds engineering work; it does not establish that earlier experiments,
AI evaluation or live provider testing took place. Explain and independently review
changes before presenting them as assessed work. Follow the university's rules on
AI assistance and publication of assessed material.

Before making the repository public, inspect the original Git history, check
academic publication requirements and establish rights to the supplied artwork.
The archive cannot settle those questions. Use the [release checklist and history
review instructions](docs/RELEASE.md). No repository was published by this recovery.
