# TALOS V23.1 — Installation and Demonstration

## 1. System requirements

- Python 3.12 recommended.
- Windows, macOS or Linux.
- 8 GB RAM minimum recommended; 16 GB preferred for local AI.
- Internet connection for public threat intelligence collection.
- Ollama for optional local AI analysis.
- No dedicated GPU required for the recommended lightweight model.

TALOS supports rules-based analysis when the local AI service is unavailable.

## 2. Windows PowerShell

Clone the repository:

```powershell
git clone https://github.com/Unpatchabel/AOTIS.git
cd AOTIS
```

Create a virtual environment and install dependencies:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Launch TALOS:

```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py --server.address 127.0.0.1
```

## 3. macOS and Linux

```bash
git clone https://github.com/Unpatchabel/AOTIS.git
cd AOTIS
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m streamlit run app.py --server.address 127.0.0.1
```

Open http://127.0.0.1:8501 in your browser.

Stop the application using Ctrl+C.

## 4. Local AI configuration

Install Ollama from https://ollama.com/download.

Download the recommended model:

```bash
ollama pull llama3.2:3b
```

Verify that the model is installed:

```bash
ollama list
```

Ensure Ollama is running before launching TALOS.

Local AI enhances intelligence analysis and scenario generation. Rules-based functionality remains available if the model cannot be reached.

## 5. Application modules

| Module | Purpose |
|---|---|
| Citadel | Threat intelligence overview and global incident visualisation |
| Oracle | Public intelligence collection and investigation |
| Forge | Evidence-based threat analysis and intelligence briefings |
| Codex | MITRE ATT&CK exploration and investigation tools |
| Arena | Interactive cybersecurity tabletop exercises |
| Archive | Saved investigations, exercise results and report exports |
| Research Lab | Research evaluation and benchmarking |

## 6. Recommended demonstration

1. Launch TALOS and open Citadel.
2. Review geographically documented cyber incidents.
3. Open Oracle and collect public threat intelligence.
4. Select an intelligence record and transfer it to Forge.
5. Review the intelligence briefing and supporting evidence.
6. Generate a training scenario and enter Arena.
7. Complete the interactive decisions and review feedback.
8. Export the final PDF report.
9. Retrieve the completed report from Archive.

## 7. Testing and verification

Run the automated unit tests:

```bash
python -m unittest discover -s tests -v
```

Run the UI smoke tests:

```bash
python -m scripts.smoke_ui
```

Test local AI connectivity and analysis:

```bash
python -m scripts.smoke_local_ai "Mitel MiCollab"
```

Check installed dependencies:

```bash
python -m pip check
```

Optional development and security checks:

```bash
python -m pip install -r requirements-dev.txt
python -m bandit -r app.py core scripts ui
python -m pip_audit -r requirements.txt
```

Automated UI smoke tests use synthetic intelligence records, simulated AI responses and temporary databases. They do not establish live model accuracy or external service availability.

## 8. Data and privacy

TALOS stores intelligence records and generated reports locally. Runtime databases and generated reports are excluded from version control.

External intelligence collection and optional enrichment services require network access. Local hosting does not imply completely offline operation.

Never commit API credentials, private investigation records or generated reports containing sensitive information.

## 9. Dependencies

Runtime dependencies are defined in `requirements.txt`. Streamlit is pinned to the tested version, while other dependencies use supported version ranges.

A fully reproducible dependency lock is not currently provided.

## 10. Known limitations

- Public intelligence availability depends on external providers.
- Incident visualisation reflects publicly reported events rather than real-time attack telemetry.
- AI-generated analysis requires evidence validation and human oversight.
- Some indicator investigations provide partial evidence rather than comprehensive enrichment.
- Streamlit deprecation warnings remain scheduled for future maintenance.
- Clean-environment installation and cross-platform compatibility require further validation.
- TALOS is a research and educational prototype, not a production-grade security platform.

Do not expose TALOS directly to the public internet without appropriate authentication, access controls and deployment security.
