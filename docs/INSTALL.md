# Installation and demonstration

Use Python 3.12. It is the tested interpreter; other versions have not been validated.
No GPU, model server, API key, Node.js or database is required. Apple M1 with
8 GB RAM is the intended development target; this recovery was tested on Linux,
not on macOS or Windows. Streamlit brings its own dataframe/Arrow dependencies,
so the application is lightweight relative to a local LLM, not dependency-free.

## macOS / Linux

From the extracted project directory:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements-lock.txt
python scripts/verify_dataset.py
./run.sh
```

The launcher runs from the project directory even when called from elsewhere.
It reports a missing environment rather than silently installing packages.

## Windows PowerShell

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements-lock.txt
.\.venv\Scripts\python.exe scripts\verify_dataset.py
.\.venv\Scripts\python.exe -m streamlit run app.py
```

Open `http://127.0.0.1:8501`. Stop the server with Ctrl+C. Do not expose this
prototype to the internet: it has no authentication, tenant isolation or rate
limiting. Network binding is configured in `.streamlit/config.toml`.

## Dependencies and configuration

`requirements.txt` expresses the supported top-level range. `requirements-lock.txt`
records the exact application dependency versions resolved during recovery on
Python 3.12/Linux. It is a version pin file, not a hash-verified supply-chain lock.
Availability of matching Apple Silicon/Windows wheels remains to be checked.
If platform resolution fails, install `requirements.txt`, run the full tests and
record the resulting versions before using that environment for assessment.

`.env.example` documents that no variables are consumed. No external enrichment
adapter or AI model is configured. Do not add API keys to source control.
The Streamlit configuration disables usage statistics; submitted IOCs are processed
locally. Package installation and optional vulnerability auditing contact package
services, independently of the IOC workflow.

## Demonstration

1. Open IOC Investigation. Enter `https://EXAMPLE.invalid/Case?Sample=Yes`.
2. Analyze locally. The host normalizes to lowercase; path and query case remain.
3. Verify that reputation is unknown and ATT&CK mappings are absent.
4. Open Reports and download JSON/text notes. Clear the investigation afterwards.
5. In ATT&CK Explorer, search `T1059.001`, then keyword `powershell`.
6. Generate a tabletop exercise. Explain why its study reference is not evidence
   that the technique occurred. Select an answer and review feedback.

This reserved `.invalid` domain is sample input, not a threat indicator observed
in an incident. A sample report is in `docs/sample-investigation.json`.

## Verification

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
python -m compileall -q app.py core scripts tests
python scripts/verify_dataset.py
python -m bandit -r app.py core scripts
python -m pip_audit -r requirements-lock.txt
```

`pip-audit` needs access to advisory services; it is not part of application startup.
Tests use Streamlit AppTest rather than a browser screenshot. Native browser layout,
keyboard/screen-reader accessibility, M1 memory use and Windows launch remain manual
checks. See [verification evidence](VERIFICATION.md).
