# V22 Windows integration repair

The reported Windows/Python 3.13 log ran 51 tests and showed old test_bad_quote_rejected alongside the new HTTP tests. This identifies a mixed-version installation: the previous AI implementation and old test fixture were not replaced. The Windows test errors also show open SQLite database handles during temporary-directory cleanup. The domain storage delegates to the shared IP case storage module.

Stop Streamlit, then run the following in the ACTUAL app.py directory (the user's logged directory is Current/TALOS-v22). Use the new ZIP downloaded to Downloads. Back up changed source files if you have locally edited them. No database migration or deletion is required.
```powershell
Expand-Archive -LiteralPath "$HOME\Downloads\TALOS-V22-Windows-Fix.zip" -DestinationPath (Get-Location).Path -Force
python -c "from core.local_ai import PROMPT_VERSION; print(PROMPT_VERSION)"
python -m unittest discover -s tests -v
python -m scripts.smoke_local_ai --query "Mitel MiCollab"
```
The prompt version must read talos-local-ai-v2-evidence-ids. Expected suite size 64. The smoke command uses actual local inference; it requires a matching stored record and a running Ollama service. Read docs/V22-EVIDENCE-PATCH.md for model limitations.

Changes: all three shared SQLite case-storage operations now explicitly close connections via contextlib.closing as well as preserving transaction handling, including on exceptions. The HTTP fixture catches the common ConnectionError base class so deliberate timeout/disconnection does not print a Windows socket-abort traceback. Two regression tests confirm actual SQLite connections are closed after save/list/load and error paths, plus temporary DB removal. Source UI, data, dependencies, and other functionalities are untouched. Tested on Python 3.12/Linux: 64 passed. Explicit lifecycle tests passed with ResourceWarning treated as error. Windows/Python 3.13 and actual Ollama inference must be verified on the user's computer; no fresh Windows execution is claimed.
