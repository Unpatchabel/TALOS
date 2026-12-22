# AOTIS V22 evidence reference patch

## Installation on Windows
Stop Streamlit using Ctrl+C. Back up Current/core/local_ai.py (outside the core directory). Extract this patch ZIP directly into your existing TALOS/Current directory, accepting replacement of core/local_ai.py and tests/test_local_ai.py. The other included files are new. Do not delete Current or your databases. No artwork, CSS, app.py, model files or prerequisites are changed.

From TALOS/Current:
```powershell
python -m unittest discover -s tests -v
python -m scripts.smoke_local_ai --query "Mitel MiCollab"
```
The second command requires Ollama running, llama3.2:3b already downloaded and a stored matching intelligence record. It sends one public record to the model (with at most one corrective output retry). A successful run stores the actual accepted result under reports/local-ai-smoke.json; provide a different --output path for a subsequent run. A nonzero exit means no accepted result. Review exact evidence and model hypotheses before using the JSON for academic work. Then run:
```powershell
python -m streamlit run app.py
```
Choose Intelligence Pipeline > a record > Local AI > Check Local Ollama > Generate with Local AI.

## Design
The earlier method rejected a model-generated quotation that was not a verbatim substring. Exact copying is unnecessarily difficult for smaller language models. This patch constructs bounded source spans with IDs and deterministic exact offsets, sends those snippets to the model, and constrains the JSON schema with explicit allowed IDs. Python restores the corresponding exact source text for display and exports. Invalid schema, unsupported category, duplicate category, and unknown IDs still fail closed. A single corrective retry uses a revised seed and concise repair instruction for malformed or invalid model content; transport errors do not trigger additional inference. The max context is 8192 and output limit is 1500 tokens; hardware and run time vary, and two attempts may take longer. Original result structure and GUI compatibility are maintained. Exported inference metadata includes each attempt and prompt version. Exact source spans establish citation identity, not entailment, attribution or local compromise.

## Verification
62 automated tests passed in the patched repository: existing tests including all five source adapters, validation of exact spans including Unicode and long input, unknown IDs, malformed and duplicate-field JSON, unsupported/duplicate categories, incomplete output, retry success/failure, deterministic fallback, and 9 loopback HTTP smoke cases using an ephemeral-port synthetic server. HTTP cases cover success, invalid evidence ID, redirect, 503, oversized and malformed responses, socket timeout, proxy isolation and server missing. The HTTP tests use a synthetic response, not Ollama or model inference. Compilation passed. See docs/evidence/v22-evidence-patch-tests.txt. Ollama and Streamlit are not installed in the build executor; actual model inference, performance, and browser/UI interaction have not been independently tested. The patch does not guarantee a small model will obey the schema or reason accurately. Do not claim a live model success until the real on-device smoke command completes, and do not claim classification accuracy from a smoke test.
