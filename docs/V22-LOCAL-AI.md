# TALOS v22 — optional local AI interpretation

V21 is the baseline. The dashboard, style sheet, original artwork, globe, scan animation, navigation, deterministic NLP, existing source data and scenario generator are preserved. A new Local AI section inside Intelligence Pipeline is the only new interface area. The original rules-only exercise is still available independently.

## Windows setup (Ollama is a separate runtime)
1. Install Ollama from https://ollama.com/download/windows. Keep its service running.
2. In PowerShell enter:
   ```powershell
   ollama pull llama3.2:3b
   ollama list
   Invoke-RestMethod http://127.0.0.1:11434/api/tags
   ```
   The recommended 3B model download is approximately 2 GB; available RAM, context and generation workload affect actual memory and speed. If the service is not running, open the Ollama Windows application or start `ollama serve` in another terminal. If it reports the address is already in use, the server may already be running. No Python Ollama package is required.
3. Extract this ZIP to a new folder and enter TALOS-v22, which contains app.py:
   ```powershell
   python -m pip install -r requirements.txt
   python -m streamlit run app.py
   ```
4. Intelligence Pipeline → refresh a public feed → choose a record → choose sector and learning depth → Check Local Ollama → select installed model → Generate with Local AI.
5. Read each quote and claim against the original record. Download AI Research Output JSON and the deterministic scenario JSON separately for comparison.
6. If the server is unavailable or the generated response violates schema or quote checks, the application reports the failure and keeps the deterministic template exercise. Do not describe a fallback as AI output.

## Architecture and research design
A single selected public title and normalized text (300 and 5,200 character bounds), fictional sector and learning depth are sent to a fixed loopback Ollama API. No case notes, credentials, external URL, tools, internet calls or dynamic endpoints are provided to the model. Model list rejects names indicating cloud models, remote-host metadata and entries without local size/digest. This is a local-client constraint, not a guarantee about the independent Ollama server; configure Ollama local-only and review its own settings. No automatic model pulls are performed.

The client uses official /api/tags and /api/chat, structured JSON schema, nonstreaming response, deterministic-oriented configuration (temperature 0 and seed 42, not a promise of exact reproducibility), bounded response size, no proxy or redirects, socket timeout and no tools. It validates exact fields, lengths, existing category taxonomy, duplicate labels, required scenario lists and that proposed evidence is verbatim in the supplied public text/title. Exact quotes alone do not validate semantic entailment; human review is still mandatory. The prompt explicitly restricts the output to defensive analyst interpretations and fictional defensive tabletop decision prompts. It does not ask for exploitation, weaponized steps, payloads, commands, attribution or automatic ATT&CK technique mappings.

The exported JSON retains model tag and digest, model details when supplied, configuration, prompt version, token counts when provided, latency, timestamp, public record identity, source URL, exact input text, hash, baseline label/excerpt information, LLM hypotheses, scenario and label differences. Output is session-scoped until exported; no model response database is written. The rules-only annotations continue to evaluate the baseline, NOT the LLM. For a comparative study, independently label held-out records, export LLM category hypotheses for the same records, compare to labels rather than to baseline predictions, and have approved participants assess scenario realism and relevance. Neither F1 nor training effectiveness is established by these software tests.

## Verification
`python -m unittest discover -s tests -v`: 42 passed (31 V21 tests + 11 local AI fixture tests).
These verify protocol request construction, exact excerpt validation, category allowlist, model filtering, source fingerprint, invalid/truncated JSON rejection and scenario structure. Test transport uses synthetic responses; no actual model output is claimed. The executor has no Ollama runtime/model and no Streamlit package, so live model inference and visual browser/AppTest checks are pending. Validate locally before supervisor presentation and before GitHub publication.
References: https://docs.ollama.com/api/chat ; https://docs.ollama.com/api/tags ; https://docs.ollama.com/capabilities/structured-outputs ; https://ollama.com/library/llama3.2
