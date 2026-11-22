# Functionality matrix

This comparison refers to the uploaded 25-entry archive, not other AOTIS versions.

| Capability | Original snapshot | Repaired implementation |
|---|---|---|
| Dashboard | Technique count plus hardcoded exercise count and training score; static topics look current | Active technique count, real session exercise count, latest-note presence; study topics labeled |
| IOC input | Archived CLI prompts only | Current UI accepts one IOC, bounded to 2048 characters |
| Classification | Permissive domain regex; hash length without hex validation; IPv4 helper also accepts IPv6 | IPv4/IPv6, DNS label and IDNA checks, HTTP(S) URL parser, hex digests |
| Normalization | Lowercases all CLI input | Normalizes host/hash/IP; preserves URL path/query/fragment case |
| Enrichment | Archived hardcoded reputation values and invented dates | Deterministic local syntax/address context, with source labels; no reputation provider |
| Threat context | Score branches describe possible threats without evidence | Explicit unknown reputation, observations separate from inference, investigation steps |
| ATT&CK mapping of IOC | Archive assigns techniques from arbitrary score thresholds | No unsupported mappings; evidence needed is explained |
| ATT&CK explorer | Exact IDs and keyword search; blank keyword returns everything; inactive entries included | Validated IDs, bounded keyword, inactive toggle, tactic filter, paged display, persistent results |
| ATT&CK data | Import-time full parse, relative to working directory | Module-relative path, lazy one-entry cache, structural checks and checksum verifier |
| Technique coverage | Random choice from first 200 | Every active technique is eligible |
| Tabletop | Generic tactic events paired with specific technique as if established; execution fallback; quizzes mostly execution-centric | Explicit synthetic tactic exercise, study reference disclaimer, tactic-aware quiz, unsupported templates labeled |
| Training roles | Difficulty labels without validation | Roles preserved; no calibrated difficulty/proficiency claim |
| State | Exercise saved; search output disappears on rerun; quiz selection can carry over | Search retained, quiz reset per exercise, actual session counters |
| Reports | Placeholder | Latest offline notes, JSON/text download, clear action |
| AI | No model; archived score rules labeled AI | No model added; deterministic behavior documented |
| Intelligence collection | README vision, no provider implementation | Still planned, not advertised as working |
| Installation | No manifest; assumes `.venv` | Python target, manifests, pinned runtime resolution, setup guide, reliable Unix launcher |
| Validation | No tests supplied | Unit and Streamlit interaction tests, dataset verifier, scan evidence |
| Learning history | Interactive scripts run on import; unsafe report paths, mock verdicts | Preserved as `.py.txt` references with warnings; excluded from execution |

## Architecture boundary

The recovered pipeline is IOC → syntax validation/normalization → local properties
→ unknown assessment → evidence requirements → analyst notes. It does not collect
OSINT or determine maliciousness. The Explorer is a separate knowledge reference;
the tabletop generator does not consume investigation findings. Joining these
components requires a source-backed behavioral evidence model first.

No provider adapter was added just to fill an architecture diagram. `local_context`
is a small deterministic adapter seam; future online adapters need explicit user
consent, provenance, timeouts, response limits and separate tests.
