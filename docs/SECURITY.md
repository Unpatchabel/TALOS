# Security findings and trust boundaries

Scope: the supplied archive, repaired source, bundled data and the two local image
assets. This is a code and dependency review, not a penetration test or proof of
absence of vulnerabilities. The original ZIP contains no `.git` history.

| Priority | Finding | Action / remaining boundary |
|---|---|---|
| High: integrity | Archived enrichment contains unsupported reputation, score and date values; a real-looking domain was labeled malicious | Excluded from application; preserved as historical reference with explicit mock-data warning. Do not quote these as intelligence |
| High: integrity | Archived “AI” score thresholds assign severity and ATT&CK without behavioral evidence | No model claim or score-based mapping in active code; unknown verdict and empty mapping explained |
| Medium | Archived report filenames interpolate untrusted input and assume a writable reports directory | Archived scripts converted to inert `.py.txt` references. New reports are browser downloads with fixed filenames, without server file writes |
| Medium | Dynamic template/quiz content rendered as unsafe HTML | Dynamic content rendered with plain text/native widgets. HTML is limited to trusted repository CSS and a fixed local image |
| Medium | Hash validation checks length only; domain labels loosely validated; URL case would be destroyed | New bounded validators with hex, IP, IDNA/DNS-label and URL tests |
| Medium | Dataset opens at import using working-directory paths; raw load exceptions break startup | Lazy cached module-relative loader; UI catches dataset errors; separate exact-byte verifier |
| Medium | No dependency manifest or audit trail | Constrained manifest, exact resolved runtime pins, executed scans reported in VERIFICATION.md |
| Low | Misleading static dashboard values and broad technique claims | Session values, study-topic labels, synthetic exercises and technique disclaimer |
| Residual | Downloaded indicator notes may contain sensitive query strings | UI warns before input; no persistent case storage. Operator must protect downloaded files |
| Residual | No application authentication or public service hardening | Loopback default. Intended for one local analyst; internet deployment is outside scope |
| Residual | Original artwork rights/provenance are not supplied | Preserved, not claimed original or licensed by this audit; owner must resolve publication rights |

## Network, SSRF and secrets

The active pipeline does not call HTTP, DNS, subprocesses or shell commands.
Internal and public URL syntax can be recorded, but no URL is fetched. Tests deny
socket connection helpers during pipeline execution. This removes an application
URL-fetch SSRF surface; it does not justify adding a generic HTTP fetcher later.

No LLM runs, so there is no model prompt-injection pathway. External descriptions
and IOC values are untrusted content displayed as text. The local ATT&CK JSON and
templates are trusted repository inputs; modifying the repository can modify the
application. No arbitrary upload or user-selected filesystem paths are accepted.

No API credentials are required. The secret scan and its limits are recorded in
VERIFICATION.md. Absence of findings in a snapshot does not clear prior commits.

## Requirements for future online enrichment

Use a provider-specific fixed HTTPS endpoint rather than fetching the submitted
URL. Require per-submission consent that names the provider and disclosed data.
Separate network failures, empty provider results and unknown verdicts. Bound
connect/read timeouts, response bytes, retries and parsed records. Validate schemas;
keep response timestamps and source links. Do not log secrets, tokens or raw
provider responses by default. Private indicators require a clear disclosure policy.
