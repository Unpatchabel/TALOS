# Remaining intelligence work

1. **Evidence model first.** Add source records with URL/document ID, collection time,
   publication time, quotations, indicator relationships and confidence rationale.
   Build fixtures from redistributable reports; distinguish observed facts from
   an analyst hypothesis and negative/unknown results.
2. **One optional enrichment provider.** Add a fixed-endpoint adapter with consent,
   secret configuration, timeout/size limits and schema validation. Test mocked
   success, rate limit, malformed response and provider outage; then validate a
   permitted live request. Do not turn this into a domain vulnerability scanner.
3. **Behavior-supported mapping.** Link a technique to a cited behavior excerpt,
   allow analyst correction, retain alternate explanations and never map solely
   from an IP, hash, domain or provider reputation.
4. **Source-backed scenarios.** Pair technique-specific events and evidence sources
   in reviewed templates. Evaluate educational usefulness separately from incident
   detection. Current generic prompts cannot support skill scoring.
5. **Optional AI research.** Define a task such as source-grounded summarization and
   a deterministic baseline. Document model/version, prompt, data handling,
   hallucination checks and evaluation set before implementation. Benchmark on M1
   hardware before selecting any model. No model is required by this release.
6. **Operational work.** Add opt-in case persistence, redaction and retention rules
   before sharing investigations; profile memory/startup on the actual Mac. Public
   multi-user hosting requires a separate design for identity and authorization.

No delivery dates, accuracy targets or performance results are implied.
