# Historical learning scripts — reference only

These are the original beginner exercises, preserved as `.py.txt` so they cannot
run or be imported as application modules. They document early learning, not a
supported alternate application. Do not rename and execute them without review.

- `enrichment.py.txt`: hardcoded **mock** scores, verdicts and dates. Entries are
  not verified, even where a domain or service looks real. No reputation claims
  from this exercise should be published as findings.
- `analyst_ai.py.txt`: if/else rules driven by an entered score. No AI model,
  evaluation or evidence-backed ATT&CK mapping.
- `validator.py.txt` / `main.py.txt`: permissive validation; only hash length is
  checked; the IPv4 helper also accepts IPv6. Not used by the current validator.
- `main.py.txt` / `case_logger.py.txt`: unsafe indicator-derived report paths,
  local writes and missing setup assumptions. Kept solely for source history.
- `ioc_input.py.txt`: string comparison against an analyst label, not authentication.
- `banner.py.txt`: terminal color constants.

The recovery did not rewrite these into a fictitious earlier implementation.
The current app uses `core/indicators.py` and `core/pipeline.py` instead.
