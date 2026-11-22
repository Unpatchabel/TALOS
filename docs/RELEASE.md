# Public release assessment

**Verdict: technically reviewable as an offline capstone prototype; public release
is conditional.** It is not a completed AI-driven OSINT collection platform or a
production service. Tests and scans cover the local implementation, not real-world
intelligence quality or original repository history.

## Checklist

- [x] README matches the current application and identifies unsupported features.
- [x] Active IOC pipeline makes no undisclosed third-party requests.
- [x] No fabricated reputation, model metrics, incidents or technique mappings in active reports.
- [x] Learning artifacts remain available, labeled and separated from executable code.
- [x] Install guide, dependency constraints, tests and scan evidence included.
- [x] ATT&CK data retained, attributed and checksummed.
- [ ] Run the demonstration and tests on the intended M1 Mac; review browser layout/accessibility.
- [ ] Inspect the original remote history, all branches, tags, LFS objects and release attachments.
- [ ] Resolve ownership/license of the supplied logo and banner before redistributing them.
- [ ] Check university/supervisor rules for publishing assessed work and disclosing AI assistance.
- [ ] Choose an application source license if open-source reuse is intended; none existed in the archive.
- [ ] Review commit authorship/contact details and ensure you can explain the implementation in assessment.

The academic policy and artwork provenance are unknown, not automatically violations.
These checks need the author's records. No repository visibility was changed.

## Suggested GitHub description

Offline threat intelligence prototype: IOC validation and investigation notes,
MITRE ATT&CK exploration, and synthetic analyst exercises in Python/Streamlit.

Topics: `python`, `streamlit`, `threat-intelligence`, `osint`, `mitre-attack`,
`ioc-analysis`, `cybersecurity`, `tabletop-exercises`, `capstone-project`.
Do not add `machine-learning` or advertise provider integrations until implemented.

## Review the original Git history separately

The ZIP has no `.git` directory. A snapshot secret scan cannot inspect deleted
credentials, historical personal reports, author emails or previous screenshots.
On a trusted machine, clone the original private repository as a mirror:

```bash
git clone --mirror <YOUR-PRIVATE-REPOSITORY-URL> aotis-history.git
cd aotis-history.git
git for-each-ref
git log --all --format=fuller
git log --all --name-status
```

Use a current trusted secret scanner. For Gitleaks versions with the `git` command:

```bash
gitleaks git . --log-opts="--all" --redact --report-format json --report-path ../gitleaks-history.json
```

Check `gitleaks git --help` for your installed version. Keep the report private.
Inspect remote release files, Actions artifacts/logs, issues, LFS objects and other
attachments separately; cloning Git history does not audit all of those surfaces.

If a real credential is discovered, revoke/rotate it first. Remove sensitive current
files, then plan any history rewrite with a backup and coordinate collaborators.
Deleting a value from the latest commit does not remove it from history. Do not
force-push, delete history or change visibility without reviewing the exact changes.
