# ATT&CK dataset handling

`data/enterprise-attack.json` is unchanged from the supplied archive. It is about
47.45 MB uncompressed, below GitHub's ordinary 100 MiB per-file limit. Keeping it
in this prototype gives a working offline checkout instead of relying on a mutable
remote download. It increases repository size; do not repeatedly commit full new
snapshots without considering release assets or Git LFS.

The manifest records size, SHA-256, bundle ID, counts and latest object modification.
There is no supplied collection release descriptor or upstream commit. STIX object
`x_mitre_version` fields are individual object revisions, not an ATT&CK release.
A last-modified timestamp is not a collection date or proof that this is latest data.

The parser checks bundle structure and external technique IDs, then caches only
attack-pattern records. It is a narrow reader, not a complete STIX schema validator.
Revoked/deprecated records are excluded by default. ID lookup is exact and normalized;
keyword lookup searches names/descriptions, not every STIX relationship. A script
checks exact bundled bytes. It does not prove upstream provenance or authenticity.

Run from a fresh checkout:

```bash
python scripts/verify_dataset.py
python -m core.attack_reader
```

A new dataset release must be a deliberate maintenance change:

1. Select a specific release/commit from [MITRE's STIX repository](https://github.com/mitre-attack/attack-stix-data).
2. Retain its release identifier, commit, source URL, retrieval timestamp and license.
3. Validate the replacement in a separate branch. Re-run ID, inactive and scenario tests.
4. Review count/schema differences, update the manifest checksum and the snapshot-specific test count.
5. Restart the application to discard its process cache. Publish the data update with its source notes.

No automatic network update runs during setup or application use. The supplied
snapshot is reproducible from this ZIP; retrieval of the identical bytes from an
upstream immutable commit remains unverified.

`MITRE-LICENSE.txt` is the complete upstream `mitre/cti` license retrieved during
recovery, including the ATT&CK section and other sections in that file. MITRE's data
license is separate from any license the project author chooses for application code
or artwork. No code/artwork license was invented on the author's behalf.
