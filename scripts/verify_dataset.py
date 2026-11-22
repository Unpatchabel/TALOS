"""Verify the exact shipped snapshot, without downloading or modifying it."""
import hashlib
import json
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]


def main():
    manifest = json.loads((BASE / 'data/dataset-manifest.json').read_text())
    path = BASE / 'data/enterprise-attack.json'
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest != manifest['sha256']:
        raise SystemExit('Dataset checksum mismatch. Review changes before updating the manifest.')
    data = json.loads(path.read_text())
    if data.get('type') != 'bundle' or not isinstance(data.get('objects'), list):
        raise SystemExit('Invalid STIX bundle.')
    print(f"PASS: SHA-256 {digest}; {len(data['objects'])} STIX objects.")


if __name__ == '__main__':
    main()
