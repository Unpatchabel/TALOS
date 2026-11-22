"""Read the bundled Enterprise ATT&CK snapshot without network access."""
import json
import re
from functools import lru_cache
from pathlib import Path

DATASET = Path(__file__).resolve().parents[1] / 'data' / 'enterprise-attack.json'


class DatasetError(ValueError):
    """The local ATT&CK bundle is missing or malformed."""


@lru_cache(maxsize=1)
def load_techniques():
    try:
        data = json.loads(DATASET.read_text(encoding='utf-8'))
        if data.get('type') != 'bundle' or not isinstance(data.get('objects'), list):
            raise ValueError('Expected a STIX bundle')
        techniques = tuple(o for o in data['objects'] if o.get('type') == 'attack-pattern')
        if not techniques or any(get_attack_id(o) == 'Unknown' for o in techniques):
            raise ValueError('Missing ATT&CK technique identifiers')
        return techniques
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise DatasetError('Cannot load the bundled ATT&CK data. Run scripts/verify_dataset.py.') from exc


def get_attack_id(tech):
    for ref in tech.get('external_references', []):
        if ref.get('source_name') == 'mitre-attack' and re.fullmatch(r'T\d{4}(?:\.\d{3})?', ref.get('external_id', '')):
            return ref['external_id']
    return 'Unknown'


def get_tactics(tech):
    return [t['phase_name'] for t in tech.get('kill_chain_phases', []) if t.get('kill_chain_name') == 'mitre-attack']


def active(tech):
    return not (tech.get('revoked') or tech.get('x_mitre_deprecated'))


def filtered(include_inactive=False):
    return [t for t in load_techniques() if include_inactive or active(t)]


def get_technique_count(include_inactive=False):
    return len(filtered(include_inactive))


def search_by_id(search_term, include_inactive=False):
    term = search_term.strip().upper()
    if not re.fullmatch(r'T\d{4}(?:\.\d{3})?', term):
        return []
    return [t for t in filtered(include_inactive) if get_attack_id(t) == term]


def search_by_keyword(search_term, include_inactive=False):
    term = search_term.strip().casefold()
    if not term or len(term) > 200:
        return []
    return [t for t in filtered(include_inactive) if term in t.get('name', '').casefold() or term in t.get('description', '').casefold()]


def get_all_techniques(limit=None):
    items = sorted(filtered(), key=get_attack_id)
    if limit is not None:
        items = items[:limit]
    return [{'id': get_attack_id(t), 'name': t.get('name', 'Unknown'), 'tactics': get_tactics(t),
             'description': t.get('description', '')} for t in items]
