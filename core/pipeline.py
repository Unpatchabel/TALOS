"""Offline investigation notes, separated from any reputation assessment."""
from datetime import datetime, timezone
import ipaddress
import json
from urllib.parse import urlsplit
from core.indicators import classify


def local_context(indicator):
    """Deterministic adapter; does not query DNS, visit URLs, or contact a provider."""
    observations = [{'source': 'AOTIS syntax validator', 'statement': f'Input conforms to {indicator.kind} syntax; existence and ownership were not checked.'}]
    if indicator.kind in ('ipv4', 'ipv6'):
        address = ipaddress.ip_address(indicator.value)
        observations.append({'source': 'Python ipaddress (installed interpreter)', 'statement': f'Address properties: global={address.is_global}, private={address.is_private}, loopback={address.is_loopback}, multicast={address.is_multicast}. These properties do not establish reputation.'})
    elif indicator.kind == 'url':
        parts = urlsplit(indicator.value)
        observations.append({'source': 'Python urllib.parse', 'statement': f'Scheme={parts.scheme}; host={parts.hostname}; explicit port={parts.port}. URL was not fetched.'})
    elif indicator.kind in ('md5', 'sha1', 'sha256'):
        observations.append({'source': 'AOTIS syntax validator', 'statement': 'Digest format recognized. No file, hash database or malware family was examined.'})
    return observations


def investigate(raw):
    indicator = classify(raw)
    observations = local_context(indicator)
    return {
        'schema_version': 1,
        'created_at': datetime.now(timezone.utc).isoformat(),
        'indicator': indicator.to_dict(),
        'mode': 'offline',
        'observations': observations,
        'assessment': {'reputation': 'unknown', 'inference': 'Syntax and address properties alone cannot establish maliciousness.'},
        'attack_mappings': [],
        'mapping_reason': 'No behavioral evidence was supplied. An indicator alone does not support a technique mapping.',
        'next_steps': ['Establish where and when the indicator was observed.', 'Correlate with authorized endpoint, DNS, proxy or authentication logs.', 'Record source, timestamp and behavioral evidence before proposing an ATT&CK mapping.'],
        'limitations': ['No external enrichment or AI model ran.', 'No verdict, attribution or automated blocking recommendation is produced.'],
    }


def report_text(report):
    # Plain text keeps user-controlled URLs and Markdown inert in the UI/export.
    lines = ['AOTIS investigation notes', f"Created: {report['created_at']}",
             f"Indicator: {report['indicator']['value']}", f"Type: {report['indicator']['kind']}",
             f"Mode: {report['mode']}", '', 'Observations']
    lines += [f"- [{o['source']}] {o['statement']}" for o in report['observations']]
    lines += ['', 'Assessment', f"Reputation: {report['assessment']['reputation']}", report['assessment']['inference'],
              '', 'ATT&CK', report['mapping_reason'], '', 'Next investigation steps']
    lines += [f'- {s}' for s in report['next_steps']]
    lines += ['', 'Limitations'] + [f'- {s}' for s in report['limitations']]
    return '\n'.join(lines) + '\n'


def report_json(report):
    return json.dumps(report, indent=2, ensure_ascii=True)
