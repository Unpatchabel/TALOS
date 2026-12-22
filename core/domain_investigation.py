"""Passive domain DNS/RDAP context and a separate, local analyst case."""

import ipaddress
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlencode, urlparse

from core.ip_investigation import (
    _read_json, list_cases, load_case, save_case, update_case,
)


DNS_ENDPOINT = "https://dns.google/resolve"
RDAP_BOOTSTRAP = "https://data.iana.org/rdap/dns.json"
DNS_TYPES = {"A": 1, "AAAA": 28, "MX": 15, "NS": 2, "CNAME": 5}
DB_PATH = Path("data/domain_investigations.sqlite3")
SPECIAL = {"local", "localhost", "test", "invalid", "example", "onion", "internal"}


def normalize_domain(value):
    """Accept a DNS hostname, never a URL, address, wildcard, or local name."""
    if not isinstance(value, str):
        raise ValueError("Enter one domain name, without a URL or path.")
    name = value.strip().rstrip(".")
    try:
        ascii_name = name.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("Enter a valid domain name.") from exc
    labels = ascii_name.split(".")
    if (len(ascii_name) > 253 or len(labels) < 2 or labels[-1] in SPECIAL or
            any(not 1 <= len(part) <= 63 or
                not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", part)
                for part in labels)):
        raise ValueError("Enter a public domain name, without a URL or path.")
    try:
        ipaddress.ip_address(ascii_name)
    except ValueError:
        return ascii_name
    raise ValueError("Enter a domain name, not an IP address.")


def fetch_dns(value, fetch_json=_read_json):
    name = normalize_domain(value)
    records = {}
    urls = {}
    statuses = {}
    for label, number in DNS_TYPES.items():
        url = f"{DNS_ENDPOINT}?{urlencode({'name': name, 'type': label})}"
        payload = fetch_json(url)
        if not isinstance(payload, dict) or type(payload.get("Status")) is not int:
            raise ValueError("DNS resolver returned an invalid response.")
        status = payload["Status"]
        if status not in (0, 3):
            raise ValueError(f"DNS resolver returned status {status} for {label}.")
        answers = payload.get("Answer", [])
        if not isinstance(answers, list):
            raise ValueError("DNS resolver returned invalid answers.")
        records[label] = [item["data"][:256] for item in answers
                          if isinstance(item, dict) and item.get("type") == number
                          and isinstance(item.get("data"), str)][:12]
        urls[label] = url
        statuses[label] = "NXDOMAIN" if status == 3 else "NOERROR"
    return {
        "source": "Google Public DNS JSON API",
        "domain": name,
        "retrieved_at": datetime.now(timezone.utc).isoformat(),
        "records": records,
        "response_status": statuses,
        "source_urls": urls,
        "disclaimer": "A public resolver's current answers can change or differ by location. DNS records do not establish maliciousness or local activity.",
    }


def choose_rdap_base(name, bootstrap):
    matches = []
    if not isinstance(bootstrap, dict):
        raise ValueError("IANA returned an invalid domain service registry.")
    for suffixes, urls in bootstrap.get("services", []):
        for suffix in suffixes:
            suffix = suffix.lower().strip(".")
            if name == suffix or name.endswith("." + suffix):
                matches.extend((len(suffix), url) for url in urls if isinstance(url, str))
    for _, url in sorted(matches, reverse=True):
        parsed = urlparse(url)
        if parsed.scheme == "https" and parsed.hostname and not (parsed.username or parsed.password or parsed.port):
            return url.rstrip("/")
    raise ValueError("IANA lists no HTTPS RDAP service for this domain suffix.")


def fetch_domain_registration(value, fetch_json=_read_json):
    name = normalize_domain(value)
    base = choose_rdap_base(name, fetch_json(RDAP_BOOTSTRAP))
    source_url = f"{base}/domain/{quote(name, safe='')}"
    response = fetch_json(source_url)
    if not isinstance(response, dict) or response.get("objectClassName") != "domain":
        raise ValueError("RDAP returned an unexpected domain record.")
    raw_events = response.get("events") or []
    raw_status = response.get("status") or []
    if not isinstance(raw_events, list) or not isinstance(raw_status, list):
        raise ValueError("RDAP returned invalid registration fields.")
    events = {item["eventAction"]: item["eventDate"]
              for item in raw_events
              if isinstance(item, dict) and isinstance(item.get("eventAction"), str)
              and isinstance(item.get("eventDate"), str)}
    return {
        "source": "IANA-selected domain RDAP service",
        "domain": name,
        "source_url": source_url,
        "bootstrap_url": RDAP_BOOTSTRAP,
        "retrieved_at": datetime.now(timezone.utc).isoformat(),
        "ldh_name": str(response.get("ldhName") or name)[:253],
        "handle": str(response.get("handle") or "")[:256],
        "status": [item[:120] for item in raw_status if isinstance(item, str)][:15],
        "registration_date": events.get("registration"),
        "expiration_date": events.get("expiration"),
        "disclaimer": "Registration status and dates describe a registry record, not the domain's safety or activity in your environment.",
    }


def create_domain_case(dns, registration=None, registration_error=None):
    from uuid import uuid4
    now = datetime.now(timezone.utc).isoformat()
    name = dns["domain"]
    facts = {"dns": dns}
    if registration:
        facts["rdap_registration"] = registration
    return {
        "id": str(uuid4()), "created_at": now, "updated_at": now,
        "indicator": {"type": "domain", "value": name},
        "source_facts": facts,
        "source_limitations": {"rdap": registration_error} if registration_error else {},
        "analyst_observation": "", "evidence_reference": "",
        "verdict": "Insufficient evidence", "rationale": "", "next_action": "",
        "hunt_queries": {
            "Defender XDR — DeviceNetworkEvents":
                "DeviceNetworkEvents\n"
                f'| where RemoteUrl =~ "{name}" or RemoteUrl endswith ".{name}"\n'
                "| project Timestamp, DeviceName, RemoteUrl, RemoteIP, ActionType, InitiatingProcessFileName\n"
                "| order by Timestamp desc",
        },
        "limitations": "DNS, RDAP, and web configuration scores are source observations, not proof of a local incident or exploitable vulnerability. Confirm telemetry fields and review matches before drawing conclusions.",
    }


def save_domain_case(case, db_path=DB_PATH):
    save_case(case, db_path)


def list_domain_cases(db_path=DB_PATH):
    return list_cases(db_path, indicator_key="domain")


def load_domain_case(case_id, db_path=DB_PATH):
    return load_case(case_id, db_path)
