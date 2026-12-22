"""Passive, source-attributed IP registration lookup and local case storage."""

import ipaddress
import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener
from uuid import uuid4


BOOTSTRAP = {
    4: "https://data.iana.org/rdap/ipv4.json",
    6: "https://data.iana.org/rdap/ipv6.json",
}
MAX_RESPONSE = 2 * 1024 * 1024
VERDICTS = ("Insufficient evidence", "Benign in this context", "Suspicious", "Malicious")


def normalize_public_ip(value):
    """Reject local and non-routable ranges before any network request."""
    try:
        address = ipaddress.ip_address(value.strip())
    except (ValueError, AttributeError) as exc:
        raise ValueError("Enter one valid IP address, without a port or URL.") from exc
    if not address.is_global:
        raise ValueError("This first workflow accepts publicly routable IP addresses only.")
    return address


class SameHostRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        before, after = urlparse(request.full_url), urlparse(newurl)
        if after.scheme != "https" or after.hostname != before.hostname:
            raise ValueError("Source redirected to a different host; lookup stopped.")
        return super().redirect_request(request, fp, code, msg, headers, newurl)


def _read_json(url):
    opener = build_opener(SameHostRedirect)
    request = Request(url, headers={"User-Agent": "TALOS/0.1 (analyst research)", "Accept": "application/rdap+json, application/json"})
    with opener.open(request, timeout=10) as response:
        if response.headers.get("Content-Length") and int(response.headers["Content-Length"]) > MAX_RESPONSE:
            raise ValueError("Source response is too large.")
        raw = response.read(MAX_RESPONSE + 1)
    if len(raw) > MAX_RESPONSE:
        raise ValueError("Source response is too large.")
    return json.loads(raw)


def choose_rdap_base(address, bootstrap):
    """Use the longest matching prefix in IANA's RDAP bootstrap registry."""
    best_prefix = -1
    best_url = None
    for prefixes, urls in bootstrap.get("services", []):
        for prefix in prefixes:
            try:
                network = ipaddress.ip_network(prefix, strict=False)
            except ValueError:
                continue
            if address.version == network.version and address in network and network.prefixlen > best_prefix:
                best_prefix = network.prefixlen
                best_url = next((u for u in urls if u.startswith("https://")), None)
    if not best_url:
        raise ValueError("IANA lists no HTTPS RDAP service for this address.")
    parsed = urlparse(best_url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.port:
        raise ValueError("IANA returned an unsupported RDAP service URL.")
    return best_url.rstrip("/")


def fetch_registration(value, fetch_json=_read_json):
    """Lookup registry ownership; it is not threat or compromise evidence."""
    address = normalize_public_ip(value)
    bootstrap_url = BOOTSTRAP[address.version]
    bootstrap = fetch_json(bootstrap_url)
    base = choose_rdap_base(address, bootstrap)
    source_url = f"{base}/ip/{address.compressed}"
    response = fetch_json(source_url)
    if response.get("objectClassName") != "ip network":
        raise ValueError("RDAP returned an unexpected record type.")
    return {
        "source": "IANA-selected RDAP registration service",
        "bootstrap_url": bootstrap_url,
        "source_url": source_url,
        "retrieved_at": datetime.now(timezone.utc).isoformat(),
        "ip": address.compressed,
        "name": str(response.get("name") or ""),
        "handle": str(response.get("handle") or ""),
        "country": str(response.get("country") or ""),
        "start_address": str(response.get("startAddress") or ""),
        "end_address": str(response.get("endAddress") or ""),
        "type": str(response.get("type") or ""),
        "disclaimer": "Registration describes allocation or ownership, not maliciousness, reputation, or a local incident.",
    }


def hunt_queries(ip):
    address = normalize_public_ip(ip).compressed
    return {
        "Defender XDR — DeviceNetworkEvents": (
            "DeviceNetworkEvents\n"
            f'| where RemoteIP == "{address}"\n'
            "| project Timestamp, DeviceName, LocalIP, RemoteIP, RemotePort, ActionType, InitiatingProcessFileName\n"
            "| order by Timestamp desc"
        ),
        "Sentinel — CommonSecurityLog (CEF)": (
            "CommonSecurityLog\n"
            f'| where SourceIP == "{address}" or DestinationIP == "{address}"\n'
            "| project TimeGenerated, DeviceName, SourceIP, DestinationIP, DestinationPort, DeviceAction\n"
            "| order by TimeGenerated desc"
        ),
    }


def create_case(registration):
    return {
        "id": str(uuid4()),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "indicator": {"type": "ip", "value": registration["ip"]},
        "source_facts": {"rdap_registration": registration},
        "analyst_observation": "",
        "evidence_reference": "",
        "verdict": "Insufficient evidence",
        "rationale": "",
        "next_action": "",
        "hunt_queries": hunt_queries(registration["ip"]),
        "limitations": "No local detection or SIEM lookup was performed. Optional community reports are external signals, not evidence of activity in your environment. Queries are templates to run after checking table availability.",
    }


def update_case(case, observation, reference, verdict, rationale, next_action):
    if verdict not in VERDICTS:
        raise ValueError("Choose a supported analyst verdict.")
    if verdict != "Insufficient evidence" and (not rationale.strip() or not reference.strip()):
        raise ValueError("A substantive verdict needs a rationale and evidence reference.")
    case.update({
        "analyst_observation": observation.strip()[:4000],
        "evidence_reference": reference.strip()[:1000],
        "verdict": verdict,
        "rationale": rationale.strip()[:4000],
        "next_action": next_action.strip()[:2000],
        "updated_at": datetime.now(timezone.utc).isoformat(),
    })
    return case


def save_case(case, db_path=Path("data/investigations.sqlite3")):
    """Single-user local prototype storage; SQL values are parameterized."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS cases (id TEXT PRIMARY KEY, updated_at TEXT NOT NULL, payload TEXT NOT NULL)")
        db.execute(
            "INSERT INTO cases (id, updated_at, payload) VALUES (?, ?, ?) "
            "ON CONFLICT(id) DO UPDATE SET updated_at=excluded.updated_at, payload=excluded.payload",
            (case["id"], case["updated_at"], json.dumps(case)),
        )


def list_cases(db_path=Path("data/investigations.sqlite3"), indicator_key="ip"):
    path = Path(db_path)
    if not path.exists():
        return []
    with closing(sqlite3.connect(path)) as db, db:
        return [
            {
                "id": row[0], "updated_at": row[1],
                indicator_key: payload["indicator"]["value"], "verdict": payload["verdict"],
            }
            for row in db.execute("SELECT id, updated_at, payload FROM cases ORDER BY updated_at DESC LIMIT 50")
            for payload in [json.loads(row[2])]
        ]


def load_case(case_id, db_path=Path("data/investigations.sqlite3")):
    with closing(sqlite3.connect(db_path)) as db, db:
        row = db.execute("SELECT payload FROM cases WHERE id = ?", (case_id,)).fetchone()
    if row is None:
        raise ValueError("Case no longer exists.")
    return json.loads(row[0])
