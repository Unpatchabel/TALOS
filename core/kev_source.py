"""Read CISA's public KEV catalog without executing or scanning anything."""

import json
import re
from urllib.request import Request, urlopen


# CISA maintains this public mirror of its canonical KEV catalog.
DATA_URL = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
CATALOG_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
MAX_BYTES = 8 * 1024 * 1024
CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,19}$")


def parse_catalog(payload):
    """Validate the minimum schema and retain provenance with every record."""
    if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
        raise ValueError("KEV response has no vulnerabilities list.")
    released = payload.get("dateReleased")
    if not isinstance(released, str) or not released:
        raise ValueError("KEV response has no release date.")
    records = []
    for item in payload["vulnerabilities"]:
        if not isinstance(item, dict) or not CVE_PATTERN.fullmatch(str(item.get("cveID", ""))):
            raise ValueError("KEV response contains an invalid CVE record.")
        required = ("vendorProject", "product", "vulnerabilityName", "dateAdded",
                    "shortDescription", "requiredAction")
        if any(not isinstance(item.get(key), str) or not item[key].strip() for key in required):
            raise ValueError(f"KEV record {item['cveID']} is missing required content.")
        records.append({
            "cve_id": item["cveID"],
            "vendor": item["vendorProject"],
            "product": item["product"],
            "name": item["vulnerabilityName"],
            "date_added": item["dateAdded"],
            "description": item["shortDescription"],
            "required_action": item["requiredAction"],
            "ransomware_use": item.get("knownRansomwareCampaignUse", "Unknown"),
            "source": "CISA Known Exploited Vulnerabilities",
            "source_url": CATALOG_URL,
            "data_url": DATA_URL,
            "catalog_released": released,
        })
    records.sort(key=lambda record: (record["date_added"], record["cve_id"]), reverse=True)
    return records


def fetch_catalog():
    """Fetch the CISA-maintained JSON mirror once, with a timeout and size bound."""
    request = Request(DATA_URL, headers={"User-Agent": "TALOS/0.1 (student research prototype)"})
    try:
        with urlopen(request, timeout=15) as response:
            raw = response.read(MAX_BYTES + 1)
    except OSError as exc:
        raise RuntimeError(f"Could not reach CISA's KEV data mirror: {exc}") from exc
    if len(raw) > MAX_BYTES:
        raise ValueError("KEV response exceeded the 8 MiB safety limit.")
    try:
        return parse_catalog(json.loads(raw))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("KEV response is not valid JSON.") from exc
