"""Optional, source-attributed AbuseIPDB lookup for a public IP case."""

import json
import ipaddress
from datetime import datetime, timezone
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, build_opener

from core.ip_investigation import SameHostRedirect, normalize_public_ip


API_URL = "https://api.abuseipdb.com/api/v2/check"
MAX_BYTES = 512 * 1024


def fetch_abuse_report(ip, api_key, max_age_days=90, opener=None):
    """Fetch summary fields only; never store or return the API key."""
    address = normalize_public_ip(ip).compressed
    key = api_key.strip() if isinstance(api_key, str) else ""
    if not key or len(key) > 512 or any(char in key for char in "\r\n"):
        raise ValueError("Enter a valid AbuseIPDB API key.")
    if not isinstance(max_age_days, int) or not 1 <= max_age_days <= 365:
        raise ValueError("Report window must be between 1 and 365 days.")
    url = f"{API_URL}?{urlencode({'ipAddress': address, 'maxAgeInDays': max_age_days})}"
    request = Request(url, headers={"Key": key, "Accept": "application/json", "User-Agent": "TALOS/0.1"})
    if opener is None:
        opener = build_opener(SameHostRedirect).open
    try:
        with opener(request, timeout=10) as response:
            raw = response.read(MAX_BYTES + 1)
    except HTTPError as exc:
        if exc.code in (401, 403):
            raise ValueError("AbuseIPDB rejected the API key or plan permissions.") from exc
        if exc.code == 429:
            raise ValueError("AbuseIPDB rate limit reached. Retry after your quota resets.") from exc
        raise ValueError(f"AbuseIPDB returned HTTP {exc.code}.") from exc
    if len(raw) > MAX_BYTES:
        raise ValueError("AbuseIPDB response exceeded the size limit.")
    try:
        data = json.loads(raw)["data"]
    except (UnicodeError, json.JSONDecodeError, KeyError, TypeError) as exc:
        raise ValueError("AbuseIPDB returned an invalid response.") from exc
    try:
        returned_ip = ipaddress.ip_address(data["ipAddress"]) if isinstance(data, dict) else None
    except (KeyError, ValueError, TypeError) as exc:
        raise ValueError("AbuseIPDB returned an invalid IP address.") from exc
    if returned_ip != ipaddress.ip_address(address):
        raise ValueError("AbuseIPDB returned data for a different IP.")
    score, reports = data.get("abuseConfidenceScore"), data.get("totalReports")
    if (type(score) is not int or not 0 <= score <= 100 or
            type(reports) is not int or reports < 0):
        raise ValueError("AbuseIPDB response lacks a valid score or report count.")
    return {
        "source": "AbuseIPDB CHECK API v2",
        "source_url": f"https://www.abuseipdb.com/check/{address}",
        "api_documentation": "https://docs.abuseipdb.com/",
        "retrieved_at": datetime.now(timezone.utc).isoformat(),
        "ip": address,
        "window_days": max_age_days,
        "abuse_confidence_score": score,
        "total_reports": reports,
        "last_reported_at": data.get("lastReportedAt"),
        "distinct_reporters": data.get("numDistinctUsers"),
        "usage_type": data.get("usageType"),
        "isp": data.get("isp"),
        "disclaimer": "Community reports and a provider score are external signals, not proof of malicious activity in your environment.",
    }
