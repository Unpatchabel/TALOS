"""Provider-scored HTTP hardening and passive DNS control observations."""

import json
from datetime import datetime, timezone
from urllib.error import HTTPError
from urllib.parse import urlencode, urlparse
from urllib.request import Request, build_opener

from core.domain_investigation import DNS_ENDPOINT, normalize_domain
from core.ip_investigation import SameHostRedirect, _read_json


OBSERVATORY = "https://observatory-api.mdn.mozilla.net/api/v2/scan"
MAX_ASSESSMENT = 64 * 1024


def fetch_http_assessment(value, opener=None):
    """Start an MDN Observatory web configuration assessment; keep only summary facts."""
    domain = normalize_domain(value)
    url = f"{OBSERVATORY}?{urlencode({'host': domain})}"
    request = Request(url, data=b"", headers={"Accept": "application/json", "User-Agent": "TALOS/0.1"}, method="POST")
    if opener is None:
        opener = build_opener(SameHostRedirect).open
    try:
        with opener(request, timeout=40) as response:
            raw = response.read(MAX_ASSESSMENT + 1)
    except HTTPError as exc:
        if exc.code == 422:
            raise ValueError("MDN could not assess this website; it may be unreachable or unsuitable for a web scan.") from exc
        if exc.code == 429:
            raise ValueError("MDN scan limit reached. Retry later; recent scans may return cached results.") from exc
        raise ValueError(f"MDN Observatory returned HTTP {exc.code}.") from exc
    if len(raw) > MAX_ASSESSMENT:
        raise ValueError("MDN Observatory response exceeded the size limit.")
    try:
        data = json.loads(raw)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("MDN Observatory returned invalid JSON.") from exc
    if not isinstance(data, dict) or data.get("error") or type(data.get("score")) is not int:
        raise ValueError("MDN Observatory did not return a completed scored assessment.")
    score, grade = data["score"], data.get("grade")
    if not 0 <= score <= 145 or grade not in {"A+", "A", "A-", "B+", "B", "B-", "C+", "C", "C-", "D+", "D", "D-", "F"}:
        raise ValueError("MDN Observatory returned an unexpected score or grade.")
    details_url = data.get("details_url")
    parsed = urlparse(details_url) if isinstance(details_url, str) else None
    if not parsed or parsed.scheme != "https" or parsed.hostname != "developer.mozilla.org":
        raise ValueError("MDN Observatory returned an invalid details link.")
    return {
        "source": "MDN HTTP Observatory API v2",
        "source_url": details_url,
        "api_url": url,
        "retrieved_at": datetime.now(timezone.utc).isoformat(),
        "scanned_at": str(data.get("scanned_at") or ""),
        "domain": domain,
        "score": score,
        "grade": grade,
        "algorithm_version": data.get("algorithm_version"),
        "tests_passed": data.get("tests_passed"),
        "tests_failed": data.get("tests_failed"),
        "tests_quantity": data.get("tests_quantity"),
        "cached_result_possible": True,
        "disclaimer": "This is MDN's web security configuration score (0–145), not a domain-wide vulnerability rating or proof of exploitable flaws. See the provider report for individual checks.",
    }


def fetch_dns_controls(value, fetch_json=_read_json):
    """Inspect SPF, DMARC, and CAA publication without guessing vulnerabilities."""
    name = normalize_domain(value)
    results = {}
    urls = {}
    for label, target, kind in (("SPF", name, "TXT"), ("DMARC", f"_dmarc.{name}", "TXT"), ("CAA", name, "CAA")):
        url = f"{DNS_ENDPOINT}?{urlencode({'name': target, 'type': kind})}"
        payload = fetch_json(url)
        if not isinstance(payload, dict) or payload.get("Status") not in (0, 3):
            raise ValueError(f"DNS resolver could not assess {label} records.")
        answers = payload.get("Answer") or []
        if not isinstance(answers, list):
            raise ValueError("DNS resolver returned invalid answers.")
        expected = 257 if label == "CAA" else 16
        values = [item["data"][:256] for item in answers if isinstance(item, dict)
                  and item.get("type") == expected and isinstance(item.get("data"), str)]
        if label == "SPF":
            values = [v for v in values if v.strip('"').lower().startswith("v=spf1")]
        elif label == "DMARC":
            values = [v for v in values if v.strip('"').lower().startswith("v=dmarc1")]
        results[label] = values[:5]
        urls[label] = url
    return {
        "source": "Google Public DNS JSON API", "domain": name,
        "retrieved_at": datetime.now(timezone.utc).isoformat(),
        "records": results, "source_urls": urls,
        "disclaimer": "Published records are configuration observations. Absence is not proof of a vulnerability; inherited policies, use of email, and deployment context need review.",
    }
