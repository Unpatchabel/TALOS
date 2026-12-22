"""Bounded public-source ingestion into a traceable local intelligence record store."""

import hashlib
import html
from html.parser import HTMLParser
import json
import os
from contextlib import closing
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import urlencode, urlparse
from urllib.request import Request, build_opener, HTTPRedirectHandler
from urllib.error import HTTPError, URLError
from xml.etree import ElementTree as ET

from core.kev_source import DATA_URL as KEV_URL, parse_catalog


DB_PATH = Path(os.getenv("AOTIS_FEED_DB", "data/intelligence.sqlite3"))
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
FEEDS = {
    "cisa_kev": {"name": "CISA Known Exploited Vulnerabilities", "url": KEV_URL, "format": "kev"},
    "nvd_cve": {"name": "NIST NVD recently published CVEs", "url": NVD_URL, "format": "nvd"},
    "ncsc_reports": {"name": "UK NCSC threat reports", "url": "https://www.ncsc.gov.uk/api/1/services/v1/report-rss-feed.xml", "format": "rss"},
    "cert_eu_advisories": {"name": "CERT-EU security advisories", "url": "https://cert.europa.eu/publications/security-advisories-rss", "format": "rss"},
    "cert_eu_intelligence": {"name": "CERT-EU threat intelligence", "url": "https://cert.europa.eu/publications/threat-intelligence-rss", "format": "rss"},
}
GITHUB_URL = "https://api.github.com/advisories"
CANADA_URL = "https://www.cyber.gc.ca/api/cccs/atom/v1/get"
FEEDS["github_advisories"] = {"name": "GitHub reviewed security advisories", "url": GITHUB_URL, "format": "github"}
FEEDS["canada_alerts"] = {"name": "Canadian Centre for Cyber Security alerts", "url": CANADA_URL, "format": "rss"}
from core.incident_feed import GLOBAL_CSV, SOURCE as BREACH_SOURCE
FEEDS["global_incidents"] = {"name":"ICCSO confirmed incident index","url":GLOBAL_CSV,"format":"global_incidents"}
FEEDS["breach_disclosures"] = {"name":"BreachCensus disclosures","url":BREACH_SOURCE,"format":"breach_disclosures"}
PUBLIC_FEEDS = tuple(FEEDS)
OTX_URL = "https://otx.alienvault.com/api/v1/pulses/subscribed"
FEEDS["otx_pulses"] = {"name": "AlienVault OTX subscribed pulses (optional)", "url": OTX_URL, "format": "otx"}
SOURCE_ORGS = {"cisa_kev":"CISA", "nvd_cve":"NIST", "ncsc_reports":"UK NCSC",
               "cert_eu_advisories":"CERT-EU", "cert_eu_intelligence":"CERT-EU",
               "github_advisories":"GitHub", "canada_alerts":"Canadian Cyber Centre", "otx_pulses":"AlienVault OTX","global_incidents":"ICCSO","breach_disclosures":"BreachCensus"}
MAX_BYTES = 8 * 1024 * 1024
MAX_PER_FEED = 100
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,19}\b", re.I)


class _PlainText(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []

    def handle_data(self, data):
        self.parts.append(data)


def clean_text(value, limit=6000):
    parser = _PlainText()
    parser.feed(str(value or "")[:limit * 2])
    return " ".join(html.unescape(" ".join(parser.parts)).split())[:limit]


def _now():
    return datetime.now(timezone.utc).isoformat()


def _safe_url(url):
    try:
        parsed = urlparse(str(url or ""))
        return str(url) if parsed.scheme == "https" and parsed.hostname and not parsed.username and not parsed.password else ""
    except ValueError:
        return ""


def _record(source_id, external_id, title, text, source_url, published_at, feed_url, metadata=None):
    if not external_id or not title or not _safe_url(source_url):
        return None
    title, text = clean_text(title, 300), clean_text(text)
    if not title or not text:
        return None
    key = hashlib.sha256(f"{source_id}\x1f{external_id}".encode()).hexdigest()[:24]
    return {
        "id": key, "source_id": source_id, "source": FEEDS[source_id]["name"],
        "external_id": str(external_id)[:500], "title": title, "text": text,
        "source_url": _safe_url(source_url), "feed_url": feed_url,
        "published_at": str(published_at or "")[:80], "retrieved_at": _now(),
        "cve_ids": sorted({c.upper() for c in CVE_RE.findall(f"{external_id} {title} {text}")}),
        "source_metadata": metadata or {},
    }


def parse_kev(payload):
    items = parse_catalog(payload)[:MAX_PER_FEED]
    return [r for item in items if (r := _record(
        "cisa_kev", item["cve_id"], item["name"],
        f"{item['vendor']} {item['product']}. {item['description']} Required action: {item['required_action']}",
        item["source_url"], item["date_added"], KEV_URL,
        {"cve_id": item["cve_id"], "vendor": item["vendor"], "product": item["product"],
         "known_exploited": True, "ransomware_use": item["ransomware_use"],
         "required_action": item["required_action"], "catalog_released": item["catalog_released"]},
    ))]


def parse_nvd(payload, feed_url):
    if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
        raise ValueError("NVD response has no vulnerabilities list.")
    records = []
    for entry in payload["vulnerabilities"][:MAX_PER_FEED]:
        cve = entry.get("cve", {}) if isinstance(entry, dict) else {}
        if not isinstance(cve, dict):
            continue
        cve_id = str(cve.get("id", ""))
        if not CVE_RE.fullmatch(cve_id) or cve.get("vulnStatus") == "Rejected":
            continue
        descriptions = cve.get("descriptions", [])
        english = next((d.get("value", "") for d in descriptions if isinstance(d, dict) and d.get("lang") == "en"), "")
        if not english:
            continue
        cvss = {}
        metrics = cve.get("metrics") or {}
        for kind in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            entries = metrics.get(kind) or []
            if entries:
                metric = next((m for m in entries if m.get("type") == "Primary"), entries[0])
                values = metric.get("cvssData") or {}
                cvss = {"score": values.get("baseScore"), "severity": values.get("baseSeverity", metric.get("baseSeverity")),
                        "version": values.get("version"), "metric_source": metric.get("source")}
                break
        record = _record("nvd_cve", cve_id, f"{cve_id} · NVD vulnerability record", english,
                         f"https://nvd.nist.gov/vuln/detail/{cve_id}", cve.get("published"), feed_url,
                         {"cve_id": cve_id, "nvd_status": cve.get("vulnStatus"),
                          "last_modified": cve.get("lastModified"), "cvss": cvss})
        if record:
            records.append(record)
    return records


def _rss_date(raw):
    try:
        return parsedate_to_datetime(raw).astimezone(timezone.utc).isoformat()
    except (ValueError, TypeError, OverflowError):
        return str(raw or "")[:80]


def parse_rss(raw, source_id, feed_url):
    raw = raw.decode("utf-8-sig")
    if re.search(r"<!\s*(DOCTYPE|ENTITY)", raw, re.I):
        raise ValueError("Feed contains unsupported XML declarations.")
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise ValueError("Feed returned invalid XML.") from exc
    items = root.findall(".//item")
    atom = False
    if not items:
        atom = True
        items = root.findall("{http://www.w3.org/2005/Atom}entry")
    if not items and root.tag.lower() not in ("rss", "{http://www.w3.org/2005/Atom}feed"):
        raise ValueError("Source did not return an RSS or Atom feed.")
    records = []
    for item in items[:MAX_PER_FEED]:
        if atom:
            ns = "{http://www.w3.org/2005/Atom}"
            title = item.findtext(ns + "title")
            text = item.findtext(ns + "summary") or item.findtext(ns + "content")
            link = next((node.get("href") for node in item.findall(ns + "link")
                         if node.get("rel", "alternate") == "alternate"), "")
            external_id = item.findtext(ns + "id") or link
            published = item.findtext(ns + "published") or item.findtext(ns + "updated")
        else:
            title = item.findtext("title")
            text = item.findtext("description") or item.findtext("{http://purl.org/rss/1.0/modules/content/}encoded")
            link = item.findtext("link")
            external_id = item.findtext("guid") or link
            published = _rss_date(item.findtext("pubDate"))
        record = _record(source_id, external_id, title, text, link, published, feed_url)
        if record:
            records.append(record)
    return records


def parse_otx(payload, feed_url):
    if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
        raise ValueError("OTX response has no results list.")
    records = []
    for item in payload["results"][:MAX_PER_FEED]:
        if not isinstance(item, dict) or not item.get("id"):
            continue
        record = _record("otx_pulses", item["id"], item.get("name"),
                         item.get("description") or item.get("name"),
                         "https://otx.alienvault.com/pulse/" + str(item["id"]),
                         item.get("created"), feed_url,
                         {"tags": item.get("tags") or [], "modified": item.get("modified"),
                          "indicator_count": len(item.get("indicators") or [])})
        if record:
            records.append(record)
    return records


def parse_github(payload, feed_url):
    if not isinstance(payload, list):
        raise ValueError("GitHub response is not an advisory list.")
    records = []
    for item in payload[:MAX_PER_FEED]:
        if not isinstance(item, dict) or item.get("withdrawn_at"):
            continue
        ghsa = str(item.get("ghsa_id", ""))
        if not re.fullmatch(r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}", ghsa, re.I):
            continue
        record = _record("github_advisories", ghsa + " " + str(item.get("cve_id") or ""),
                         item.get("summary"), item.get("description") or item.get("summary"),
                         "https://github.com/advisories/" + ghsa, item.get("published_at"), feed_url,
                         {"ghsa_id": ghsa, "cve_id": item.get("cve_id"), "severity": item.get("severity"),
                          "updated_at": item.get("updated_at"), "advisory_type": item.get("type")})
        if record:
            # Stable across later CVE assignment.
            record["external_id"] = ghsa
            record["id"] = hashlib.sha256(f"github_advisories\x1f{ghsa}".encode()).hexdigest()[:24]
            records.append(record)
    return records


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fetch_bytes(url, limit=MAX_BYTES):
    if url.split("?")[0] not in {s["url"] for s in FEEDS.values()}:
        raise ValueError("Unsupported feed endpoint.")
    request = Request(url, headers={"Accept": "application/json, application/rss+xml, application/atom+xml, application/xml, text/html, text/csv", "User-Agent": "TALOS/23.5 (student research)"})
    if url.split("?")[0] == OTX_URL:
        key = os.getenv("OTX_API_KEY")
        if not key:
            raise ValueError("OTX_API_KEY is not configured.")
        request.add_header("X-OTX-API-KEY", key)
    try:
        with build_opener(_NoRedirect).open(request, timeout=15) as response:
            raw = response.read(limit + 1)
    except HTTPError as exc:
        raise ValueError(f"Provider HTTP {exc.code}") from None
    except URLError:
        raise ValueError("Provider connection failed or timed out.") from None
    if len(raw) > limit:
        raise ValueError("Source response exceeded the size limit.")
    return raw


def fetch_feed(source_id, fetch=fetch_bytes, now=None):
    if source_id not in FEEDS:
        raise ValueError("Choose a supported intelligence source.")
    spec = FEEDS[source_id]
    url = spec["url"]
    if source_id == "nvd_cve":
        end = now or datetime.now(timezone.utc)
        start = end - timedelta(days=2)
        url += "?" + urlencode({"pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                                "pubEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                                "resultsPerPage": MAX_PER_FEED})
    if source_id == "github_advisories":
        url += "?type=reviewed&per_page=100&sort=published&direction=desc&is_withdrawn=false"
    if source_id == "canada_alerts":
        url += "?feed=alerts_advisories&lang=en"
    if source_id == "otx_pulses":
        if not os.getenv("OTX_API_KEY"):
            raise ValueError("OTX_API_KEY is not configured.")
        url += "?page=1&limit=50"
    raw = fetch(url)
    if spec["format"] in ("global_incidents","breach_disclosures"):
        from core.incident_feed import parse_global_csv, parse_recent, incident_record_text
        html=raw.decode("utf-8",errors="replace")
        events=parse_global_csv(raw) if source_id=="global_incidents" else parse_recent(html)
        # Empty results can mean an unrecognized page layout; keep previous data and mark failed.
        if not events:raise ValueError("No recent supported disclosures returned; retained data unchanged.")
        records=[]
        for event in events:
            record=_record(source_id,event["url"]+"|"+event["title"]+"|"+event["reported"],event["title"],incident_record_text(event),
                           event["url"],event["reported"],url,{"geographic_disclosure":event})
            if record:records.append(record)
        return records,"Recent public disclosures, not live attack telemetry."
    if spec["format"] == "rss":
        return parse_rss(raw, source_id, url), None
    try:
        payload = json.loads(raw)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("Source returned invalid JSON.") from exc
    if source_id == "github_advisories":
        return parse_github(payload, url), "Bounded first page of reviewed advisories."
    if source_id == "cisa_kev":
        return parse_kev(payload), None
    if source_id == "otx_pulses":
        return parse_otx(payload, url), "Bounded first subscribed-pulse page; no full history."
    records = parse_nvd(payload, url)
    total = payload.get("totalResults", len(records))
    warning = f"NVD returned the first {MAX_PER_FEED} of {total} records in this two-day window." if isinstance(total, int) and total > MAX_PER_FEED else None
    return records, warning


def _connect(path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE IF NOT EXISTS records (id TEXT PRIMARY KEY, source_id TEXT NOT NULL, published_at TEXT, last_seen TEXT NOT NULL, payload TEXT NOT NULL, analysis TEXT NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS refreshes (source_id TEXT PRIMARY KEY, attempted_at TEXT NOT NULL, imported_count INTEGER NOT NULL, error TEXT, warning TEXT)")
    db.execute("CREATE TABLE IF NOT EXISTS refresh_history (id INTEGER PRIMARY KEY, source_id TEXT NOT NULL, attempted_at TEXT NOT NULL, imported_count INTEGER NOT NULL, error TEXT, warning TEXT)")
    return db


def persist_records(records, db_path=DB_PATH):
    from core.intelligence_nlp import analyze_record
    with closing(_connect(db_path)) as db, db:
        for record in records:
            analysis = analyze_record(record)
            db.execute(
                "INSERT INTO records (id,source_id,published_at,last_seen,payload,analysis) VALUES (?,?,?,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET published_at=excluded.published_at,last_seen=excluded.last_seen,payload=excluded.payload,analysis=excluded.analysis",
                (record["id"], record["source_id"], record["published_at"], _now(), json.dumps(record), json.dumps(analysis)),
            )
    return len(records)


def refresh_sources(source_ids=None, db_path=DB_PATH, fetch=fetch_bytes):
    results = []
    for source_id in (PUBLIC_FEEDS if source_ids is None else source_ids):
        if source_id not in FEEDS:
            raise ValueError("Choose a supported intelligence source.")
        try:
            try:
                records, warning = fetch_feed(source_id, fetch)
            except (TimeoutError,ValueError) as exc:
                if not isinstance(exc,TimeoutError) and str(exc) not in {"Provider HTTP 502","Provider HTTP 503","Provider HTTP 504","Provider connection failed or timed out."}:
                    raise
                import time
                time.sleep(1)
                records, warning=fetch_feed(source_id,fetch)
                warning="Recovered on retry. "+(warning or "")
            count = persist_records(records, db_path)
            error = None
        except (OSError, ValueError, RuntimeError, TypeError, KeyError, AttributeError) as exc:
            count, warning, error = 0, None, str(exc)[:500]
        with closing(_connect(db_path)) as db, db:
            at = _now()
            db.execute("INSERT INTO refresh_history(source_id,attempted_at,imported_count,error,warning) VALUES (?,?,?,?,?)", (source_id, at, count, error, warning))
            db.execute("INSERT INTO refreshes VALUES (?,?,?,?,?) ON CONFLICT(source_id) DO UPDATE SET attempted_at=excluded.attempted_at,imported_count=excluded.imported_count,error=excluded.error,warning=excluded.warning",
                       (source_id, at, count, error, warning))
        results.append({"source_id": source_id, "name": FEEDS[source_id]["name"], "count": count, "error": error, "warning": warning})
    return results


def list_records(db_path=DB_PATH, limit=300):
    with closing(_connect(db_path)) as db, db:
        rows = db.execute("SELECT payload,analysis FROM records ORDER BY published_at DESC, last_seen DESC LIMIT ?", (min(max(int(limit), 1), 1000),)).fetchall()
    from core.intelligence_nlp import analyze_record
    records = [json.loads(payload) for payload, _ in rows]
    return [{"record": record, "analysis": analyze_record(record)} for record in records]


def source_status(db_path=DB_PATH):
    with closing(_connect(db_path)) as db, db:
        rows = db.execute("SELECT source_id,attempted_at,imported_count,error,warning FROM refreshes").fetchall()
        result = {}
        for r in rows:
            last = db.execute("SELECT attempted_at FROM refresh_history WHERE source_id=? AND error IS NULL AND imported_count>0 ORDER BY id DESC LIMIT 1", (r[0],)).fetchone()
            count = db.execute("SELECT COUNT(*) FROM records WHERE source_id=?", (r[0],)).fetchone()[0]
            result[r[0]] = {"attempted_at": r[1], "imported_count": r[2], "error": r[3], "warning": r[4],
                            "last_success": last[0] if last else (r[1] if not r[3] and r[2] > 0 else None), "stored_count": count}
    return result


def geographic_records(db_path=DB_PATH):
    with closing(_connect(db_path)) as db:
        rows=db.execute("SELECT payload FROM records WHERE source_id IN (?,?) ORDER BY published_at DESC,last_seen DESC LIMIT 500",("global_incidents","breach_disclosures")).fetchall()
    return [json.loads(r[0]) for r in rows]

def lookup_record(record_id, db_path=DB_PATH):
    with closing(_connect(db_path)) as db:
        row=db.execute("SELECT payload FROM records WHERE id=?",(record_id,)).fetchone()
    if row is None:return None
    from core.intelligence_nlp import analyze_record
    record=json.loads(row[0])
    return {"record":record,"analysis":analyze_record(record)}
