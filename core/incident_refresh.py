"""One bounded refresh worker per running app, backed by the existing SQLite cache."""
import os
import threading
from datetime import datetime, timezone, date
from core.intelligence_feed import refresh_sources, geographic_records, source_status, DB_PATH

SOURCES=("global_incidents","breach_disclosures")
INTERVAL_SECONDS=600
_guard=threading.Lock()
_worker=None

def _refresh_loop():
    while True:
        try:
            refresh_sources(SOURCES)
        except Exception:
            # Database failures must not break startup or kill polling.
            import logging
            logging.getLogger(__name__).exception("Incident refresh could not complete")
        threading.Event().wait(INTERVAL_SECONDS)

def start_refresh():
    global _worker
    if os.environ.get("TALOS_DISABLE_BACKGROUND_REFRESH")=="1":return
    with _guard:
        if _worker is None or not _worker.is_alive():
            _worker=threading.Thread(target=_refresh_loop,name="talos-incident-refresh",daemon=True)
            _worker.start()

def incident_snapshot():
    """Round-robin country display allocation; no invented observations or coordinates."""
    today=datetime.now(timezone.utc).date()
    groups={}
    seen=set()
    for record in geographic_records():
        event=record.get("source_metadata",{}).get("geographic_disclosure")
        if not event:continue
        try:
            if not 0<=(today-date.fromisoformat(event["reported"])).days<=90:continue
        except (ValueError,KeyError):continue
        key=(event["title"].casefold(),event["country"],event["reported"])
        if key in seen:continue
        seen.add(key)
        groups.setdefault(event["country"],[]).append(dict(event,record_id=record["id"]))
    result=[]
    # Cap the number displayed per country so the map remains legible.
    for index in range(4):
        for country in groups:
            if len(groups[country])>index:result.append(groups[country][index])
            if len(result)>=100:break
        if len(result)>=100:break
    statuses=source_status()
    last=max((statuses.get(s,{}).get("last_success") or "" for s in SOURCES),default="")
    successful=sum(bool(statuses.get(s,{}).get("last_success")) for s in SOURCES)
    failed=sum(bool(statuses.get(s,{}).get("error")) for s in SOURCES)
    freshness=f"Last successful check {last[:16].replace('T',' ')} UTC" if last else "Waiting for first successful refresh"
    status=f"{len(result)} recent disclosures · {len({r['country'] for r in result})} countries · {freshness}"
    if failed:status+=f" · {failed} feed(s) unavailable; cached records retained"
    return result,status
