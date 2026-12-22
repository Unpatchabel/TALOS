"""Local review policy and deterministic exercise evidence."""
import re
from datetime import date

def general_discussion(record):
    text = record.get("title","")+" "+record.get("text","")
    return bool(record.get("source_id") not in ("github_advisories","nvd_cve","cisa_kev")
        and not record.get("cve_ids")
        and re.search(r"\b(research|methodology|vulnerability classes|overview|best practices|guidelines|awareness|how to assess|training course)\b",text,re.I)
        and not re.search(r"\b(CVE-\d+|affected|advisory|patched|disclosed|fixed in|versions? prior|exploited in the wild|contains a vulnerability)\b",text,re.I))

def contextual_hold(record,label):
    if label=="Vulnerability Disclosure" and general_discussion(record):
        return "General discussion without a specific advisory or observed flaw"
    text=record.get("title","")+". "+record.get("text","")
    if label=="Vulnerability Exploitation" and not record.get("source_metadata",{}).get("known_exploited"):
        if re.search(r"\b(?:no evidence of|cannot confirm|no reports of|not aware of|unconfirmed reports of) [^.]{0,50}exploit",text,re.I):
            return "Conflicting or uncertain exploitation language requires review"
    return ""

def matches(item,start,end,sectors,categories,status):
    r,a=item["record"],item["analysis"]
    if start or end:
        try: d=date.fromisoformat((r.get("published_at") or "")[:10])
        except ValueError: return False
        if (start and d<start) or (end and d>end):return False
    if sectors and not set(sectors).intersection(a["entities"]["sector_mentions"] or ["Unspecified"]):return False
    if categories and not set(categories).intersection(a["categories"] or ["Unclassified"]):return False
    state="KEV assertion" if r.get("source_metadata",{}).get("known_exploited") else ("Text signal" if "Vulnerability Exploitation" in a["categories"] and not contextual_hold(r,"Vulnerability Exploitation") else "Unconfirmed")
    return status=="All" or status==state

OBS={
"Phishing":"Two staff report the same message. The mail trace shows delivery, with no evidence of interaction.",
"Ransomware":"A shared folder shows a burst of file changes. The backup team also ran a restore.",
"Malware":"One workstation flagged an unfamiliar file. The software team is checking its release inventory.",
"DDoS":"Service latency has tripled during a promotion. Upstream traffic totals are delayed.",
"Supply Chain":"A component changed overnight. The release record lacks the supplier verification entry.",
"Insider Threat":"An access review found a large export. An approved month-end task may explain it.",
"Credential Attack":"An account has repeated failed sign-ins after a password reset. A legacy client remains active.",
"Zero-Day Exploit":"An advisory has no confirmed local version match. The owner requests interim safeguards.",
"Vulnerability Exploitation":"The inventory lists a possible product match. The patch ticket is still awaiting verification.",
"Vulnerability Disclosure":"A service owner reports a possible match. Inventory and change records disagree on the installed version."}

def simulation(f,record,telemetry,owner,continuity):
    return [
      f"Applicability to {f['critical_services']} is not yet confirmed. Assign an owner and record what the source actually asserts.",
      OBS.get(f["classification"],"A service ticket lacks asset details. Request the original observation.")+f" Compare {telemetry} during the relevant review period and document missing coverage.",
      f"The {owner} can grant a 15-minute review window. State what would trigger escalation, who can authorize action and how to maintain {continuity}."]
GUIDE={
"T1566":"Compare user reports with mail delivery and identity events. Review mail filtering with the messaging team.",
"T1486":"Compare file activity with approved restores. Verify protected backups and the recovery plan.",
"T1110.003":"Check failures across accounts and known clients. Review MFA and account protection policy.",
"T1110.004":"Review unusual sign-ins against normal device history. Check MFA coverage and credential reset procedures."}
