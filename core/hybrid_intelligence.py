"""Conservative evidence gates, local reference retrieval, and research outputs.
A supported signal is not an independently verified event. No automated action.
"""
from functools import lru_cache
from pathlib import Path
import json
import re
from core.intelligence_nlp import TAXONOMY, affirmed, category_affirmed

# Alternative phrasing checked independently of the main baseline. AI-only
# labels without these or exact rule evidence are kept as unaccepted hypotheses.
ADDITIONAL = {
    "Phishing": (r"\b(?:fraudulent|fake|spoofed) (?:login|sign.in) (?:page|portal)\b",),
    "Ransomware": (r"\bfiles (?:were |are )?encrypted.{0,120}\bransom\b",),
    "Supply Chain": (r"\b(?:tampered|poisoned|trojanized) (?:software|package|dependency|update)\b",),
    "Insider Threat": (r"\b(?:employee|contractor) (?:deliberately|intentionally) (?:stole|disclosed|misused)\b",),
    "Credential Attack": (r"\b(?:reused|stolen) passwords (?:were |are )?used\b",),
    "DDoS": (r"\b(?:flood of traffic|traffic flood).{0,100}\b(?:distributed|botnet)\b",),
    "Malware": (r"\b(?:malicious|unauthorized) executable\b",),
    "Vulnerability Exploitation": (r"\b(?:confirmed|observed) exploitation\b",),
}
FIELD_PATTERNS = {
    "prerequisites": r"\b(?:authenticated|unauthenticated|administrative privileges|administrator privileges|local access|user interaction|remote attacker)\b",
    "potential_impact": r"\b(?:execute arbitrary (?:code|(?:operating system |OS )?commands)|arbitrary (?:code|command) execution|data (?:exposure|theft|exfiltration)|service disruption|confidentiality, integrity, and availability|privilege escalation|denial of service)\b",
    "mitigation": r"\b(?:required action|apply (?:the )?(?:(?:vendor|available|necessary|recommended|latest|security) )?(?:mitigations|patches|updates)|(?:install|deploy) (?:the )?(?:(?:available|necessary|recommended|latest|security) )?(?:patches|updates)|update to|upgrade to|discontinue use|vendor instructions)\b",
    "version_mentions": r"\b(?:version(?:s)?\s+(?:prior to |before |through |up to )?v?\d+(?:\.\d+){1,4}(?:[-\w]+)?|(?:prior to|before|through)\s+v?\d+(?:\.\d+){1,4})\b",
}
# Deliberately narrow behavior-to-technique candidates; the actual identifier,
# title, tactics and reference must exist in the bundled ATT&CK dataset.
BEHAVIOR_MAP = {
    "T1566": r"\b(?:phishing email|spear[ -]?phishing email|malicious email attachment)\b",
    "T1486": r"\b(?:ransomware (?:encrypts|encrypted|encrypting) (?:files|data)|files (?:were )?encrypted.{0,100}\bransom)\b",
    "T1110.004": r"\bcredential stuffing\b",
    "T1110.003": r"\bpassword spray(?:ing)?\b",
}
@lru_cache(maxsize=1)
def attack_index():
    file = Path(__file__).resolve().parent.parent / "data" / "enterprise-attack.json"
    records = json.loads(file.read_text(encoding="utf-8"))["objects"]
    index = {}
    for obj in records:
        if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack" and re.fullmatch(r"T\d{4}(?:\.\d{3})?", ref.get("external_id", "")):
                tid = ref["external_id"]
                index[tid] = {"id":tid, "name":obj["name"], "tactics":[p["phase_name"] for p in obj.get("kill_chain_phases",[])],
                              "url":"https://attack.mitre.org/techniques/"+tid.replace(".","/")+"/",
                              "modified":obj.get("modified")}
    return index


def _supports(label, quote):
    return any(category_affirmed(label,quote, m.start(), m.end()) for pat in (*TAXONOMY.get(label, ()), *ADDITIONAL.get(label, ()))
               for m in re.finditer(pat, quote, re.I))


def mappings(passages):
    index = attack_index()
    found = {}
    for passage in passages:
        quote = passage["quote"]
        for m in re.finditer(r"\bT\d{4}(?:\.\d{3})?\b", quote):
            tid = m.group()
            if tid in index and tid not in found:
                found[tid] = {**index[tid],"status":"source mentions identifier; review behavior", "evidence":passage}
        for tid, pattern in BEHAVIOR_MAP.items():
            if tid in index and tid not in found and any(affirmed(quote,m.start(),m.end()) for m in re.finditer(pattern,quote,re.I)):
                found[tid] = {**index[tid],"status":"behavior-based candidate; analyst review required","evidence":passage}
    return list(found.values())[:12]


def extract_fields(record, passages, baseline):
    fields = {}
    for name, pattern in FIELD_PATTERNS.items():
        fields[name] = [{"mention":m.group(), "evidence":p, "status":"source mention; verify applicability"}
                        for p in passages for m in re.finditer(pattern,p["quote"],re.I)][:12]
    fields["product_metadata"] = {k:record.get("source_metadata",{}).get(k)
                                 for k in ("vendor","product","cve_id","ghsa_id")
                                 if record.get("source_metadata",{}).get(k)}
    if record.get("source_metadata",{}).get("known_exploited") is True:
        fields["exploitation_status"] = "source metadata asserts known exploitation"
    elif "Vulnerability Exploitation" in baseline["categories"]:
        fields["exploitation_status"] = "source text contains an affirmative exploitation signal; review context"
    else:
        fields["exploitation_status"] = "not established in extracted source evidence"
    fields["entities"] = baseline["entities"]
    return fields


def hybrid_review(record, baseline, passages, llm=None):
    passages = list(passages)
    rules = set(baseline["categories"])
    from core.v4 import contextual_hold, GUIDE
    held={x: contextual_hold(record,x) for x in rules if contextual_hold(record,x)}
    accepted = rules-set(held)
    judgments = []
    for item in (llm or {}).get("category_hypotheses",[]):
        label = item["label"]
        evidence = item["evidence"]
        supported = _supports(label,evidence["quote"]) and not contextual_hold(record,label)
        # Keep KEV metadata and cited-passage support separate. Baseline
        # retention does not turn a conditional passage into actual behavior.
        if supported:
            accepted.add(label)
        judgments.append({"label":label,"evidence":evidence,
                          "status":"retained evidence signal" if supported else "unaccepted AI hypothesis",
                          "reason":"Independent phrase check matched; semantic review remains required." if supported else
                                   "Cited passage does not meet independent category support rules.",
                          "retained_by_hybrid":label in accepted})
    # Always provide an extractive synopsis of actual source text. Raw AI prose
    # is retained for review but is never substituted for source facts.
    facts = extract_fields(record,passages,baseline)
    if "Vulnerability Exploitation" in held:
        facts["exploitation_status"]="Conflicting text • manual review required"
    facts["model_exact_mentions"] = [m for m in (llm or {}).get("model_entity_mentions",[]) if m["status"]=="exact source mention; role requires review"]
    chosen = []
    for p in passages:
        if p["field"] == "text" and (len(chosen) < 2 or any(
                re.search(pattern,p["quote"],re.I) for pattern in FIELD_PATTERNS.values())):
            chosen.append(p)
    candidates=mappings(passages)
    for candidate in candidates:
        candidate["review_guide"]=GUIDE.get(candidate["id"],"Review the cited behavior against the technique description and relevant authorized logs before selecting controls.")
    return {"held_for_review":held,"method":"v4 conservative hybrid: rules + independently supported AI hypotheses; not a calibrated probability",
            "categories":[label for label in TAXONOMY if label in accepted],
            "ai_judgments":judgments, "rule_only":sorted(rules-{i["label"] for i in judgments}),
            "source_synopsis":chosen[:5], "structured_fields":facts,
            "attack_candidates":candidates,
            "review_required":True,
            "limitations":"Rules may miss paraphrases or mishandle context. Exact passages and ATT&CK candidates do not establish factual entailment, local exposure, or attribution."}


def related_records(record, items, limit=5):
    cves = set(record.get("cve_ids",[]))
    if not cves:
        return []
    matches = []
    for item in items:
        other = item["record"]
        common = cves.intersection(other.get("cve_ids",[]))
        if other["id"] != record["id"] and common:
            matches.append({"record_id":other["id"],"title":other["title"],"source":other["source"],
                            "source_url":other["source_url"],"published_at":other.get("published_at"),
                            "shared_cves":sorted(common),"excerpt":other["text"][:600],
                            "status":"related source, not independent confirmation"})
    return matches[:limit]
