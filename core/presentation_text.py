"""Presentation copy only; original source text and research evidence stay intact."""
import re

def display_text(value):
    s = str(value)
    s = re.sub(r"\s*\(fictional\)", "", s, flags=re.I)
    s = re.sub(r"\bAOTIS\s*[/–-]\s*TALOS\b", "TALOS", s, flags=re.I)
    s = re.sub(r"\bAOTIS\b", "TALOS", s, flags=re.I)
    s = re.sub(r"\bfictional\b", "simulated", s, flags=re.I)
    return s

def simulation_text(value):
    """Remove narrative boilerplate, retaining the simulation designation in headings."""
    s = str(value)
    s = re.sub(r"\s*\(fictional\)", "", s, flags=re.I)
    s = re.sub(r"\bfictional\s+", "", s, flags=re.I)
    return display_text(s)

def sentence_evidence(text, limit=4):
    """Use whole source sentences, never invent a summary or trim mid-word."""
    sentences = re.split(r"(?<=[.!?])\s+(?=[A-Z0-9])", str(text).strip())
    return [s.strip() for s in sentences if s.strip()][:limit]

def technical_context(fields, name):
    values = list(dict.fromkeys(str(v["mention"]).strip() for v in fields.get(name,[]) if v.get("mention")))
    return "; ".join(values)

def report_for_export(report):
    """Presentation schema, not a benchmark/prediction format. Preserve source quotes."""
    aliases={"fictional_exercise":"simulation_exercise","fictional_observation":"simulated_observation",
             "fictional_note":"simulation_note","fictional_scenario":"simulation_scenario"}
    raw_keys={"source_facts","source_text","quote","excerpt","source","source_synopsis","evidence"}
    def walk(value,story=False):
        if isinstance(value,dict):
            result={}
            for key,val in value.items():
                if key in raw_keys:
                    result[key]=val
                elif key=="type" and val=="fictional_training_exercise":
                    result[key]="training_simulation"
                else:
                    result[aliases.get(key,key)]=walk(val,story or key in ("fictional_exercise","fictional_scenario"))
            return result
        if isinstance(value,list):return [walk(v,story) for v in value]
        return simulation_text(value) if isinstance(value,str) and story else display_text(value) if isinstance(value,str) else value
    return walk(report)


def source_brief(record):
    """Short, attributed statements for display; never modify the source record.

    Handle the flattened Canadian advisory layout explicitly. For other
    records only show complete, reasonably short sentences, or the title.
    """
    raw = " ".join(str(record.get("text") or record.get("source_text") or "").split())
    title = str(record.get("title") or "Public intelligence record")
    advisory = re.search(
        r"\bAs of [A-Z][a-z]+ \d{1,2}, \d{4},\s+(.+?)\s+is affected by (a vulnerability|vulnerabilities)\b",
        raw, re.I)
    if advisory and re.search(r"\bSerial Number:\s*AV\d+-\d+", raw, re.I):
        product, issue = advisory.groups()
        lines = [f"{product} — {issue} reported."]
        # Extract only explicitly qualified version strings before the advice.
        after = raw[advisory.end():]
        scope = re.split(r"\b(?:The Cyber Centre|Update \d+|The vendor|Mitigation|References)\b", after, maxsplit=1, flags=re.I)[0]
        versions = list(dict.fromkeys(re.findall(
            r"\b(?:Prior to(?: or equal to)?|Earlier than)\s+\d+(?:\.\d+)+(?:[-.][A-Za-z0-9]+)*(?:\s+(?:HF|SP|Update|Build)\s*\d+)?(?:\s*\(\d+(?:\.\d+)+\))?", scope, re.I)))
        # Multiple products may have different affected versions. Preserve the
        # exact product-version associations in full source, not an ambiguous list.
        if versions and re.search(r"following product\s*:", scope, re.I):
            lines.append("Affected versions: " + "; ".join(versions[:8]) + ("; see advisory for more." if len(versions)>8 else "."))
        if re.search(r"\bapply (?:any |the )?necessary updates\b", raw, re.I):
            lines.append("Recommended action: review the vendor guidance and apply applicable updates as available.")
        return lines
    sentences = sentence_evidence(raw, 60)
    short = [s for s in sentences if 20 <= len(s) <= 250 and re.search(r"[.!?]$", s)
             and not re.match(r"(?:Serial Number:|Date:|Updated:|https?://)", s, re.I)]
    relevant = [s for s in short if re.search(r"affected|vulnerab|exploit|breach|incident|attack|patch|update|malware|phishing|ransomware", s, re.I)]
    return list(dict.fromkeys(relevant or short))[:2] or [title + ("" if title.endswith((".", "!", "?")) else "."),
        "See the original advisory for the detailed findings."]


def clean_attack_description(value):
    """Display MITRE prose without inline citation markers or markup URLs."""
    s = re.sub(r"\(Citation:[^)]*\)", "", str(value), flags=re.I)
    s = re.sub(r"\[([^\]\n]+)\]\(https?://[^)\s]+\)", r"\1", s)
    s = re.sub(r"[ \t]+([,.;:!?])", r"\1", s)
    return re.sub(r"[ \t]{2,}", " ", s).strip()


def clean_timeline(value):
    """Keep the scenario evidence; strip legacy decorative case identifiers."""
    return re.sub(r"^\d{2}:\d{2}\s*\|\s*Case\s+[0-9a-z]+\s*\|\s*", "", simulation_text(value), flags=re.I)
