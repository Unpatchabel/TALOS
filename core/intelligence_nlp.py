"""Explainable text extraction and multi-label classification baseline.

This is rule-augmented NLP, not a trained model. All positive labels carry
matching source excerpts; absence of a match means unknown, not safe.
"""

import re


TAXONOMY = {
    "Ransomware": (r"\bransomware\b", r"\bransom note\b", r"\bencrypt(?:ed|ing|ion) (?:files|data|systems)\b"),
    "Phishing": (r"\b(?:spear[ -]?)?phishing\b", r"\bmalicious (?:email|attachment)\b", r"\bcredential harvesting\b"),
    "Malware": (r"\bmalware\b", r"\btrojan\b", r"\bbackdoor\b", r"\bmalicious (?:payload|loader)\b"),
    "DDoS": (r"\bddos\b", r"\bdistributed denial.of.service\b"),
    "Supply Chain": (r"\bsupply[ -]chain (?:attack|compromise)\b", r"\bcompromised (?:vendor|software) update\b", r"\bmalicious dependency\b"),
    "Insider Threat": (r"\binsider threat\b", r"\bmalicious (?:employee|insider)\b"),
    "Credential Attack": (r"\bcredential (?:theft|stealing|stuffing)\b", r"\bpassword spray(?:ing)?\b", r"\btoken theft\b"),
    "Vulnerability Exploitation": (r"\b(?:actively|currently|widely) exploited\b", r"\bexploitation in the wild\b", r"\bexploited in the wild\b", r"\b(?:confirmed|observed) exploitation\b", r"\b(?:attackers|actors) exploit(?:ed|ing)?\b"),
    "Zero-Day Exploit": (r"\bzero[ -]day (?:exploit(?:ation)?|attack)\b", r"\bexploited before (?:a |the )?(?:patch|fix|disclosure)\b"),
    "Vulnerability Disclosure": (r"\bvulnerabilit(?:y|ies)\b", r"\bremote code execution\b", r"\bsecurity (?:flaw|update|advisory)\b"),
}
SECTORS = {
    "Healthcare": r"\b(?:healthcare|hospital|health service)\b",
    "Finance": r"\b(?:banking|financial services|financial sector)\b",
    "Education": r"\b(?:universit(?:y|ies)|schools?|education sector)\b",
    "Government": r"\b(?:government|public sector|federal agenc(?:y|ies))\b",
    "Energy": r"\b(?:energy sector|power grid|electric utilit(?:y|ies))\b",
}
VECTORS = {
    "Email": r"\b(?:email attachment|phishing email|malicious email)\b",
    "Public-facing service": r"\b(?:internet-facing|public-facing|exposed server|vpn gateway)\b",
    "Software update": r"\b(?:software update|vendor update|dependency)\b",
    "Stolen credentials": r"\b(?:stolen credentials|compromised credentials|valid accounts)\b",
}
IMPACTS = {
    "Data exposure": r"\b(?:data (?:exfiltration|theft|leak|breach)|stolen data)\b",
    "Service disruption": r"\b(?:service disruption|outage|denial.of.service)\b",
    "Code execution": r"\b(?:remote code execution|arbitrary code execution|execute arbitrary (?:code|(?:operating system |OS )?commands))\b",
    "Encryption": r"\b(?:encrypt(?:ed|ing) (?:files|data|systems)|ransomware encryption)\b",
}
ACTOR_RE = re.compile(r"\b(?:APT\s?\d{1,3}|Lazarus Group|LockBit|Cl0p)\b", re.I)
ATTACK_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,19}\b", re.I)
NEGATED_EXPLOIT = re.compile(r"\b(?:no (?:evidence|reports?) of|not (?:known to be|yet|currently)|has not been)\s+(?:active\s+)?exploit", re.I)


# A limited local negation heuristic, not a semantic entailment model.
NEGATION = re.compile(r"\b(?:no (?:evidence|reports?|signs?) of|no confirmed|not (?:known to be |currently )?|without evidence of|never)\s+(?:[a-z]+\s+){0,2}$", re.I)
POST_NEGATION = re.compile(r"^\s+(?:(?:was|were|is|has been)\s+)?(?:not observed|not detected|ruled out|not confirmed)", re.I)


def affirmed(text, start, end):
    before = re.split(r"[.!?;\n]", text[max(0, start-100):start])[-1]
    after = text[end:end+55]
    return not (NEGATION.search(before) or POST_NEGATION.search(after))


# Keep conditional, negated and unresolved exploitation claims distinct from
# affirmative source reports. Limited clause-local heuristic, not entailment.
EXPLOIT_UNCERTAIN_BEFORE = re.compile(
    r"\b(?:may|might|could|can|would|potentially|possibly|not|never|whether|if|"
    r"no (?:evidence|reports?|signs?) of|unknown whether|unconfirmed|suspected)\b"
    r"[^,;.!?]{0,65}$", re.I)
EXPLOIT_UNCERTAIN_AFTER = re.compile(
    r"^\s*(?:\b(?:is|was|remains|are|were)\s+)?(?:unknown|unconfirmed|not confirmed|not established|not observed|not detected|possible)\b", re.I)


def exploitation_affirmed(text, start, end):
    if not affirmed(text, start, end):
        return False
    before = re.split(r"[.!?;\n]", text[max(0, start-100):start])[-1]
    after = text[end:end+60]
    return not (EXPLOIT_UNCERTAIN_BEFORE.search(before) or EXPLOIT_UNCERTAIN_AFTER.search(after))


def category_affirmed(label, text, start, end):
    return exploitation_affirmed(text,start,end) if label=="Vulnerability Exploitation" else affirmed(text,start,end)


def _matches(text, expression, label, kind):
    found = []
    for match in re.finditer(expression, text, re.I):
        if kind == "category" and not category_affirmed(label, text, match.start(), match.end()):
            continue
        if kind == "category" and label == "Vulnerability Exploitation":
            preceding = text[max(0, match.start() - 45):match.end() + 20]
            if NEGATED_EXPLOIT.search(preceding):
                continue
        snippet = " ".join(text[max(0, match.start() - 55):min(len(text), match.end() + 70)].split())
        found.append({"kind": kind, "label": label, "match": match.group(0), "excerpt": snippet})
    return found


def analyze_record(record):
    """Extract mentions and classify text without inventing attribution or local impact."""
    text = f"{record.get('title', '')}. {record.get('text', '')}"[:6500]
    evidence = []
    categories = {}
    for label, expressions in TAXONOMY.items():
        hits = [hit for expression in expressions for hit in _matches(text, expression, label, "category")]
        if hits:
            categories[label] = hits[:6]
            evidence.extend(hits[:3])
    if record.get("source_metadata", {}).get("known_exploited") is True:
        assertion = {"kind": "source assertion", "label": "Vulnerability Exploitation", "match": "CISA KEV listing",
                     "excerpt": "The source record is listed in CISA Known Exploited Vulnerabilities; this does not imply local exploitation."}
        categories.setdefault("Vulnerability Exploitation", []).append(assertion)
        evidence.append(assertion)
    entities = {"cves": sorted({value.upper() for value in CVE_RE.findall(text)} | set(record.get("cve_ids", []))),
                "attack_ids_mentioned": sorted(set(ATTACK_RE.findall(text))),
                "actor_mentions": sorted(set(ACTOR_RE.findall(text)), key=str.casefold),
                "sector_mentions": [], "vector_mentions": [], "impact_mentions": []}
    for field, lexicon in (("sector_mentions", SECTORS), ("vector_mentions", VECTORS), ("impact_mentions", IMPACTS)):
        for name, pattern in lexicon.items():
            hits = _matches(text, pattern, name, field)
            if hits:
                entities[field].append(name)
                evidence.extend(hits[:1])
    if record.get("source_id") in ("nvd_cve", "github_advisories"):
        label = "Vulnerability Disclosure"
        assertion = {"kind":"source assertion", "label":label, "match":"Public vulnerability advisory",
                     "excerpt":"The source is a vulnerability disclosure record; exploitation is not established by that fact."}
        categories.setdefault(label, []).append(assertion)
        evidence.append(assertion)
    from core.v4 import general_discussion
    if general_discussion(record):
        categories.pop("Vulnerability Disclosure",None)
        evidence=[e for e in evidence if e["label"]!="Vulnerability Disclosure"]
    labels = list(categories)
    # A specific attack category outranks the generic disclosure label; no automatic ATT&CK mapping.
    ranked = [label for label in labels if label != "Vulnerability Disclosure"]
    primary = (max(ranked, key=lambda label: (len(categories[label]), -list(TAXONOMY).index(label)))
               if ranked else (labels[0] if labels else "Unclassified"))
    return {
        "method": "Explainable phrase/entity rules v4 (not a trained AI model)",
        "primary_category": primary, "categories": labels,
        "signal_count": len(categories.get(primary, [])) if primary != "Unclassified" else 0,
        "entities": entities, "evidence": evidence[:25],
        "interpretation": "These are text mentions and source assertions, not verified attribution, targeting, compromise, or a calibrated risk score.",
        "unknowns": ["Affected assets and versions", "Local telemetry or compromise", "Whether the described behavior applies to your organization"],
    }
