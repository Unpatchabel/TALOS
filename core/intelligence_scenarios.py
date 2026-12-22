"""Create fictional training exercises while retaining a strict source-fact boundary."""

from datetime import datetime, timezone


SECTORS = ("Healthcare", "Finance", "Education", "Government", "Energy", "Small business")
DEPTHS = ("Beginner", "Advanced")


def build_intelligence_scenario(record, analysis, sector="Small business", depth="Beginner"):
    if sector not in SECTORS or depth not in DEPTHS:
        raise ValueError("Choose a supported sector and learning depth.")
    category = analysis["primary_category"]
    cves = analysis["entities"]["cves"]
    reference = ", ".join(cves[:3]) if cves else record["title"]
    opening = (
        f"It is Monday morning at a {sector.lower()} organization. Maya, the security analyst, "
        f"receives a public intelligence record titled ‘{record['title']}’ from {record['source']}. "
        f"Her colleague Alex asks whether the organization needs to act today. The public record refers to {reference}. "
        "Neither colleague has checked their own asset inventory or logs yet."
    )
    if category == "Unclassified":
        situation = (
            "Maya cannot confidently classify the source text from the available signals. She opens the original "
            "record, checks its date and scope, and asks Alex to identify the systems that might be relevant. "
            "A missing classifier label is an investigation task, not an all-clear."
        )
    else:
        situation = (
            f"The extraction pass marks {category.lower()} as a source-text signal. Maya treats that label as a "
            "search aid, not as evidence of a local incident. Alex checks the relevant asset owners while Maya "
            "looks for corroboration and records the exact source passage behind the label."
        )
    decision = (
        "By the afternoon, the operations lead asks for an update. Maya can now explain what the public source says, "
        "which systems still need to be checked, and what evidence would change the assessment. She must decide "
        "how to prioritize verification without claiming that the organization was attacked."
    )
    beginner = {
        "learning_goal": "Separate a public warning from proof of exposure or compromise.",
        "glossary": {
            "OSINT": "Information available from public sources; it does not describe your own systems by itself.",
            "CVE": "A public identifier for a disclosed vulnerability; it is not proof that your asset is affected.",
            "KEV": "CISA's catalog of vulnerabilities known to be exploited; local impact still requires checking.",
            "Evidence": "An observation with a source, time, and context that supports a specific claim.",
        },
        "tasks": ["Read the source passage and name what is known.",
                  "Ask the asset owner whether the relevant technology and version exist locally.",
                  "State one uncertainty and a safe next step in plain language."],
    }
    advanced = {
        "learning_goal": "Build a testable hypothesis with asset, telemetry, and ATT&CK evidence gates.",
        "tasks": ["Identify affected product/version conditions from the linked primary advisory before prioritizing.",
                  "Propose a bounded inventory query and relevant EDR, identity, network, or application log checks.",
                  "Document false positives, collection gaps, and timestamps; propose an ATT&CK technique only if behavior supports it.",
                  "Write a detection or response decision with evidence and explicit uncertainty."],
        "evidence_gate": "A category or CVE alone does not establish a MITRE ATT&CK technique, actor, or compromise.",
    }
    return {
        "type": "fictional_training_exercise",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "generation_method": "Deterministic templates informed by extracted source text; no LLM or trained model used.",
        "source_facts": {
            "record_id": record["id"], "title": record["title"], "source": record["source"],
            "source_url": record["source_url"], "feed_url": record["feed_url"],
            "published_at": record["published_at"], "retrieved_at": record["retrieved_at"],
            "source_text": record["text"], "cve_ids": record["cve_ids"],
            "source_metadata": record["source_metadata"],
        },
        "extraction": {
            "method": analysis["method"], "category_hypothesis": category,
            "categories": analysis["categories"], "entities": analysis["entities"],
            "evidence": analysis["evidence"], "interpretation": analysis["interpretation"],
        },
        "fictional_exercise": {
            "sector": sector, "depth": depth, "characters": ["Maya · security analyst", "Alex · IT colleague"],
            "scene": [opening, situation, decision],
            "learning": beginner if depth == "Beginner" else advanced,
            "decision_prompts": [
                "Which exact claim comes from the public record, and which claim remains a local hypothesis?",
                "What inventory or telemetry would confirm or rule out local exposure?",
                "What would you tell the operations lead now, and what finding would change your recommendation?",
            ],
            "instructor_notes": [
                "Strong answers cite the public source with its date and scope.",
                "Verify affected versions and local inventory before claiming exposure.",
                "Local compromise and attribution need independent evidence; state uncertainty explicitly.",
            ],
        },
        "limitations": "Training simulation. Classification is a rule-based hypothesis; source assertions do not verify local exposure, intrusion, actor attribution, or ATT&CK mapping.",
    }


# Instructor-owned fictional injects. These are never labeled observed source facts.
SECTOR_CONTEXT = {
    "Healthcare": ("Harborview Health", "patient scheduling and clinical communications", "clinical operations lead", "patient-care continuity"),
    "Finance": ("Meridian Credit", "payment processing and customer authentication", "fraud and compliance lead", "transaction continuity"),
    "Education": ("Cedar College", "student portal and learning systems", "registrar and campus IT lead", "student service continuity"),
    "Government": ("North District Services", "citizen service portal and staff identities", "service delivery lead", "public service continuity"),
    "Energy": ("Ridgeline Utilities", "corporate IT and dispatch communications", "operations safety lead", "safe service continuity"),
    "Small business": ("Juniper Services", "shared office applications and customer records", "business owner", "business continuity"),
}
CATEGORY_CONTEXT = {
    "Phishing": ("report of a suspicious message", "mail gateway and identity logs", "review sender and authentication context, check user reports"),
    "Ransomware": ("report of unexpected file changes", "endpoint alerts, backup status and file access audit records", "verify scope and protect recoverable backups"),
    "Malware": ("unverified endpoint alert", "endpoint detection and software inventory", "validate alert against approved software and isolate only under policy"),
    "DDoS": ("intermittent availability issue", "service health and aggregated network traffic", "compare traffic and service health with normal capacity"),
    "Supply Chain": ("vendor advisory", "software inventory, approved update records and vendor notices", "verify supplier and affected component"),
    "Insider Threat": ("report of unusual access", "access audit records and approved work context", "review with authorized privacy and HR stakeholders"),
    "Credential Attack": ("report of unusual sign-in activity", "identity authentication audit and MFA records", "verify account context and follow identity response policy"),
    "Zero-Day Exploit": ("new exploitation advisory", "asset inventory and relevant security alerts", "seek authoritative mitigations and validate applicability"),
    "Vulnerability Exploitation": ("vulnerability warning", "asset versions, administrative audit and relevant endpoint alerts", "verify applicability and check for corroborating indicators"),
    "Vulnerability Disclosure": ("vulnerability advisory", "asset inventory and change records", "verify affected versions and obtain vendor mitigation guidance"),
    "Unclassified": ("unclassified external warning", "asset inventory and relevant operational records", "clarify the source scope before choosing a response"),
}


def build_v23_scenario(record, analysis, sector="Small business", depth="Beginner", ai_result=None, related=None):
    from core.local_ai import evidence_passages, source_fingerprint
    from core.hybrid_intelligence import hybrid_review
    exercise = build_intelligence_scenario(record, analysis, sector, depth)
    if ai_result is not None:
        if ai_result["source"]["input_sha256"] != source_fingerprint(record) or ai_result["exercise_context"] != {"sector":sector,"depth":depth}:
            raise ValueError("AI result does not match source or exercise preferences.")
    review = ai_result["hybrid"] if ai_result else hybrid_review(record, analysis, evidence_passages(record).values())
    cats = review["categories"]
    category = analysis["primary_category"] if analysis["primary_category"] in cats else (cats[0] if cats else "Unclassified")
    org, systems, owner, continuity = SECTOR_CONTEXT[sector]
    alert, telemetry, check = CATEGORY_CONTEXT.get(category, CATEGORY_CONTEXT["Unclassified"])
    fiction = exercise["fictional_exercise"]
    exercise.update({"version":"23.5","hybrid_review":review,
                     "related_public_records":related or [],
                     "source_fingerprint":source_fingerprint(record)})
    exercise["generation_method"] = ("Source-conditioned defensive template with local LLM interpretation and independently checked category signals. AI prose is an unreviewed draft."
                                     if ai_result else "Deterministic source-conditioned template; no LLM used.")
    fiction.update({"title":f"{org} — {category} readiness exercise","classification":category,
                    "organization":org,"critical_services":systems,
                    "scene":[f"At {org}, Maya receives a public intelligence item: {record['title']}. The organization depends on {systems}.",
                             f"The team receives a {alert}. Maya is asked to review {telemetry}; Alex checks relevant owners and inventory. The team must verify the report.",
                             f"The {owner} asks for a decision that protects {continuity}. The team must {check} and document evidence before escalating."],
                    "injects":[{"stage":"Initial assessment","fictional_observation":f"An analyst receives a {alert}.",
                                "task":"Identify what the original public source actually supports."},
                               {"stage":"Evidence request","fictional_observation":f"The owner has not yet verified {telemetry}.",
                                "task":"Request the minimum appropriate telemetry and record what remains unknown."},
                               {"stage":"Decision","fictional_observation":f"The {owner} requires a defensible service-continuity recommendation.",
                                "task":"Make a conditional decision; explain what would justify escalation."}],
                    "indicators":{"public_identifiers":record.get("cve_ids",[]),"source_mentions":analysis["entities"],
                                  "fictional_note":"No invented live IPs, domains, hashes or verified local IoCs. CVEs are vulnerability identifiers, not evidence of compromise."},
                    "decision_prompts":[f"What is known about {record['title']}, and how does it relate to {systems}?",
                                        f"Which {telemetry} should be checked, and what benign explanation or collection gap could affect the conclusion?",
                                        f"What should the {owner} do now? Define a condition for escalation while protecting {continuity}."],
                    "instructor_notes":[f"Strong answers cite public evidence and distinguish hypothetical {alert} from local evidence.",
                                        f"Strong answers {check}; explain a missing observation and plausible benign explanation.",
                                        "Escalation must be conditional on corroboration, approved policy and service impact; no automatic compromise or actor attribution."],
                    "defensive_actions":[f"Verify source scope, affected assets and owners of {systems}.", f"Review {telemetry} within authorized access.",
                                         f"Coordinate with {owner}; preserve records and choose response according to confirmed findings and policy."],
                    "attack_candidates":review["attack_candidates"]})
    from core.v4 import simulation
    fiction["simulated_timeline"]=simulation(fiction,record,telemetry,owner,continuity)
    if depth == "Beginner":
        fiction["learning"]["tasks"] = ["Explain the alert in plain language.", f"Ask who owns {systems} and what records are available.",
                                        f"Explain what finding would justify notifying the {owner}."]
    else:
        fiction["learning"]["tasks"] = [f"Specify the evidence fields and time window needed from {telemetry}, and justify their relevance.",
                                        "Separate source assertions, version applicability, observed behavior and hypotheses; record detection gaps and false positives.",
                                        f"Write a documented triage, escalation and communication decision protecting {continuity}.",
                                        "Review any ATT&CK candidate against its cited behavior; decline unsupported mappings."]
    if ai_result:
        exercise["ai_research_output"] = ai_result
    exercise["limitations"] = "Training simulation; local compromise is not established. ATT&CK candidates and classifications need analyst review. AI drafts may contain unsupported statements."
    return exercise
