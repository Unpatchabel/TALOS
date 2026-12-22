"""Generate transparent training exercises from sourced KEV records."""

from datetime import datetime, timezone


def assess_exposure(product_present="Unknown", affected_version="Unknown", exposure="Unknown", patch_state="Unknown"):
    """Summarize analyst-entered inventory claims without asserting compromise."""
    if product_present == "No" or affected_version == "No":
        status = "No known local exposure (analyst reported)"
    elif product_present == "Yes" and affected_version == "Yes" and patch_state == "Unpatched":
        status = "Potential exposure — prioritize verification"
    else:
        status = "Undetermined — verify inventory, affected versions, and remediation"
    return {
        "status": status,
        "product_present": product_present,
        "affected_version": affected_version,
        "network_exposure": exposure,
        "patch_state": patch_state,
        "provenance": "Analyst-entered assessment; not verified by CISA KEV",
    }


def add_analyst_mapping(exercise, technique, behavior, evidence_reference):
    """Attach an explicitly provisional mapping only with behavioral evidence."""
    if not technique or not behavior.strip() or not evidence_reference.strip():
        raise ValueError("An ATT&CK technique, observed behavior, and evidence reference are required.")
    exercise["analyst_mapping"] = {
        "technique_id": technique["id"],
        "technique_name": technique["name"],
        "tactics": technique["tactics"],
        "observed_behavior": behavior.strip(),
        "evidence_reference": evidence_reference.strip(),
        "provenance": "Analyst hypothesis based on entered evidence; not established by KEV",
    }
    return exercise


def build_kev_exercise(record, sector="technology", exposure_assessment=None, worksheet=None, decisions=None):
    """Keep CISA facts distinct from hypothetical organization context."""
    if not record.get("cve_id") or not record.get("source_url"):
        raise ValueError("A sourced KEV record is required.")
    return {
        "type": "training_exercise",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "title": f"Investigate exposure to {record['cve_id']}",
        "source_facts": {
            "source": record["source"],
            "source_url": record["source_url"],
            "data_url": record["data_url"],
            "catalog_released": record["catalog_released"],
            "date_added": record["date_added"],
            "cve_id": record["cve_id"],
            "vendor": record["vendor"],
            "product": record["product"],
            "vulnerability_name": record["name"],
            "description": record["description"],
            "required_action": record["required_action"],
            "ransomware_use": record["ransomware_use"],
        },
        "hypothetical_context": (
            f"A {sector} organization may use {record['vendor']} "
            f"{record['product']}. Its actual inventory and exposure are unknown. "
            "Treat this as a tabletop prompt, not a reported incident."
        ),
        "analyst_objectives": [
            f"Verify whether {record['vendor']} {record['product']} is present and affected by {record['cve_id']}.",
            "Check asset exposure, patch state, and any relevant detection guidance from the vendor.",
            "If exposure is confirmed, investigate relevant logs for exploitation evidence and document findings.",
            "Compare remediation with CISA's required action and vendor guidance.",
        ],
        "attack_mapping": None,
        "analyst_mapping": None,
        "exposure_assessment": exposure_assessment or assess_exposure(),
        "analyst_worksheet": worksheet or {
            "confirmed_cisa_facts": "See source_facts; these describe the catalog record, not this organization.",
            "unknowns": "Product presence, affected version, exposure, remediation, and local exploitation remain unverified.",
            "evidence_to_collect": "Asset inventory, vendor advisory, patch records, and relevant local logs.",
            "local_observations": "",
            "provenance": "Analyst-entered notes; no local claim is independently verified",
        },
        "decision_sequence": decisions or [],
        "mapping_note": "A KEV listing establishes known exploitation of a vulnerability, not the ATT&CK technique used in this organization. Map behavior only after supporting evidence is identified.",
        "limitations": "This feed alone does not establish that the organization uses the product, was attacked, or suffered an impact. No AI or NLP inference was used.",
    }
