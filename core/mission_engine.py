"""Interactive defensive tabletop decisions over a sourced fictional exercise.

The grading rubric is deterministic, transparent and instructor-authored.
Scores assess choices, not free-text rationale or real incident readiness.
"""
from copy import deepcopy
from hashlib import sha256
from datetime import datetime, timezone
from core.intelligence_scenarios import CATEGORY_CONTEXT, SECTOR_CONTEXT


def mission_id(exercise):
    return sha256((exercise["source_fingerprint"]+"|"+exercise["generated_at"]).encode()).hexdigest()[:16]


def stages(exercise):
    f=exercise["fictional_exercise"]
    category=f["classification"]
    _,telemetry,check=CATEGORY_CONTEXT.get(category,CATEGORY_CONTEXT["Unclassified"])
    _,systems,owner,continuity=SECTOR_CONTEXT[f["sector"]]
    cases=[
        {"name":"Assess","question":"What can you responsibly conclude from the public intelligence?",
         "inject":f["scene"][0], "choices":[
             ("verify","Log the public assertion; verify local scope before declaring an incident.",True,"Correct: a sourced warning establishes a hypothesis, not compromise. Document source date, asset applicability and uncertainty."),
             ("dismiss","Treat the alert as irrelevant until a local incident is confirmed.",False,"Too passive. A public warning can justify proportionate verification before any local compromise is established."),
             ("confirm","Treat every mentioned product as compromised and announce an incident.",False,"This overstates evidence. A public warning alone cannot establish your assets or local compromise.")]},
        {"name":"Investigate","question":f"Which evidence request best supports assessment of {systems}?",
         "inject":f["scene"][1], "choices":[
             ("bounded",f"Request {telemetry}; record time range, owners, coverage and gaps.",True,f"Correct: request relevant authorized data, {check}, and distinguish missing coverage from absence of evidence."),
             ("all","Collect every available log and postpone scoping until the review is complete.",False,"Unfocused collection delays the decision and may exceed authorization. Prioritize relevant evidence, owners and time windows."),
             ("one","Rely on the original advisory alone; skip a review of local records.",False,"Source facts do not establish local applicability. Confirm relevant asset and telemetry evidence.")]},
        {"name":"Decide","question":f"What should you recommend to the {owner}?",
         "inject":f["scene"][2], "choices":[
             ("conditional",f"Communicate verified facts and gaps; define escalation conditions and protect {continuity}.",True,"Correct: choose a proportionate authorized response, document supporting evidence and coordinate with the service owner."),
             ("freeze","Suspend all affected business services indefinitely before corroboration.",False,"A blanket disruption without evidence or approved policy may harm service continuity. Coordinate a proportionate response."),
             ("wait","Wait for complete certainty before sharing even a preliminary update.",False,"Uncertainty is not a reason to withhold a bounded update. State verified facts and define what would change the recommendation.")]}
    ]
    if f["depth"]=="Advanced":
        cases[0]["question"]="Which triage disposition is defensible with the current evidence?"
        cases[0]["inject"]+=" Exercise update: the asset inventory owner has not yet verified whether the affected technology is deployed."
        cases[0]["choices"][1]=("dismiss","Close the triage as unsubstantiated because no local alert has been correlated.",False,"No correlated alert is not proof of absence. Keep a bounded verification task open until coverage and applicability are reviewed.")
        cases[0]["choices"][2]=("confirm","Escalate as confirmed compromise on the basis of a public advisory and operational importance.",False,"Operational importance can justify urgent verification, not a finding of compromise. Separate source assertions from local evidence.")
        cases[1]["inject"]+=" Exercise update: one expected log source has an unverified retention gap. No local event data is supplied."
        cases[1]["question"]="Which scoped evidence plan would best support a defensible finding?"
        cases[1]["choices"][1]=("all","Request a complete unfiltered log export before confirming asset scope or retention coverage.",False,"First scope authorized evidence around asset ownership, source-specific behavior and retention; document coverage gaps.")
        cases[1]["choices"][2]=("one","Use a negative alert search as the deciding criterion without checking ingestion coverage.",False,"A negative search is ambiguous if the relevant data was not collected. Validate inventory, coverage and a bounded search window.")
        cases[2]["inject"]+=" Exercise update: an approved maintenance window is pending and operational leadership needs a decision now."
        cases[2]["choices"][1]=("freeze","Recommend immediate blanket service suspension without confirming applicability or approved exception conditions.",False,"Urgent actions should be proportionate, authorized and tied to evidence, especially where service continuity matters.")
        cases[2]["choices"][2]=("wait","Delay the preliminary update until all data gaps are resolved.",False,"Communicate what is known now, unknowns and a time-bounded next review. Escalate conditionally when evidence warrants it.")
    # Deterministic rotation per mission and stage, independent of answer state.
    if f.get("simulated_timeline"):
        cases[1]["choices"][0]=("bounded",f"Compare {telemetry} during the case window with maintenance and ownership records. Flag any collection gaps.",True,f"Check timestamps and coverage before interpreting missing events. To protect {continuity}, ask the {owner} to confirm exceptions.")
        cases[2]["choices"][0]=("conditional",f"Use the review window to {check}. Agree on escalation criteria with the {owner}.",True,f"Record who can authorize changes and how to protect {continuity}. Escalate if local observations corroborate the warning.")
    for i,stage in enumerate(cases):
        shift=int(sha256(f"{mission_id(exercise)}:{i}".encode()).hexdigest()[:4],16)%len(stage["choices"])
        stage["choices"]=stage["choices"][shift:]+stage["choices"][:shift]
    return cases


def new_attempt(exercise):
    return {"mission_id":mission_id(exercise),"started_at":datetime.now(timezone.utc).isoformat(),"answers":[]}


def submit_decision(exercise, attempt, choice_id, rationale=""):
    if attempt.get("mission_id")!=mission_id(exercise):
        raise ValueError("Training attempt does not match this exercise.")
    result=deepcopy(attempt)
    items=stages(exercise)
    i=len(result["answers"])
    if i>=len(items):
        raise ValueError("All decisions have already been submitted.")
    answer=next((a for a in items[i]["choices"] if a[0]==choice_id),None)
    if answer is None: raise ValueError("Select a valid decision.")
    if not isinstance(rationale,str) or len(rationale)>1000:
        raise ValueError("Rationale must be at most 1,000 characters.")
    result["answers"].append({"stage":items[i]["name"],"choice_id":answer[0],"choice":answer[1],
                              "correct":answer[2],"feedback":answer[3],"rationale":rationale.strip()})
    if len(result["answers"])==len(items):
        result["completed_at"]=datetime.now(timezone.utc).isoformat()
    return result


def assessment(exercise,attempt):
    if attempt.get("mission_id")!=mission_id(exercise):
        raise ValueError("Training attempt does not match this exercise.")
    return {"correct":sum(bool(a["correct"]) for a in attempt["answers"]),
            "answered":len(attempt["answers"]),"total":len(stages(exercise)),
            "complete":len(attempt["answers"])==len(stages(exercise)),
            "rubric":"Training choices only; not a measure of model accuracy or real operational readiness."}
