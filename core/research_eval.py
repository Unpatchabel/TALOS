"""Frozen corpus, independent annotations and comparative evaluation.
No assumed ground truth or seeded performance scores.
"""
from collections import defaultdict
from datetime import datetime,timezone
from hashlib import sha256
from pathlib import Path
import csv
import io
import json
import random
from core.intelligence_nlp import TAXONOMY, analyze_record
from core.local_ai import generate, LocalAIError, evidence_passages, source_fingerprint, DEFAULT_MODEL, PROMPT_VERSION
from core.hybrid_intelligence import hybrid_review

LABELS=tuple(TAXONOMY)
ENTITY_FIELDS=("cves","attack_ids_mentioned","actor_mentions","sector_mentions","vector_mentions","impact_mentions")
MAX_CORPUS=250
# Real development examples already reviewed/tuned in this project. Exclude
# all shared-CVE records to prevent the held-out corpus leaking these cases.
DEVELOPMENT_CVES=frozenset({
    "CVE-2026-146857","CVE-2026-146859","CVE-2026-146868","CVE-2026-146879",
    "CVE-2026-146888","CVE-2026-155111","CVE-2026-155112","CVE-2026-155117",
    "CVE-2026-136173",
})


def record_digest(record):
    return sha256(json.dumps(record,ensure_ascii=True,sort_keys=True,separators=(",",":")).encode()).hexdigest()


def freeze_corpus(items, limit=100):
    """Round-robin by source, de-duplicate matching CVEs and identical text.
    This is a selected sample, NOT random or necessarily representative.
    """
    pilot=json.loads(Path(__file__).with_name("pilot_exclusions.json").read_text())
    groups=defaultdict(list)
    excluded=0
    for item in items:
        r=item["record"]
        if (r["id"] in pilot["ids"] or sha256(r["text"].casefold().encode()).hexdigest() in pilot["texts"]
            or set(r.get("cve_ids",[])).intersection(pilot["cves"]) or set(r.get("cve_ids",[])) & DEVELOPMENT_CVES):
            excluded+=1
            continue
        groups[r["source_id"]].append(r)
    kept=[]; seen_ids=set(); seen_cves=set(); seen_text=set()
    limit=min(max(int(limit),1),MAX_CORPUS)
    while groups and len(kept)<limit:
        for source in sorted(list(groups)):
            if not groups[source]:
                del groups[source]; continue
            r=groups[source].pop(0)
            cves=set(r.get("cve_ids",[]))
            body=sha256((r["title"]+" "+r["text"]).casefold().encode()).hexdigest()
            if r["id"] in seen_ids or cves & seen_cves or body in seen_text: continue
            kept.append({"record":r,"record_sha256":record_digest(r),"split":"test"})
            seen_ids.add(r["id"]); seen_cves.update(cves); seen_text.add(body)
            if len(kept)>=limit: break
    indices=list(range(len(kept))); random.Random(42).shuffle(indices)
    for i in indices[:len(kept)//4]: kept[i]["split"]="development"
    study_digest=sha256(json.dumps([(r["record_sha256"],r["split"]) for r in kept],separators=(",",":")).encode()).hexdigest()
    return {"type":"talos-v23-frozen-corpus","created_at":datetime.now(timezone.utc).isoformat(),"corpus_sha256":study_digest,
            "sampling":"round-robin by source; exclude known development CVEs; skip duplicate IDs, shared CVEs and identical text; fixed seed 42 split; sample is curated, not random",
            "pilot_exclusion": "V23 pilot IDs, body hashes and shared CVEs", "excluded_development_records":excluded, "excluded_development_cves":sorted(DEVELOPMENT_CVES),
            "labels":list(LABELS),"records":kept}


def validate_corpus(corpus):
    try:
        values=corpus["records"]
        if corpus["type"]!="talos-v23-frozen-corpus" or corpus["labels"]!=list(LABELS) or not isinstance(values,list) or not 1<=len(values)<=MAX_CORPUS:
            raise ValueError("Invalid corpus type, labels or size.")
        actual=sha256(json.dumps([(r["record_sha256"],r["split"]) for r in values],separators=(",",":")).encode()).hexdigest()
        if actual!=corpus["corpus_sha256"]: raise ValueError("Frozen study fingerprint changed.")
        ids=set()
        for row in values:
            r=row["record"]
            if r["id"] in ids or row["record_sha256"]!=record_digest(r) or row["split"] not in ("development","test"):
                raise ValueError("Duplicate record or changed frozen content.")
            for field in ("id","title","text","source","source_id","source_url","feed_url","published_at","retrieved_at"):
                if not isinstance(r[field],str): raise ValueError("Invalid record field.")
            if not isinstance(r["source_metadata"],dict) or not isinstance(r["cve_ids"],list):
                raise ValueError("Invalid record metadata.")
            if row["split"]=="test" and set(r["cve_ids"]) & DEVELOPMENT_CVES:
                raise ValueError("Known development CVE in held-out split. Freeze a new corpus for V23.1.")
            ids.add(r["id"])
    except (KeyError,TypeError,AttributeError) as exc:
        raise ValueError("Malformed frozen corpus.") from exc
    return values


def _cell(value):
    # Prevent formula injection when source strings are opened in a spreadsheet.
    value=str(value)
    return "'"+value if value.startswith(("=","+","-","@","\t","\r")) else value


def gold_template(corpus):
    out=io.StringIO(); writer=csv.writer(out)
    writer.writerow(["record_id","record_sha256","split","title","source",*LABELS,*ENTITY_FIELDS])
    for i,row in enumerate(validate_corpus(corpus)):
        r=row["record"]
        writer.writerow([r["id"],row["record_sha256"],row["split"],
                         _cell(r["title"]),_cell(r["source"]),*([""]*(len(LABELS)+len(ENTITY_FIELDS)))])
    return out.getvalue()


def run_benchmark(corpus, model=DEFAULT_MODEL, *, rules_only=False, on_record=None, generator=generate):
    outputs=[]
    for row in validate_corpus(corpus):
        r=row["record"]; base=analyze_record(r)
        review=hybrid_review(r,base,evidence_passages(r).values())
        output={"record_id":r["id"],"record_sha256":row["record_sha256"],"rules":base["categories"],
                "rules_entities":base["entities"],"hybrid":review["categories"],"llm":None,
                "status":"not requested" if rules_only else "failed","error":None}
        if not rules_only:
            try:
                ai=generator(r,base,model,"Healthcare","Advanced")
                output.update({"llm":[c["label"] for c in ai["llm_output"]["category_hypotheses"]],
                               "hybrid":ai["hybrid"]["categories"],"status":"accepted",
                               "inference":ai["inference"],"ai_review":ai["hybrid"],"raw_llm_output":ai["llm_output"]})
            except LocalAIError as exc:
                output["error"]=str(exc)
        outputs.append(output)
        if on_record: on_record(output)
    return {"type":"talos-v23-benchmark","corpus_sha256":corpus["corpus_sha256"],"model":None if rules_only else model,"prompt_version":PROMPT_VERSION,"classifier_revision":"v23-rules-v4",
            "created_at":datetime.now(timezone.utc).isoformat(),"predictions":outputs,
            "note":"Raw LLM accepted means structural acceptance, not semantic correctness. Failures abstain; hybrid falls back to rules."}


def _prf(tp,fp,fn):
    return {"tp":tp,"fp":fp,"fn":fn,
            "precision":tp/(tp+fp) if tp+fp else None,
            "recall":tp/(tp+fn) if tp+fn else None,
            "f1":2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else None}


def _metric(pairs, universe):
    counts={label:[0,0,0] for label in universe}
    exact=0
    for gold,pred in pairs:
        exact+=gold==pred
        for label in universe:
            if label in gold and label in pred: counts[label][0]+=1
            elif label in pred: counts[label][1]+=1
            elif label in gold: counts[label][2]+=1
    per={k:_prf(*v) for k,v in counts.items()}
    supported=[v["f1"] for v in per.values() if v["f1"] is not None]
    return {"records":len(pairs),"micro":_prf(*(sum(v[i] for v in counts.values()) for i in range(3))),
            "macro_f1_supported":sum(supported)/len(supported) if supported else None,
            "exact_match":exact/len(pairs) if pairs else None,"per_label":per}


def _read_csv(raw):
    try: return list(csv.DictReader(io.StringIO(raw.decode("utf-8-sig") if isinstance(raw,bytes) else raw)))
    except (UnicodeError,csv.Error) as exc: raise ValueError("Invalid CSV.") from exc


def evaluate_benchmark(corpus, benchmark, annotations, split="test"):
    frozen={x["record"]["id"]:x for x in validate_corpus(corpus)}
    try:
        if benchmark["type"]!="talos-v23-benchmark" or benchmark["corpus_sha256"]!=corpus["corpus_sha256"]: raise ValueError("Wrong prediction file type or different frozen corpus.")
        predictions={}
        for p in benchmark["predictions"]:
            rid=p["record_id"]
            if rid in predictions or rid not in frozen or p["record_sha256"]!=frozen[rid]["record_sha256"]:
                raise ValueError("Prediction references a duplicate, unknown or changed record.")
            for name in ("rules","hybrid","llm"):
                val=p[name]
                if name=="llm" and val is None: continue
                if not isinstance(val,list) or not set(val)<=set(LABELS): raise ValueError("Invalid prediction labels.")
            predictions[rid]=p
        if set(predictions)!=set(frozen): raise ValueError("Benchmark must cover the frozen corpus.")
        rows=_read_csv(annotations)
        seen=set(); pairs={k:[] for k in ("rules","llm","hybrid")}
        entity_counts={k:[0,0,0,0] for k in ENTITY_FIELDS}
        errors=[]; times=[]; support=defaultdict(int)
        llm_accepted=0; n=0
        for row in rows:
            rid=row["record_id"]
            if rid in seen or rid not in frozen or row["record_sha256"]!=frozen[rid]["record_sha256"]: raise ValueError("Annotation duplicate, unknown record or changed fingerprint.")
            seen.add(rid)
            if row["split"]!=frozen[rid]["split"]: raise ValueError("Annotation split differs from the frozen corpus.")
            if row["split"]!=split: continue
            if any(row[k] not in ("0","1") for k in LABELS): raise ValueError("All classification cells in the evaluated split must be manually filled with 0 or 1.")
            p=predictions[rid]; gold={k for k in LABELS if row[k]=="1"}; n+=1
            for label in gold: support[label]+=1
            seconds=(p.get("inference") or {}).get("seconds")
            if isinstance(seconds,(int,float)):times.append(seconds)
            for method in pairs:
                predicted=set(p[method] or [])
                if predicted!=gold and (method!="llm" or benchmark.get("model")):
                    errors.append(dict(record_id=rid,method=method,extra=sorted(predicted-gold),missed=sorted(gold-predicted)))
                pairs[method].append((gold,set(p[method] or [])))
            llm_accepted+=p["llm"] is not None
            for field in ENTITY_FIELDS:
                # Blank = not assessed. [] = reviewer explicitly verified no mentions.
                val=row.get(field,"").strip()
                if not val: continue
                gold_list=json.loads(val)
                if not isinstance(gold_list,list) or any(not isinstance(x,str) for x in gold_list): raise ValueError("Entity labels must be JSON arrays of strings or blank.")
                g={x.strip().casefold() for x in gold_list if x.strip()}
                pred={x.strip().casefold() for x in p["rules_entities"].get(field,[]) if x.strip()}
                c=entity_counts[field]; c[0]+=len(g&pred); c[1]+=len(pred-g); c[2]+=len(g-pred); c[3]+=1
        expected_ids={rid for rid,row in frozen.items() if row["split"]==split}
        if not expected_ids or not expected_ids<=seen or not n: raise ValueError("Include every frozen row in the selected split; no cherry-picking.")
        methods={k:_metric(v,LABELS) for k,v in pairs.items() if k!="llm" or benchmark.get("model") is not None}
        return {"label_support":{l:support[l] for l in LABELS},"errors":errors,
                "classifier_revision":benchmark.get("classifier_revision"),"model":benchmark.get("model"),
                "mean_recorded_seconds":sum(times)/len(times) if times else None,
                "timed_records":len(times),"split":split,"annotated_records":n,"corpus_records":len(frozen),
                "llm_structural_coverage":llm_accepted/n if benchmark.get("model") else None,
                "methods":methods,"entity_extraction":{k:{**_prf(*v[:3]),"assessed_records":v[3]} for k,v in entity_counts.items()},
                "note":"Reference labels supplied by user. Record annotation provenance separately. LLM failures count as abstention (empty predictions); hybrid falls back to rules. Macro F1 excludes labels with no gold or predicted positives. Fixed split and annotation quality matter; no claim of generalization."}
    except (KeyError,TypeError,AttributeError,json.JSONDecodeError) as exc:
        raise ValueError("Malformed prediction or annotation file.") from exc


def survey_template(report_ids):
    out=io.StringIO(); w=csv.writer(out)
    w.writerow(["response_id","report_id","role","realism_1_to_5","relevance_1_to_5","coherence_1_to_5","utility_1_to_5","accuracy_1_to_5","usability_1_to_5","feedback"])
    for rid in report_ids: w.writerow(["",rid,"","","","","","","",""])
    return out.getvalue()


def evaluate_survey(raw):
    rows=_read_csv(raw); seen=set(); practitioners=defaultdict(list); students=defaultdict(list)
    fields=("realism_1_to_5","relevance_1_to_5","coherence_1_to_5","utility_1_to_5")
    if rows and "accuracy_1_to_5" in rows[0]:fields+=("accuracy_1_to_5","usability_1_to_5")
    for row in rows:
        try:
            respondent=row["response_id"].strip(); report=row["report_id"].strip(); role=row["role"].strip().lower()
            values=[int(row[k]) for k in fields]
        except (KeyError,ValueError,AttributeError) as exc: raise ValueError("Survey rows require anonymous ID, report ID, role and ratings 1–5.") from exc
        key=(respondent,report)
        if (respondent in practitioners and role!="practitioner") or (respondent in students and role!="student") or not respondent or not report or key in seen or role not in ("practitioner","student") or not all(1<=x<=5 for x in values):
            raise ValueError("Invalid or duplicate survey response.")
        seen.add(key); (practitioners if role=="practitioner" else students)[respondent].append(values)
    # One vote per practitioner; a practitioner qualifies if mean realism >=4.
    def stats(group):
        n=len(group)
        return {"mean_per_respondent":{field:sum(sum(v[i] for v in vals)/len(vals) for vals in group.values())/n if n else None for i,field in enumerate(fields)},"respondents":n,"report_ratings":sum(map(len,group.values())),
                "realistic_or_highly_realistic_fraction":sum(sum(v[0] for v in vals)/len(vals)>=4 for vals in group.values())/n if n else None}
    return {"practitioners":stats(practitioners),"students":stats(students),
            "note":"Anonymous voluntary ratings; 4 or 5 = realistic/highly realistic. For multiple report ratings, use mean realism >=4 per respondent. Results are descriptive; do not invent reviewers."}
