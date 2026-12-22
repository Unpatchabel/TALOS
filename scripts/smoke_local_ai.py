"""Optional genuine local inference smoke test against an already-collected source record."""
import argparse
import json
import sys
from pathlib import Path
from core.intelligence_feed import list_records
from core.local_ai import generate, LocalAIError, DEFAULT_MODEL
from core.intelligence_scenarios import build_intelligence_scenario

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--query",default="Mitel MiCollab")
    ap.add_argument("--model",default=DEFAULT_MODEL)
    ap.add_argument("--output",default="reports/local-ai-smoke-v23.json")
    args=ap.parse_args()
    path=Path(args.output)
    if path.exists():
        print("Output file already exists. Choose a new --output path.",file=sys.stderr)
        return 2
    records=[item for item in list_records(limit=1000) if args.query.casefold() in item["record"]["title"].casefold()]
    if not records:
        print("No matching stored record. Refresh a public feed in TALOS first, then specify a matching --query.",file=sys.stderr)
        return 2
    item=records[0]
    record, analysis=item["record"],item["analysis"]
    print(f"Selected record: {record['title']}",flush=True)
    try:
        output=generate(record,analysis,args.model,"Healthcare","Advanced")
    except LocalAIError as exc:
        fallback=build_intelligence_scenario(record,analysis,"Healthcare","Advanced")
        print(f"FAIL: actual local AI output not accepted: {exc}",file=sys.stderr)
        print("Deterministic fallback available: "+fallback["generation_method"],file=sys.stderr)
        return 1
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open("x",encoding="utf-8") as out:
        json.dump(output,out,indent=2)
    print("PASS: structurally valid model output and source references; semantic review still required.")
    print("Hybrid classifications:",", ".join(output["hybrid"]["categories"]) or "Unclassified")
    print("AI-only judgments:",json.dumps(output["hybrid"]["ai_judgments"],indent=2))
    print(json.dumps(output["inference"],indent=2))
    print(f"Saved: {path}")
    return 0

if __name__=="__main__":
    raise SystemExit(main())
