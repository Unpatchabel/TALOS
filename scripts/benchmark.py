"""Freeze real records and benchmark locally installed models without paid APIs."""
import argparse
import json
from pathlib import Path
from core.intelligence_feed import list_records
from core.local_ai import DEFAULT_MODEL
from core.research_eval import freeze_corpus,gold_template,run_benchmark,evaluate_benchmark

def write_new(path, value):
    p=Path(path); p.parent.mkdir(parents=True,exist_ok=True)
    with p.open("x",encoding="utf-8",newline="") as f:
        f.write(value if isinstance(value,str) else json.dumps(value,indent=2,ensure_ascii=True))
    print("Saved:",p)

def main():
    ap=argparse.ArgumentParser(description=__doc__); subs=ap.add_subparsers(dest="command",required=True)
    prep=subs.add_parser("prepare"); prep.add_argument("--limit",type=int,default=20); prep.add_argument("--prefix",default="reports/study-v23")
    prep.add_argument("--exclude",action="append",default=[])
    run=subs.add_parser("run");run.add_argument("--corpus",required=True);run.add_argument("--model",default=DEFAULT_MODEL);run.add_argument("--rules-only",action="store_true");run.add_argument("--output",required=True)
    ev=subs.add_parser("evaluate");ev.add_argument("--corpus",required=True);ev.add_argument("--predictions",required=True);ev.add_argument("--annotations",required=True);ev.add_argument("--split",choices=["test","development"],default="test");ev.add_argument("--output",required=True)
    a=ap.parse_args()
    try:
        if a.command=="prepare":
            items=list_records(limit=1000)
            from core.research_eval import validate_corpus
            for prior in a.exclude:
                rows=validate_corpus(json.loads(Path(prior).read_text(encoding="utf-8-sig")))
                ids={x["record"]["id"] for x in rows}
                cves={v for x in rows for v in x["record"]["cve_ids"]}
                bodies={x["record"]["text"].casefold() for x in rows}
                items=[x for x in items if x["record"]["id"] not in ids and not cves.intersection(x["record"]["cve_ids"]) and x["record"]["text"].casefold() not in bodies]
            corpus=freeze_corpus(items,a.limit)
            corpus["excluded_prior_files"]=[Path(x).name for x in a.exclude]
            if not corpus["records"]: raise ValueError("Refresh public records first.")
            if Path(a.prefix+"-corpus.json").exists() or Path(a.prefix+"-gold.csv").exists(): raise ValueError("Study paths already exist. Choose a new prefix.")
            write_new(a.prefix+"-corpus.json",corpus);write_new(a.prefix+"-gold.csv",gold_template(corpus))
        else:
            corpus=json.loads(Path(a.corpus).read_text(encoding="utf-8-sig"))
            if Path(a.output).exists(): raise ValueError("Output already exists. Choose a new output path.")
            if a.command=="run":
                def progress(r): print(r["record_id"],r["status"],r.get("error") or "",flush=True)
                value=run_benchmark(corpus,a.model,rules_only=a.rules_only,on_record=progress)
            else: value=evaluate_benchmark(corpus,json.loads(Path(a.predictions).read_text(encoding="utf-8-sig")),Path(a.annotations).read_bytes(),a.split)
            write_new(a.output,value)
    except (ValueError,OSError) as exc:
        ap.exit(2,str(exc)+"\n")

if __name__=="__main__":main()
