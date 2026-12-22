"""Local persistent report archive. Never stores API keys or executes report text."""
from contextlib import closing
from pathlib import Path
from datetime import datetime, timezone
from hashlib import sha256
import json
import sqlite3
import io
import os
from core.presentation_text import display_text, simulation_text
from xml.sax.saxutils import escape

DB_PATH = Path(os.getenv("AOTIS_REPORT_DB", "data/reports.sqlite3"))


def _connect(path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE IF NOT EXISTS reports (id TEXT PRIMARY KEY,created TEXT NOT NULL,title TEXT NOT NULL,sector TEXT NOT NULL,category TEXT NOT NULL,payload TEXT NOT NULL)")
    return db


def save_report(exercise, path=DB_PATH):
    encoded = json.dumps(exercise, ensure_ascii=True, sort_keys=True)
    key = sha256(encoded.encode()).hexdigest()[:24]
    fiction = exercise["fictional_exercise"]
    with closing(_connect(path)) as conn, conn:
        conn.execute("INSERT OR IGNORE INTO reports VALUES (?,?,?,?,?,?)",
                     (key, datetime.now(timezone.utc).isoformat(), fiction["title"], fiction["sector"], fiction["classification"], encoded))
    return key


def list_reports(path=DB_PATH, limit=500):
    with closing(_connect(path)) as conn:
        rows = conn.execute("SELECT id,created,title,sector,category FROM reports ORDER BY created DESC LIMIT ?",(min(max(int(limit),1),500),)).fetchall()
    return [dict(zip(("id","created","title","sector","category"),row)) for row in rows]


def load_report(key, path=DB_PATH):
    with closing(_connect(path)) as conn:
        row = conn.execute("SELECT payload FROM reports WHERE id=?",(key,)).fetchone()
    if not row:
        raise ValueError("Report not found.")
    return json.loads(row[0])


def pdf_report(exercise):
    """Concise analyst handout. Detailed evidence and research data stay in JSON."""
    from reportlab.lib import colors
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.pagesizes import A4
    from reportlab.platypus import SimpleDocTemplate, Paragraph, KeepTogether
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from core.presentation_text import source_brief, technical_context
    from urllib.parse import urlparse

    font = "Helvetica"
    for candidate in [Path(os.environ.get("WINDIR","C:/Windows"))/"Fonts/arial.ttf",
                      Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf")]:
        if candidate.is_file():
            pdfmetrics.registerFont(TTFont("TalosReport", str(candidate)))
            font = "TalosReport"
            break
    bronze=colors.HexColor("#785328")
    styles={
        "body":ParagraphStyle("TalosBody",fontName=font,fontSize=10.5,leading=14.5,spaceAfter=5,textColor=colors.HexColor("#252321"),splitLongWords=True),
        "heading":ParagraphStyle("TalosHeading",fontName=font,fontSize=12,leading=16,spaceBefore=10,spaceAfter=5,textColor=bronze,keepWithNext=True),
        "title":ParagraphStyle("TalosTitle",fontName=font,fontSize=19,leading=24,spaceAfter=6,textColor=colors.HexColor("#252321"),keepWithNext=True),
        "meta":ParagraphStyle("TalosMeta",fontName=font,fontSize=9,leading=12,spaceAfter=7,textColor=colors.HexColor("#59534b"),splitLongWords=True),
        "bullet":ParagraphStyle("TalosBullet",fontName=font,fontSize=10.5,leading=14.5,spaceAfter=4,leftIndent=12,firstLineIndent=-12,textColor=colors.HexColor("#252321"))
    }
    content=[]
    def paragraph(value,style="body"):
        return Paragraph(escape(str(value)).replace("\n","<br/>"),styles[style])
    def add(value,style="body"):
        content.append(paragraph(value,style))
    def bullets(values, narrative=True):
        for item in values:
            if item: add("• "+(simulation_text(item) if narrative else str(item)),"bullet")
    source=exercise["source_facts"]; f=exercise["fictional_exercise"]; review=exercise["hybrid_review"]
    add("TALOS | Intelligence training report","title")
    add(display_text(f["title"]),"heading")
    add(f'{f["sector"]}  ·  {f["depth"]}  ·  {str(exercise.get("generated_at",""))[:10]}',"meta")
    add("Source and findings","heading")
    add(source["title"])
    add(f'{source.get("source","")}  ·  Published {str(source.get("published_at") or "Unknown")[:10]}',"meta")
    url=str(source.get("source_url") or "")
    if urlparse(url).scheme in ("https","http"):
        target=escape(url, {'"':"&quot;"})
        content.append(Paragraph(f'<link href="{target}" color="#785328"><u>Open original public source</u></link>',styles["meta"]))
    brief=source_brief(source)
    bullets(brief, narrative=False)
    cats=review.get("categories") or []
    add("Threat signals: "+(", ".join(cats) or "Unclassified"))
    fields=review.get("structured_fields",{})
    status=fields.get("exploitation_status","")
    if status:
        add("Exploitation: "+status)
    cves=source.get("cve_ids") or []
    if cves: add("CVEs: "+", ".join(cves))
    for title,name in (("Potential impact","potential_impact"),("Access required","prerequisites"),("Version mentions","version_mentions"),("Source recommendation","mitigation")):
        if name=="version_mentions" and any(x.startswith("Affected versions:") for x in brief):continue
        if name=="mitigation" and any(x.startswith("Recommended action:") for x in brief):continue
        value=technical_context(fields,name)
        if value:add(title+": "+value)
    candidates=review.get("attack_candidates",[])
    if candidates: add("ATT&CK candidates (review required): "+", ".join(m["id"]+" "+m["name"] for m in candidates))
    add("Training simulation","heading")
    # Opening establishes the context; the exercise's decisions provide the remainder.
    if f.get("scene"):add(simulation_text(f["scene"][0]))
    if f.get("learning",{}).get("learning_goal"):add("Goal: "+f["learning"]["learning_goal"])
    attempt=exercise.get("training_attempt")
    if attempt:
        from core.mission_engine import assessment
        result=assessment(exercise,attempt)
        add(f"Decision review — {result['correct']} / {result['total']} correct","heading")
        for answer in attempt["answers"]:
            content.append(KeepTogether([
                paragraph(answer["stage"]+" · "+("Supported choice" if answer["correct"] else "Review needed"),"meta"),
                paragraph(simulation_text(answer["choice"])),
                paragraph(simulation_text(answer["feedback"]))]))
    else:
        add("Decision prompts","heading")
        bullets(f.get("decision_prompts",[]))
    add("Recommended defensive actions","heading")
    bullets(f.get("defensive_actions",[]))
    if exercise.get("asset_worksheet"):
        ws=exercise["asset_worksheet"]
        add("Asset exposure assessment","heading")
        for label,value in ws.get("assessment",{}).items(): add(label.replace("_"," ").title()+": "+str(value))
        for name in ("unknowns","observations"):
            if ws.get(name): add(name.title()+": "+ws[name])
        if ws.get("analyst_mapping"):
            m=ws["analyst_mapping"]
            add("Analyst mapping: "+m["technique_id"]+" — "+m["technique_name"])
    if exercise.get("include_reviewed_ai_supplement") and exercise.get("ai_research_output"):
        draft=exercise["ai_research_output"]["llm_output"]["fictional_scenario"]
        add("Reviewed AI supplement","heading")
        add(simulation_text(draft["brief"]))
        bullets(draft.get("defensive_actions",[]))
        add("User-selected draft; accuracy not independently certified.","meta")
    add("Scope: public intelligence does not establish local compromise. Training scores reflect choices, not model accuracy. Full source, evidence and research metadata are available in the JSON export.","meta")
    stream=io.BytesIO()
    def footer(canvas,doc):
        canvas.setStrokeColor(bronze);canvas.setLineWidth(.5)
        canvas.line(38,32,A4[0]-38,32)
        canvas.setFillColor(colors.HexColor("#59534b"));canvas.setFont("Helvetica",8)
        canvas.drawString(38,20,"TALOS | Training simulation")
        canvas.drawRightString(A4[0]-38,20,f"Page {doc.page}")
    SimpleDocTemplate(stream,pagesize=A4,leftMargin=40,rightMargin=40,topMargin=36,bottomMargin=42,title="TALOS Intelligence Training Report").build(content,onFirstPage=footer,onLaterPages=footer)
    return stream.getvalue()
