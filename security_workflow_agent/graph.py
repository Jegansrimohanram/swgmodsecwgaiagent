from pathlib import Path
from datetime import datetime, timezone
import shutil
from docx import Document
from docx.shared import Inches, Pt, RGBColor
from openai import OpenAI
from typing import Any

from langgraph.graph import END, START, StateGraph

from .analyzer import analyze_events, collect_events
from .config import Settings
from .models import WorkflowState


def collect_node(state: WorkflowState) -> WorkflowState:
    settings = state.get("settings") or Settings()
    start, end, events = collect_events(settings)
    return {"settings": settings, "window_start": start.isoformat(), "window_end": end.isoformat(), "events": events}


def analyze_node(state: WorkflowState) -> WorkflowState:
    return {"findings": analyze_events(state.get("events", []))}


def interpret_node(state: WorkflowState) -> WorkflowState:
    """Ask OpenAI for narrative interpretation of sanitized deterministic findings."""
    settings: Settings = state.get("settings") or Settings()
    if not settings.openai_api_key:
        return {"ai_interpretation": "OpenAI interpretation skipped: OPENAI_API_KEY is not configured."}
    findings = state["findings"]
    safe = {
        "window": {"start": state.get("window_start"), "end": state.get("window_end")},
        "event_count": findings["event_count"], "denied_count": findings["denied_count"],
        "bot_blocks": findings["bot_blocks"], "anomaly_events": findings["anomaly_events"],
        "multipart_events": findings["multipart_events"], "risk": findings["risk"],
        "rules": dict(findings["rules"]), "hosts": dict(findings["hosts"]),
        "paths": dict(findings["paths"]), "sources": dict(findings["sources"]), "collections": dict(findings["collections"]), "statuses": dict(findings["statuses"]),
        "notable_events": [e for e in findings["events"] if e["rule"] in {"949110", "200003"}],
    }
    prompt = ("You are a security analyst. Interpret these sanitized, deterministic WAF findings. "
              "Provide concise plain text with: assessment, likely activity, confidence, and three prioritized actions. "
              "Do not invent facts, do not claim compromise, and state that this is not proof of successful exploitation. "
              "Do not request credentials or raw logs. Findings:\n" + __import__('json').dumps(safe, separators=(",", ":")))
    try:
        response = OpenAI(api_key=settings.openai_api_key).responses.create(
            model=settings.openai_model, input=prompt, max_output_tokens=700
        )
        return {"ai_interpretation": response.output_text.strip()}
    except Exception as exc:
        return {"ai_interpretation": f"OpenAI interpretation unavailable; deterministic findings are retained. Reason: {type(exc).__name__}"}


def report_node(state: WorkflowState) -> WorkflowState:
    findings = state["findings"]
    settings: Settings = state.get("settings") or Settings()
    lines = [
        "# ModSecurity Security Activity Report", "", f"Window: {state['window_start']} to {state['window_end']}",
        f"Source: `{settings.mongodb_database}.{settings.mongodb_collections}`", "", "## Executive summary",
        f"The workflow found **{findings['event_count']}** ModSecurity events; **{findings['denied_count']}** were explicitly denied.",
        f"Risk classification: **{findings['risk'].upper()}**. Bot/User-Agent blocks: {findings['bot_blocks']}; anomaly events: {findings['anomaly_events']}; multipart failures: {findings['multipart_events'] }.", "",
        "## Rules", "| Rule | Events |", "|---|---:|",
    ]
    lines += [f"| {k or 'unparsed'} | {v} |" for k, v in findings["rules"].most_common()]
    lines += ["", "## Hosts", "| Host | Events |", "|---|---:|"]
    lines += [f"| {k or 'unparsed'} | {v} |" for k, v in findings["hosts"].most_common()]
    lines += ["", "## Top paths", "| Path | Events |", "|---|---:|"]
    lines += [f"| `{k or 'unparsed'}` | {v} |" for k, v in findings["paths"].most_common()]
    lines += ["", "## Notable events"]
    for event in findings["events"]:
        if event["rule"] in {"949110", "200003"}:
            lines.append(f"- `{event['timestamp']}` `{event['source']}` `{event['host']}` `{event['path']}` rule `{event['rule']}`: {event['message']}")
    lines += ["", "## Limitations", "- This is a read-only analysis of ModSecurity entries in one collection.", "- Denial records do not prove that no other request succeeded.", "- Correlate notable sources with access, audit, application, and identity logs."]
    output_dir = Path(settings.output_dir); output_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = output_dir / f"modsecurity_security_report_{stamp}.md"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    shutil.copyfile(path, output_dir / "modsecurity_security_report_latest.md")
    docx_path = output_dir / f"ModSecLogsAosta_Security_Report_{stamp}.docx"
    document = Document(); section = document.sections[0]
    section.top_margin = Inches(0.7); section.bottom_margin = Inches(0.7); section.left_margin = Inches(0.7); section.right_margin = Inches(0.7)
    styles = document.styles
    styles["Normal"].font.name = "Arial"; styles["Normal"].font.size = Pt(9)
    title = document.add_paragraph(); title.alignment = 1
    r = title.add_run("ModSecurity Security Activity Review"); r.bold = True; r.font.size = Pt(20); r.font.color.rgb = RGBColor(31, 78, 121)
    subtitle = document.add_paragraph(); subtitle.alignment = 1; subtitle.add_run(f"MongoDB collections: {settings.mongodb_database}.{settings.mongodb_collections}").bold = True
    datep = document.add_paragraph(); datep.alignment = 1; datep.add_run(f"Report date: {datetime.now(timezone.utc).strftime('%d %B %Y')} | Window: {state['window_start']} to {state['window_end']}").font.color.rgb = RGBColor(102,102,102)
    def add_table(headers, rows):
        t = document.add_table(rows=1, cols=len(headers)); t.style = "Table Grid"
        for c, value in zip(t.rows[0].cells, headers):
            c.text = str(value)
            for run in c.paragraphs[0].runs: run.bold = True; run.font.color.rgb = RGBColor(255,255,255)
            tcPr = c._tc.get_or_add_tcPr(); from docx.oxml import OxmlElement
            shd = OxmlElement("w:shd"); shd.set("{http://schemas.openxmlformats.org/wordprocessingml/2006/main}fill", "1F4E78"); tcPr.append(shd)
        for row in rows:
            cells = t.add_row().cells
            for c, value in zip(cells, row): c.text = str(value)
        return t
    document.add_heading("Executive Summary", level=1)
    document.add_paragraph(f"A read-only review identified {findings['event_count']} ModSecurity events in the latest 24-hour period. {findings['denied_count']} events were explicitly denied. The workflow classified the period as {findings['risk'].upper()} risk: {findings['bot_blocks']} User-Agent policy blocks, {findings['anomaly_events']} anomaly-score events, and {findings['multipart_events']} multipart validation failures.")
    document.add_paragraph("The collection records blocked security events, not proof of successful exploitation. Correlation with access, audit, application, and identity logs is required to determine impact.")
    document.add_heading("OpenAI Analyst Interpretation", level=1)
    document.add_paragraph(state.get("ai_interpretation", "Not available."))
    document.add_heading("Scope and Method", level=1)
    add_table(["Item", "Value"], [["Data source", f"MongoDB: {settings.mongodb_database}.{settings.mongodb_collections}"], ["Analysis window", f"{state['window_start']} to {state['window_end']}"], ["Review mode", "Read-only remote query over SSH; report generated locally"], ["Fields reviewed", "TimeStamps, log_line, access response context"], ["Approach", "Cross-collection correlation of WAF, access, and error events"]])
    document.add_heading("Source Collections", level=1)
    add_table(["Collection", "Events"], [[name, count] for name, count in findings["collections"].most_common()])
    document.add_heading("Findings by Category", level=1)
    add_table(["Category", "Events", "Assessment"], [["User-Agent policy blocks", findings["bot_blocks"], "Automated crawler/bot traffic blocked by local policy"], ["Inbound anomaly score", findings["anomaly_events"], "Potentially malicious request requiring correlation"], ["Multipart validation failures", findings["multipart_events"], "Malformed-body probing or application error"], ["Total ModSecurity events", findings["event_count"], f"{findings['denied_count']} explicitly denied"]])
    document.add_heading("Triggered Rules", level=1)
    add_table(["Rule ID", "Events", "Purpose"], [[rule or "unparsed", count, {"999994":"User-Agent policy block", "949110":"Inbound anomaly score exceeded", "200003":"Multipart strict validation"}.get(rule, "Recorded ModSecurity rule")] for rule, count in findings["rules"].most_common()])
    document.add_heading("Higher-Interest Events", level=1)
    notable = [[e["timestamp"], e["source"], e["host"], e["path"], e["rule"], e["message"]] for e in findings["events"] if e["rule"] in {"949110", "200003"}]
    add_table(["Timestamp (UTC)", "Source", "Host", "Path", "Rule", "Message"], notable or [["None", "-", "-", "-", "-", "No anomaly or multipart events"]])
    document.add_heading("Affected Hosts", level=1)
    add_table(["Host", "Events"], [[host or "unparsed", count] for host, count in findings["hosts"].most_common()])
    document.add_heading("Targeted Paths", level=1)
    add_table(["Path", "Events"], [[path or "unparsed", count] for path, count in findings["paths"].most_common()])
    document.add_heading("Source Indicators", level=1)
    add_table(["Source", "Events"], [[source or "unparsed", count] for source, count in findings["sources"].most_common()[:20]])
    document.add_heading("Risk Interpretation", level=1)
    for item in ["Automated external scanning is confirmed by repeated User-Agent policy blocks.", "Anomaly-score and multipart-denial events deserve targeted correlation even though the WAF denied them.", "No successful exploitation is demonstrated by this collection alone.", "IP addresses and User-Agent strings are indicators, not proof of actor identity."]:
        document.add_paragraph(item, style="List Bullet")
    document.add_heading("Recommended Follow-up", level=1)
    for item in ["Correlate all anomaly and multipart events with OpenResty access, ModSecurity audit, application, authentication, and endpoint logs.", "Confirm denied requests did not reach an upstream application or create state changes.", "Review the underlying CRS detection rules contributing to rule 949110.", "Retain full ModSecurity audit transaction data for reconstruction.", "Review rule 999994 crawler policy and rate-limit repeated automated traffic."]:
        document.add_paragraph(item, style="List Bullet")
    document.add_heading("Limitations", level=1)
    for item in ["This report covers one collection and one rolling window.", "A denial record does not prove that no other request succeeded.", "The collection does not include full request bodies, response bodies, or application outcomes."]:
        document.add_paragraph(item, style="List Bullet")
    document.add_heading("Conclusion", level=1)
    document.add_paragraph(f"The reviewed period contains {findings['event_count']} ModSecurity events, including automated crawler traffic and any higher-interest anomalies listed above. The WAF denied the observed events; no compromise is demonstrated. Targeted log correlation remains the appropriate next step.")
    document.save(docx_path)
    return {"report_markdown": "\n".join(lines), "report_path": str(docx_path)}


def build_graph():
    graph = StateGraph(WorkflowState)
    graph.add_node("collect", collect_node)
    graph.add_node("analyze", analyze_node)
    graph.add_node("interpret", interpret_node)
    graph.add_node("report", report_node)
    graph.add_edge(START, "collect")
    graph.add_edge("collect", "analyze")
    graph.add_edge("analyze", "interpret")
    graph.add_edge("interpret", "report")
    graph.add_edge("report", END)
    return graph.compile()
