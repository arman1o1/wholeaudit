"""JSON, SARIF 2.1.0, Markdown, and self-contained HTML report renderers for wholeaudit."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from wholeaudit.models import VERSION, AuditReport, reject_nonfinite_json

_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def save_json_report(report: AuditReport, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(report.to_dict(), indent=2, allow_nan=False) + "\n")


def load_json_report(path: Path) -> AuditReport:
    raw = json.loads(
        path.read_text(encoding="utf-8-sig"),
        parse_constant=reject_nonfinite_json,
    )
    return AuditReport.from_dict(raw)


def _normalize_sarif_uri(file_path: str) -> str:
    uri = file_path.strip().replace("\\", "/")
    while uri.startswith("./"):
        uri = uri[2:]
    return uri


def render_sarif(report: AuditReport, *, verified_only: bool = True) -> dict[str, Any]:
    """Render a SARIF 2.1.0 document compatible with GitHub Code Scanning."""
    results: list[dict[str, Any]] = []
    rules: dict[str, dict[str, Any]] = {}

    for f in report.findings:
        if verified_only and not f.verified:
            continue
        rule_id = f"wholeaudit/{f.category}"
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": f"WholeAudit_{f.category}",
                "shortDescription": {"text": f"Cross-file {f.category.replace('_', ' ')} finding"},
            }
        allowed_statuses = {"exact", "shifted", "path_only"}
        locations: list[dict[str, Any]] = []
        for ev in f.evidence:
            if ev.status in allowed_statuses:
                uri = _normalize_sarif_uri(ev.file)
                if not uri:
                    continue
                start_line = max(
                    1,
                    ev.verified_line_start if ev.verified_line_start is not None else ev.line_start,
                )
                end_line = max(
                    start_line,
                    ev.verified_line_end if ev.verified_line_end is not None else ev.line_end,
                )
                locations.append(
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {
                                "startLine": start_line,
                                "endLine": end_line,
                            },
                        }
                    }
                )
        if not verified_only and not locations:
            for ev in f.evidence:
                if ev.status == "unverified":
                    uri = _normalize_sarif_uri(ev.file)
                    if not uri:
                        continue
                    start_line = max(1, ev.line_start)
                    end_line = max(start_line, ev.line_end)
                    locations.append(
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": uri},
                                "region": {
                                    "startLine": start_line,
                                    "endLine": end_line,
                                },
                            }
                        }
                    )
        entry: dict[str, Any] = {
            "ruleId": rule_id,
            "level": _SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": f"[{f.finding_id}] {f.title}: {f.summary} Fix: {f.recommendation}"},
            "properties": {
                "severity": f.severity,
                "verified": f.verified,
                "grounding_ratio": f.grounding_ratio,
            },
        }
        if locations:
            entry["locations"] = locations
        results.append(entry)

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "wholeaudit",
                        "version": VERSION,
                        "informationUri": "https://github.com/arman1o1/wholeaudit",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def render_markdown_report(report: AuditReport, *, verified_only: bool = False) -> str:
    """Render a concise GitHub-ready Markdown audit report."""
    s = report.summary
    u = report.usage
    lines: list[str] = [
        f"# wholeaudit Report: `{report.repo_name}`",
        "",
        f"- **Model:** `{report.model}` (effort: `{report.reasoning_effort or 'default'}`)",
        f"- **Packed Scope:** {report.files_packed} files ({report.files_skipped} skipped) | Git log: `{report.git_log_included}`",
        f"- **Usage:** {u.prompt_tokens:,} prompt tok ({u.cached_tokens:,} cached), "
        f"{u.completion_tokens:,} output tok ({u.reasoning_tokens:,} reasoning), "
        f"TTFT {u.ttft_s:.2f}s, est. cost **${u.estimated_cost_usd:.4f}**",
        f"- **Grounding:** **{s.get('verified_findings', 0)}/{s.get('total_findings', 0)} findings verified** "
        f"({s.get('citation_grounding_rate', 1.0) * 100:.1f}% citation match rate)",
        "",
        "## Findings",
        "",
    ]

    shown = [f for f in report.findings if not verified_only or f.verified]
    if not shown:
        lines.append("_No findings matched the current filter._")
        return "\n".join(lines) + "\n"

    for f in shown:
        badge = "VERIFIED" if f.verified else "UNVERIFIED"
        lines.append(
            f"### `{f.finding_id}` [{f.severity.upper()}] {f.title} (`{f.category}`, {badge})"
        )
        lines.append("")
        lines.append(f.summary)
        lines.append("")
        lines.append(f"**Recommendation:** {f.recommendation}")
        lines.append("")
        if f.evidence:
            lines.append("**Evidence:**")
            for ev in f.evidence:
                lines.append(
                    f"- `{ev.file}:{ev.line_start}-{ev.line_end}` (`{ev.status}`): `{ev.quote[:120]}`"
                )
            lines.append("")

    return "\n".join(lines) + "\n"


def render_html_report(report: AuditReport, *, verified_only: bool = False) -> str:
    """Render a zero-CDN, self-contained HTML audit dashboard."""
    s = report.summary
    u = report.usage
    shown = [f for f in report.findings if not verified_only or f.verified]

    cards: list[str] = []
    for f in shown:
        ev_items = []
        for ev in f.evidence:
            ev_items.append(
                f"<li><code>{html.escape(ev.file)}:{ev.line_start}-{ev.line_end}</code> "
                f"<span class='chip {html.escape(ev.status)}'>{html.escape(ev.status)}</span>"
                f"<pre>{html.escape(ev.actual_snippet or ev.quote)}</pre></li>"
            )
        ver_cls = "ok" if f.verified else "warn"
        ver_txt = f"VERIFIED ({f.grounding_ratio * 100:.0f}%)" if f.verified else "UNVERIFIED"
        cards.append(
            f"<article class='finding sev-{html.escape(f.severity)}'>"
            f"<header><span class='sev {html.escape(f.severity)}'>{html.escape(f.severity.upper())}</span>"
            f"<span class='cat'>{html.escape(f.category)}</span>"
            f"<span class='ver {ver_cls}'>{ver_txt}</span>"
            f"<h3><code>{html.escape(f.finding_id)}</code> {html.escape(f.title)}</h3></header>"
            f"<p>{html.escape(f.summary)}</p>"
            f"<p><strong>Fix:</strong> {html.escape(f.recommendation)}</p>"
            f"<ul class='ev'>{''.join(ev_items)}</ul>"
            "</article>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>wholeaudit – {html.escape(report.repo_name)}</title>
<style>
  :root {{ --bg:#0b1120; --card:#111827; --border:#1f2937; --text:#f8fafc; --muted:#94a3b8; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; padding:28px; background:var(--bg); color:var(--text); font-family:system-ui,-apple-system,sans-serif; }}
  .wrap {{ max-width:1020px; margin:0 auto; }}
  h1 {{ margin:0 0 6px; font-size:1.6rem; }}
  .sub {{ color:var(--muted); margin:0 0 20px; font-size:0.9rem; }}
  .kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:12px; margin-bottom:22px; }}
  .kpi {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:14px; }}
  .kpi .lbl {{ font-size:0.75rem; color:var(--muted); text-transform:uppercase; }}
  .kpi .val {{ font-size:1.35rem; font-weight:700; margin-top:4px; }}
  .finding {{ background:var(--card); border:1px solid var(--border); border-left:4px solid #38bdf8; border-radius:10px; padding:16px 18px; margin-bottom:14px; }}
  .finding.sev-critical {{ border-left-color:#ef4444; }}
  .finding.sev-high {{ border-left-color:#f97316; }}
  .finding.sev-medium {{ border-left-color:#eab308; }}
  .finding.sev-low {{ border-left-color:#22c55e; }}
  .finding h3 {{ margin:8px 0 8px; font-size:1.05rem; }}
  .sev, .cat, .ver, .chip {{ display:inline-block; padding:2px 8px; border-radius:999px; font-size:0.72rem; font-weight:700; margin-right:6px; }}
  .sev.critical {{ background:#7f1d1d; color:#fecaca; }}
  .sev.high {{ background:#7c2d12; color:#fed7aa; }}
  .sev.medium {{ background:#713f12; color:#fef08a; }}
  .sev.low, .sev.info {{ background:#1e3a8a; color:#bfdbfe; }}
  .cat {{ background:#1e293b; color:#cbd5e1; }}
  .ver.ok, .chip.exact, .chip.shifted {{ background:#064e3b; color:#6ee7b7; }}
  .ver.warn, .chip.unverified, .chip.missing_file, .chip.out_of_range {{ background:#7f1d1d; color:#fca5a5; }}
  .ev {{ padding-left:18px; margin:10px 0 0; }}
  pre {{ background:#020617; border:1px solid var(--border); border-radius:6px; padding:8px 10px; overflow-x:auto; font-size:0.8rem; color:#e2e8f0; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>wholeaudit – {html.escape(report.repo_name)}</h1>
  <p class="sub">Model: <code>{html.escape(report.model)}</code> &middot; Files: {report.files_packed} packed / {report.files_skipped} skipped &middot; Generated: {html.escape(report.created_at)}</p>
  <div class="kpis">
    <div class="kpi"><div class="lbl">Verified Findings</div><div class="val">{html.escape(str(s.get("verified_findings", 0)))}/{html.escape(str(s.get("total_findings", 0)))}</div></div>
    <div class="kpi"><div class="lbl">Citation Grounding</div><div class="val">{float(s.get("citation_grounding_rate", 1.0)) * 100:.1f}%</div></div>
    <div class="kpi"><div class="lbl">Prompt Tokens</div><div class="val">{u.prompt_tokens:,}</div></div>
    <div class="kpi"><div class="lbl">TTFT / Reasoning</div><div class="val">{u.ttft_s:.2f}s / {u.reasoning_tokens}</div></div>
    <div class="kpi"><div class="lbl">Estimated Cost</div><div class="val">${u.estimated_cost_usd:.4f}</div></div>
  </div>
  {"".join(cards) if cards else "<p>No findings matched the current filter.</p>"}
</div>
</body>
</html>
"""
