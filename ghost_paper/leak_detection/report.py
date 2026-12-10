"""Investigation report formatters (JSON, Markdown, and print-ready HTML)."""

from __future__ import annotations

import html
from pathlib import Path

from .models import LeakClassification, LeakInvestigationReport


def render_report_json(report: LeakInvestigationReport) -> str:
    """Serialize a LeakInvestigationReport to formatted JSON."""
    return report.model_dump_json(indent=2)


def render_report_markdown(report: LeakInvestigationReport) -> str:
    """Render a LeakInvestigationReport as a human-readable Markdown report."""
    s = report.summary
    lines = [
        f"# GHOST PAPER — Leak Investigation Report (`{report.report_id}`)",
        "",
        f"- **Exam ID:** `{report.exam_id}`",
        f"- **Subject:** {report.subject}",
        f"- **Centre ID:** `{report.centre_id or 'N/A'}`",
        f"- **Model:** `{report.model_name}`",
        f"- **Generated At (UTC):** {report.generated_at.isoformat()}",
        f"- **Overall Risk:** **{s.overall_risk.value}**",
        f"- **Traced Watermark Centres:** {', '.join(report.traced_centres) if report.traced_centres else 'None'}",
        "",
        "## Thresholds",
        f"- Exact Match: `>= {report.thresholds.exact_threshold:.2f}`",
        f"- Paraphrased Leak: `>= {report.thresholds.paraphrase_threshold:.2f}`",
        f"- Suspicious: `>= {report.thresholds.suspicious_threshold:.2f}`",
        "",
        "## Summary",
        "| Metric | Value |",
        "| --- | ---: |",
        f"| Reference Questions | {s.total_reference_questions} |",
        f"| Suspect Questions | {s.total_suspect_questions} |",
        f"| Exact Matches | {s.exact_match_count} |",
        f"| Paraphrased Leaks | {s.paraphrased_leak_count} |",
        f"| Suspicious | {s.suspicious_count} |",
        f"| No Leak | {s.no_leak_count} |",
        f"| Confirmed Leak Rate | {s.leak_percentage:.2f}% |",
        "",
        "## Findings",
    ]

    for finding in report.findings:
        best = finding.best_match
        lines.extend(
            [
                f"### `{finding.suspect_id}` — **{finding.classification.value}** "
                f"(Similarity: `{finding.highest_similarity:.4f}`)",
                f"- **Source:** `{finding.source}`",
                f"- **Suspect Text:** {finding.suspect_text}",
            ]
        )
        if best is not None:
            lines.append(
                f"- **Best Reference Match:** `{best.reference_question_id}` "
                f"(Section {best.reference_section}) — {best.reference_text}"
            )
        lines.append("")

    lines.append("## Recommendations")
    for rec in report.recommendations:
        lines.append(f"- {rec}")

    return "\n".join(lines) + "\n"


def render_report_html(report: LeakInvestigationReport) -> str:
    """Render a standalone, print-ready HTML report (suitable for PDF export)."""
    s = report.summary
    badge_colors = {
        LeakClassification.EXACT_MATCH: "#b91c1c",
        LeakClassification.PARAPHRASED_LEAK: "#c2410c",
        LeakClassification.SUSPICIOUS: "#a16207",
        LeakClassification.NO_LEAK: "#15803d",
    }

    rows_html = []
    for f in report.findings:
        color = badge_colors.get(f.classification, "#334155")
        best_ref = (
            f"<strong>{html.escape(f.best_match.reference_question_id)}</strong>: "
            f"{html.escape(f.best_match.reference_text)}"
            if f.best_match
            else "—"
        )
        rows_html.append(
            "<tr>"
            f"<td><code>{html.escape(f.suspect_id)}</code></td>"
            f"<td>{html.escape(f.source)}</td>"
            f"<td><span style='color:#fff;background:{color};padding:2px 8px;"
            f"border-radius:4px;font-size:12px;font-weight:600;'>"
            f"{html.escape(f.classification.value)}</span></td>"
            f"<td>{f.highest_similarity:.4f}</td>"
            f"<td>{html.escape(f.suspect_text)}</td>"
            f"<td>{best_ref}</td>"
            "</tr>"
        )

    recs_html = "".join(f"<li>{html.escape(r)}</li>" for r in report.recommendations)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>GHOST PAPER Report - {html.escape(report.report_id)}</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; margin: 32px; color: #0f172a; }}
    h1, h2 {{ color: #0f172a; }}
    .meta {{ background: #f8fafc; border: 1px solid #e2e8f0; padding: 16px; border-radius: 8px; margin-bottom: 20px; }}
    .grid {{ display: grid; grid-template-columns: repeat(4, minmax(140px, 1fr)); gap: 12px; margin-bottom: 24px; }}
    .card {{ border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px; background: #fff; }}
    .card .label {{ font-size: 12px; color: #64748b; }}
    .card .val {{ font-size: 22px; font-weight: 700; margin-top: 4px; }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 14px; }}
    th, td {{ border: 1px solid #e2e8f0; padding: 8px 10px; text-align: left; vertical-align: top; }}
    th {{ background: #f1f5f9; }}
    @media print {{ body {{ margin: 12px; }} }}
  </style>
</head>
<body>
  <h1>GHOST PAPER — Leak Investigation Report</h1>
  <div class="meta">
    <strong>Report ID:</strong> <code>{html.escape(report.report_id)}</code> &nbsp;|&nbsp;
    <strong>Exam ID:</strong> <code>{html.escape(report.exam_id)}</code> &nbsp;|&nbsp;
    <strong>Subject:</strong> {html.escape(report.subject)} &nbsp;|&nbsp;
    <strong>Centre ID:</strong> <code>{html.escape(report.centre_id or "N/A")}</code><br/>
    <strong>Model:</strong> <code>{html.escape(report.model_name)}</code> &nbsp;|&nbsp;
    <strong>Generated (UTC):</strong> {html.escape(report.generated_at.isoformat())} &nbsp;|&nbsp;
    <strong>Overall Risk:</strong> <strong>{html.escape(s.overall_risk.value)}</strong> &nbsp;|&nbsp;
    <strong>Traced Centres:</strong> <code>{html.escape(", ".join(report.traced_centres) if report.traced_centres else "None")}</code>
  </div>
  <div class="grid">
    <div class="card"><div class="label">Exact Matches</div><div class="val">{s.exact_match_count}</div></div>
    <div class="card"><div class="label">Paraphrased Leaks</div><div class="val">{s.paraphrased_leak_count}</div></div>
    <div class="card"><div class="label">Suspicious</div><div class="val">{s.suspicious_count}</div></div>
    <div class="card"><div class="label">Leak Rate</div><div class="val">{s.leak_percentage:.2f}%</div></div>
  </div>
  <h2>Detailed Findings</h2>
  <table>
    <thead>
      <tr>
        <th>Suspect ID</th>
        <th>Source</th>
        <th>Classification</th>
        <th>Similarity</th>
        <th>Suspect Text</th>
        <th>Best Reference Match</th>
      </tr>
    </thead>
    <tbody>
      {"".join(rows_html)}
    </tbody>
  </table>
  <h2>Recommendations</h2>
  <ul>{recs_html}</ul>
</body>
</html>
"""


def save_report_bundle(
    report: LeakInvestigationReport,
    output_dir: str | Path,
) -> dict[str, Path]:
    """Save JSON, Markdown, and HTML versions of a report to output_dir."""
    base = Path(output_dir)
    base.mkdir(parents=True, exist_ok=True)
    stem = f"{report.exam_id}_{report.report_id}"
    paths = {
        "json": base / f"{stem}.json",
        "markdown": base / f"{stem}.md",
        "html": base / f"{stem}.html",
    }
    paths["json"].write_text(render_report_json(report), encoding="utf-8")
    paths["markdown"].write_text(render_report_markdown(report), encoding="utf-8")
    paths["html"].write_text(render_report_html(report), encoding="utf-8")
    return paths
