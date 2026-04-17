"""
WebSec Scanner — Report Generation Engine

Generates security reports in:
  - JSON
  - Markdown
  - HTML (standalone, embeds severity charts)
"""
import json
from datetime import datetime, timezone
from typing import List

from scanner.plugins.base import Severity, SEVERITY_COLOR


class Reporter:

    def __init__(self, scan_result):
        self.result = scan_result

    # ------------------------------------------------------------------
    # JSON
    # ------------------------------------------------------------------
    def to_json(self, indent: int = 2) -> str:
        data = {
            "meta": {
                "generated_at": datetime.now(timezone.utc).isoformat() + "Z",
                "scanner": "WebSec Scanner v1.0",
                "target": self.result.target,
                "duration_seconds": round(self.result.progress.elapsed_seconds, 1),
            },
            "summary": {
                "endpoints_discovered": len(self.result.endpoints),
                "total_findings": len(self.result.findings),
                "risk_score": self.result.risk_score,
                "severity_breakdown": self.result.severity_breakdown(),
            },
            "technologies": [
                {
                    "name": t.name,
                    "category": t.category,
                    "version": t.version,
                    "confidence": t.confidence,
                }
                for t in self.result.technologies
            ],
            "findings": [f.to_dict() for f in self.result.findings],
            "endpoints": [
                {
                    "url": ep.url,
                    "method": ep.method,
                    "status_code": ep.status_code,
                    "params": list(ep.params.keys()),
                    "forms": len(ep.forms),
                    "depth": ep.depth,
                }
                for ep in self.result.endpoints
            ],
        }
        return json.dumps(data, indent=indent)

    # ------------------------------------------------------------------
    # Markdown
    # ------------------------------------------------------------------
    def to_markdown(self) -> str:
        r = self.result
        breakdown = r.severity_breakdown()
        lines = []

        lines += [
            f"# Security Scan Report: {r.target}",
            f"",
            f"**Generated:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}  ",
            f"**Duration:** {round(r.progress.elapsed_seconds, 1)}s  ",
            f"**Risk Score:** {r.risk_score}/100  ",
            f"",
            f"---",
            f"",
            f"## Executive Summary",
            f"",
            f"| Metric | Value |",
            f"|--------|-------|",
            f"| Target | `{r.target}` |",
            f"| Endpoints Discovered | {len(r.endpoints)} |",
            f"| Total Findings | {len(r.findings)} |",
            f"| Critical | 🔴 {breakdown['critical']} |",
            f"| High     | 🟠 {breakdown['high']} |",
            f"| Medium   | 🟡 {breakdown['medium']} |",
            f"| Low      | 🟢 {breakdown['low']} |",
            f"| Info     | 🔵 {breakdown['info']} |",
            f"",
        ]

        # Technologies
        if r.technologies:
            lines += ["## Detected Technologies", ""]
            by_cat = {}
            for t in r.technologies:
                label = f"{t.name}{' ' + t.version if t.version else ''}"
                by_cat.setdefault(t.category.title(), []).append(label)
            for cat, techs in sorted(by_cat.items()):
                lines.append(f"- **{cat}:** {', '.join(techs)}")
            lines.append("")

        # Findings
        lines += ["## Findings", ""]

        for i, f in enumerate(r.findings, 1):
            sev_emoji = {
                "critical": "🔴", "high": "🟠",
                "medium": "🟡", "low": "🟢", "info": "🔵"
            }.get(f.severity, "⚪")

            lines += [
                f"### {i}. {sev_emoji} {f.title}",
                f"",
                f"| Field | Value |",
                f"|-------|-------|",
                f"| Severity | **{f.severity.upper()}** |",
                f"| Plugin | `{f.plugin}` |",
                f"| Endpoint | `{f.endpoint}` |",
            ]
            if f.parameter:
                lines.append(f"| Parameter | `{f.parameter}` |")
            if f.cwe:
                lines.append(f"| CWE | [{f.cwe}](https://cwe.mitre.org/data/definitions/{f.cwe.replace('CWE-','')}.html) |")
            if f.cvss:
                lines.append(f"| CVSS | {f.cvss} |")

            lines += [
                f"",
                f"**Description:**",
                f"{f.description}",
                f"",
                f"**Remediation:**",
                f"{f.remediation}",
                f"",
            ]

            if f.payload:
                lines += [f"**Payload:** `{f.payload}`", ""]
            if f.evidence:
                lines += [f"**Evidence:**", f"```", f.evidence[:400], f"```", ""]
            if f.references:
                lines += ["**References:**"]
                for ref in f.references:
                    lines.append(f"- {ref}")
                lines.append("")

            lines += ["---", ""]

        return "\n".join(lines)

    # ------------------------------------------------------------------
    # HTML
    # ------------------------------------------------------------------
    def to_html(self) -> str:
        r = self.result
        breakdown = r.severity_breakdown()
        findings_json = json.dumps([f.to_dict() for f in r.findings])
        tech_json = json.dumps([
            {"name": t.name, "category": t.category, "version": t.version}
            for t in r.technologies
        ])

        severity_colors = {
            "critical": "#dc2626",
            "high":     "#ea580c",
            "medium":   "#ca8a04",
            "low":      "#16a34a",
            "info":     "#2563eb",
        }

        findings_html = ""
        for i, f in enumerate(r.findings, 1):
            color = severity_colors.get(f.severity, "#888")
            evidence_html = f"<pre class='evidence'>{_esc(f.evidence[:600])}</pre>" if f.evidence else ""
            payload_html = f"<div class='payload'>Payload: <code>{_esc(f.payload)}</code></div>" if f.payload else ""
            param_html = f"<span class='param'>Parameter: <code>{_esc(f.parameter)}</code></span>" if f.parameter else ""

            findings_html += f"""
            <div class="finding" data-severity="{f.severity}">
              <div class="finding-header" onclick="toggleFinding(this)">
                <span class="badge" style="background:{color}">{f.severity.upper()}</span>
                <span class="finding-title">{_esc(f.title)}</span>
                <span class="finding-endpoint">{_esc(f.endpoint)}</span>
                <span class="chevron">▼</span>
              </div>
              <div class="finding-body">
                <div class="meta-row">
                  <span class="plugin-tag">Plugin: {_esc(f.plugin)}</span>
                  {param_html}
                  {"<span class='cwe'>" + _esc(f.cwe) + "</span>" if f.cwe else ""}
                  {"<span class='cvss'>CVSS: " + str(f.cvss) + "</span>" if f.cvss else ""}
                </div>
                <div class="section">
                  <h4>Description</h4>
                  <p>{_esc(f.description)}</p>
                </div>
                <div class="section">
                  <h4>Remediation</h4>
                  <p>{_esc(f.remediation)}</p>
                </div>
                {payload_html}
                {evidence_html}
              </div>
            </div>"""

        techs_html = ""
        by_cat: dict = {}
        for t in r.technologies:
            label = f"{t.name}{' ' + t.version if t.version else ''}"
            by_cat.setdefault(t.category, []).append(label)
        for cat, techs in sorted(by_cat.items()):
            techs_html += f"<div class='tech-group'><span class='tech-cat'>{cat}</span>"
            for tech in techs:
                techs_html += f"<span class='tech-tag'>{_esc(tech)}</span>"
            techs_html += "</div>"

        endpoints_html = ""
        for ep in r.endpoints[:100]:
            sc = ep.status_code or 0
            sc_class = "sc-2xx" if 200 <= sc < 300 else "sc-3xx" if 300 <= sc < 400 else "sc-4xx"
            endpoints_html += f"""<tr>
              <td><code class="url">{_esc(ep.url)}</code></td>
              <td><span class="method">{ep.method}</span></td>
              <td><span class="{sc_class}">{sc}</span></td>
              <td>{len(ep.params)}</td>
              <td>{len(ep.forms)}</td>
            </tr>"""

        return HTML_TEMPLATE.format(
            target=_esc(r.target),
            generated=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            duration=round(r.progress.elapsed_seconds, 1),
            risk_score=r.risk_score,
            total_endpoints=len(r.endpoints),
            total_findings=len(r.findings),
            critical=breakdown["critical"],
            high=breakdown["high"],
            medium=breakdown["medium"],
            low=breakdown["low"],
            info=breakdown["info"],
            findings_html=findings_html,
            techs_html=techs_html,
            endpoints_html=endpoints_html,
        )


def _esc(s: str) -> str:
    if not s:
        return ""
    return (s
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Security Report — {target}</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;600&family=IBM+Plex+Sans:wght@300;400;600;700&display=swap');

  :root {{
    --bg: #0d1117;
    --bg2: #161b22;
    --bg3: #21262d;
    --border: #30363d;
    --text: #e6edf3;
    --text-muted: #8b949e;
    --accent: #58a6ff;
    --critical: #dc2626;
    --high: #ea580c;
    --medium: #ca8a04;
    --low: #16a34a;
    --info: #2563eb;
  }}

  * {{ box-sizing: border-box; margin: 0; padding: 0; }}

  body {{
    font-family: 'IBM Plex Sans', sans-serif;
    background: var(--bg);
    color: var(--text);
    min-height: 100vh;
  }}

  header {{
    background: var(--bg2);
    border-bottom: 1px solid var(--border);
    padding: 24px 40px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    position: sticky;
    top: 0;
    z-index: 100;
  }}

  .logo {{
    font-family: 'IBM Plex Mono', monospace;
    font-size: 1.1rem;
    color: var(--accent);
    letter-spacing: 0.05em;
  }}

  .logo span {{ color: var(--text-muted); }}

  .risk-badge {{
    background: var(--bg3);
    border: 1px solid var(--border);
    padding: 6px 16px;
    border-radius: 20px;
    font-size: 0.85rem;
    color: var(--text-muted);
  }}

  .risk-badge strong {{ color: var(--text); font-size: 1.1rem; }}

  main {{ max-width: 1100px; margin: 0 auto; padding: 40px 20px; }}

  h1 {{
    font-size: 1.8rem;
    font-weight: 700;
    margin-bottom: 6px;
    word-break: break-all;
  }}

  .target-url {{
    font-family: 'IBM Plex Mono', monospace;
    color: var(--accent);
    font-size: 0.9rem;
    margin-bottom: 8px;
  }}

  .meta {{
    color: var(--text-muted);
    font-size: 0.85rem;
    margin-bottom: 40px;
  }}

  h2 {{
    font-size: 1.1rem;
    font-weight: 600;
    margin: 40px 0 16px;
    padding-bottom: 8px;
    border-bottom: 1px solid var(--border);
    color: var(--text-muted);
    text-transform: uppercase;
    letter-spacing: 0.1em;
    font-size: 0.85rem;
  }}

  .stats-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
    gap: 16px;
    margin-bottom: 40px;
  }}

  .stat-card {{
    background: var(--bg2);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 20px;
    text-align: center;
  }}

  .stat-card .value {{
    font-size: 2.4rem;
    font-weight: 700;
    font-family: 'IBM Plex Mono', monospace;
    line-height: 1;
  }}

  .stat-card .label {{
    font-size: 0.75rem;
    color: var(--text-muted);
    margin-top: 6px;
    text-transform: uppercase;
    letter-spacing: 0.08em;
  }}

  .filter-bar {{
    display: flex;
    gap: 8px;
    margin-bottom: 20px;
    flex-wrap: wrap;
  }}

  .filter-btn {{
    background: var(--bg3);
    border: 1px solid var(--border);
    color: var(--text);
    padding: 6px 14px;
    border-radius: 20px;
    cursor: pointer;
    font-size: 0.8rem;
    font-family: inherit;
    transition: all 0.15s;
  }}

  .filter-btn:hover, .filter-btn.active {{
    border-color: var(--accent);
    color: var(--accent);
  }}

  .finding {{
    background: var(--bg2);
    border: 1px solid var(--border);
    border-radius: 8px;
    margin-bottom: 12px;
    overflow: hidden;
    transition: border-color 0.2s;
  }}

  .finding:hover {{ border-color: var(--accent); }}

  .finding-header {{
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 14px 16px;
    cursor: pointer;
    user-select: none;
  }}

  .badge {{
    color: white;
    font-size: 0.65rem;
    padding: 3px 8px;
    border-radius: 4px;
    font-weight: 700;
    font-family: 'IBM Plex Mono', monospace;
    letter-spacing: 0.05em;
    white-space: nowrap;
  }}

  .finding-title {{
    font-weight: 600;
    flex: 1;
    font-size: 0.9rem;
  }}

  .finding-endpoint {{
    font-family: 'IBM Plex Mono', monospace;
    font-size: 0.75rem;
    color: var(--text-muted);
    max-width: 280px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }}

  .chevron {{
    color: var(--text-muted);
    font-size: 0.75rem;
    transition: transform 0.2s;
  }}

  .finding.open .chevron {{ transform: rotate(180deg); }}

  .finding-body {{
    display: none;
    padding: 0 16px 16px;
    border-top: 1px solid var(--border);
  }}

  .finding.open .finding-body {{ display: block; }}

  .meta-row {{
    display: flex;
    gap: 10px;
    flex-wrap: wrap;
    padding: 12px 0;
    font-size: 0.78rem;
  }}

  .plugin-tag, .cwe, .cvss, .param {{
    background: var(--bg3);
    border: 1px solid var(--border);
    padding: 2px 8px;
    border-radius: 4px;
    font-family: 'IBM Plex Mono', monospace;
    color: var(--text-muted);
  }}

  .section {{ margin: 12px 0; }}
  .section h4 {{ font-size: 0.8rem; color: var(--text-muted); margin-bottom: 6px; text-transform: uppercase; letter-spacing: 0.06em; }}
  .section p {{ font-size: 0.88rem; line-height: 1.6; white-space: pre-wrap; }}

  .payload {{
    font-family: 'IBM Plex Mono', monospace;
    font-size: 0.8rem;
    color: var(--high);
    background: var(--bg3);
    padding: 8px 12px;
    border-radius: 4px;
    margin-top: 10px;
  }}

  pre.evidence {{
    background: var(--bg3);
    border: 1px solid var(--border);
    padding: 12px;
    border-radius: 4px;
    font-family: 'IBM Plex Mono', monospace;
    font-size: 0.78rem;
    overflow-x: auto;
    margin-top: 10px;
    color: var(--text-muted);
    white-space: pre-wrap;
    word-break: break-all;
  }}

  .tech-group {{ display: flex; align-items: center; gap: 8px; margin-bottom: 10px; flex-wrap: wrap; }}
  .tech-cat {{ font-size: 0.75rem; color: var(--text-muted); min-width: 80px; text-transform: uppercase; letter-spacing: 0.06em; }}
  .tech-tag {{ background: var(--bg3); border: 1px solid var(--border); padding: 3px 10px; border-radius: 12px; font-size: 0.8rem; }}

  table {{ width: 100%; border-collapse: collapse; font-size: 0.82rem; }}
  th {{ background: var(--bg3); padding: 10px 12px; text-align: left; font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--text-muted); border-bottom: 1px solid var(--border); }}
  td {{ padding: 8px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  tr:hover td {{ background: var(--bg2); }}
  code.url {{ font-size: 0.78rem; color: var(--accent); word-break: break-all; }}
  .method {{ background: var(--bg3); padding: 2px 6px; border-radius: 3px; font-family: 'IBM Plex Mono', monospace; font-size: 0.75rem; }}
  .sc-2xx {{ color: var(--low); }}
  .sc-3xx {{ color: var(--medium); }}
  .sc-4xx {{ color: var(--text-muted); }}

  footer {{ text-align: center; padding: 40px; color: var(--text-muted); font-size: 0.78rem; border-top: 1px solid var(--border); margin-top: 60px; }}

  .disclaimer {{
    background: #1a1005;
    border: 1px solid #854d0e;
    border-radius: 8px;
    padding: 14px 16px;
    font-size: 0.82rem;
    color: #fbbf24;
    margin-bottom: 30px;
  }}
</style>
</head>
<body>
<header>
  <div class="logo">WebSec<span>Scanner</span> v1.0</div>
  <div class="risk-badge">Risk Score: <strong>{risk_score}</strong>/100</div>
</header>

<main>
  <div class="disclaimer">
    ⚠️ This report is for authorized security testing and educational purposes only.
    Do not scan systems without explicit written permission.
  </div>

  <h1>Security Scan Report</h1>
  <div class="target-url">{target}</div>
  <div class="meta">Generated: {generated} &nbsp;·&nbsp; Duration: {duration}s</div>

  <h2>Summary</h2>
  <div class="stats-grid">
    <div class="stat-card">
      <div class="value" style="color:#e6edf3">{total_endpoints}</div>
      <div class="label">Endpoints</div>
    </div>
    <div class="stat-card">
      <div class="value" style="color:#e6edf3">{total_findings}</div>
      <div class="label">Total Findings</div>
    </div>
    <div class="stat-card">
      <div class="value" style="color:#dc2626">{critical}</div>
      <div class="label">Critical</div>
    </div>
    <div class="stat-card">
      <div class="value" style="color:#ea580c">{high}</div>
      <div class="label">High</div>
    </div>
    <div class="stat-card">
      <div class="value" style="color:#ca8a04">{medium}</div>
      <div class="label">Medium</div>
    </div>
    <div class="stat-card">
      <div class="value" style="color:#16a34a">{low}</div>
      <div class="label">Low</div>
    </div>
    <div class="stat-card">
      <div class="value" style="color:#2563eb">{info}</div>
      <div class="label">Info</div>
    </div>
  </div>

  <h2>Technologies Detected</h2>
  <div style="margin-bottom: 30px">{techs_html}</div>

  <h2>Findings</h2>
  <div class="filter-bar">
    <button class="filter-btn active" onclick="filterFindings('all', this)">All</button>
    <button class="filter-btn" onclick="filterFindings('critical', this)">🔴 Critical</button>
    <button class="filter-btn" onclick="filterFindings('high', this)">🟠 High</button>
    <button class="filter-btn" onclick="filterFindings('medium', this)">🟡 Medium</button>
    <button class="filter-btn" onclick="filterFindings('low', this)">🟢 Low</button>
    <button class="filter-btn" onclick="filterFindings('info', this)">🔵 Info</button>
  </div>

  <div id="findings-container">
    {findings_html}
  </div>

  <h2>Discovered Endpoints</h2>
  <table>
    <thead>
      <tr><th>URL</th><th>Method</th><th>Status</th><th>Params</th><th>Forms</th></tr>
    </thead>
    <tbody>{endpoints_html}</tbody>
  </table>
</main>

<footer>
  Generated by WebSec Scanner v1.0 &nbsp;·&nbsp; Educational Use Only &nbsp;·&nbsp;
  Always obtain written authorization before scanning
</footer>

<script>
function toggleFinding(header) {{
  header.parentElement.classList.toggle('open');
}}

function filterFindings(severity, btn) {{
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.querySelectorAll('.finding').forEach(f => {{
    f.style.display = (severity === 'all' || f.dataset.severity === severity) ? '' : 'none';
  }});
}}
</script>
</body>
</html>"""


__all__ = ["Reporter"]
