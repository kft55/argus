"""JSON, Markdown and HTML reports."""

from __future__ import annotations

import html
import json
from pathlib import Path

from .findings import SEVERITY_ORDER, Finding

COLORS = {"critical": "#b42318", "warning": "#b08800", "info": "#1c7ed6", "pass": "#2b8a3e"}


def overall_status(findings: list[Finding]) -> str:
    sev = {f.severity for f in findings}
    return "Critical" if "critical" in sev else "Needs attention" if "warning" in sev else "Pass"




def write_json(data: dict, path: Path) -> Path:
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return path


def _counts(findings: list[dict]) -> dict:
    c = {"critical": 0, "warning": 0, "info": 0, "pass": 0}
    for f in findings:
        c[f["severity"]] += 1
    return c


def write_markdown(data: dict, path: Path) -> Path:
    site = [f for f in data["findings"] if not f["check"].startswith("code.")]
    code = [f for f in data["findings"] if f["check"].startswith("code.")]
    L = [f"# Argus Security Review: {data.get('target') or data.get('code_root')}", "",
         f"- **Scan date:** {data['date']}", f"- **Overall status:** {data['status']}"]
    for label, items in (("Live site", site), ("Code review", code)):
        if items:
            c = _counts(items)
            L.append(f"- **{label}:** {c['critical']} critical · {c['warning']} warning · {c['info']} info · {c['pass']} pass")
    cmp = data.get("comparison", {})
    if cmp and not cmp.get("first_run"):
        L += ["", f"## Changes since {cmp.get('previous_date')}", "",
              f"- New issues: {len(cmp['new'])}", f"- Fixed: {len(cmp['fixed'])}", f"- Still open: {len(cmp['still_open'])}"]
        L += [f"  - NEW: {f['title']} ({f['location']})" for f in cmp["new"]]
        L += [f"  - FIXED: {f['title']} ({f['location']})" for f in cmp["fixed"]]
    for label, items in (("Live site findings", site), ("Code review findings", code)):
        items = [f for f in items if f["severity"] != "pass"]
        if not items:
            continue
        L += ["", f"## {label}", "", "| Severity | Issue | Where | What it means | Fix |", "|---|---|---|---|---|"]
        for f in sorted(items, key=lambda f: -SEVERITY_ORDER[f["severity"]]):
            L.append(f"| {f['severity'].upper()} | {f['title']} | `{f['location']}` | {f['detail']} | {f['fix']} |")
    if data.get("raw", {}).get("paths"):
        L += ["", "## Raw evidence: path status codes", ""] + [f"- `{p}` → {s}" for p, s in data["raw"]["paths"].items()]
    path.write_text("\n".join(L).replace("\r", "") + "\n", encoding="utf-8")
    return path


def write_html(data: dict, path: Path) -> Path:
    e = html.escape
    status_color = {"Critical": COLORS["critical"], "Needs attention": COLORS["warning"], "Pass": COLORS["pass"]}[data["status"]]
    site = [f for f in data["findings"] if not f["check"].startswith("code.")]
    code = [f for f in data["findings"] if f["check"].startswith("code.")]

    def table(items: list[dict], title: str) -> str:
        if not items:
            return ""
        rows = "".join(
            f"<tr><td><span class='pill' style='background:{COLORS[f['severity']]}'>{f['severity'].upper()}</span></td>"
            f"<td><b>{e(f['title'])}</b><div class='muted'>{e(f['detail'])}</div>"
            f"{'<code class=ev>' + e(f['evidence']) + '</code>' if f['evidence'] else ''}</td>"
            f"<td><code>{e(f['location'])}</code></td><td>{e(f['fix'])}</td></tr>"
            for f in sorted(items, key=lambda f: -SEVERITY_ORDER[f["severity"]])
        )
        c = _counts(items)
        return (f"<h2>{title}</h2><p class='muted'>{c['critical']} critical · {c['warning']} warning · "
                f"{c['info']} info · {c['pass']} pass</p><table><tr><th>Status</th><th>Issue</th><th>Where</th>"
                f"<th>Fix</th></tr>{rows}</table>")

    cmp = data.get("comparison", {})
    cmp_html = ""
    if cmp and not cmp.get("first_run"):
        li = "".join(f"<li class='new'>NEW · {e(f['title'])} <code>{e(f['location'])}</code></li>" for f in cmp["new"])
        li += "".join(f"<li class='fixed'>FIXED · {e(f['title'])} <code>{e(f['location'])}</code></li>" for f in cmp["fixed"])
        cmp_html = (f"<h2>Changes since {e(cmp.get('previous_date', ''))}</h2><p>{len(cmp['new'])} new · "
                    f"{len(cmp['fixed'])} fixed · {len(cmp['still_open'])} still open</p><ul>{li}</ul>")

    tls = data.get("raw", {}).get("tls") or {}
    tls_card = f"<div class='card'><div class='v'>{tls.get('days_left', '–')}</div><div class='l'>Days until TLS cert expires</div></div>" if tls else ""
    sc, cc = _counts(site), _counts(code)

    page = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Argus Security Review</title>
<style>
body{{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;background:#f6f7f9;color:#1f2328}}
main{{max-width:1100px;margin:0 auto;padding:32px 20px}} h1{{margin:0}} .muted{{color:#6b7280;font-size:13px}}
.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin:20px 0}}
.card{{background:#fff;border:1px solid #e5e7eb;border-radius:10px;padding:14px}} .v{{font-size:26px;font-weight:700}} .l{{color:#6b7280;font-size:13px}}
table{{border-collapse:collapse;width:100%;background:#fff;border:1px solid #e5e7eb;font-size:14px}}
td,th{{padding:9px 12px;border-bottom:1px solid #eef0f2;text-align:left;vertical-align:top}}
.pill{{color:#fff;font-size:11px;font-weight:700;padding:2px 8px;border-radius:99px}}
code{{font-size:12px;background:#f1f3f5;padding:1px 5px;border-radius:4px;word-break:break-all}}
.ev{{display:block;margin-top:6px}} li.new{{color:#b42318}} li.fixed{{color:#2b8a3e}}
</style></head><body><main>
<h1>Argus Security Review</h1>
<div class="muted">{e(data.get('target') or '')} {('· code: ' + e(data['code_root'])) if data.get('code_root') else ''} · {e(data['date'])}</div>
<div class="cards">
<div class="card"><div class="v" style="color:{status_color}">{e(data['status'])}</div><div class="l">Overall status</div></div>
{f"<div class='card'><div class='v'>{sc['critical']} / {sc['warning']}</div><div class='l'>Site: critical / warning</div></div>" if site else ''}
{f"<div class='card'><div class='v'>{cc['critical']} / {cc['warning']}</div><div class='l'>Code: critical / warning</div></div>" if code else ''}
{tls_card}
</div>
{cmp_html}
{table(site, 'Live site checks')}
{table(code, 'Code review')}
<p class="muted">Generated by Argus. Passive checks only; secrets are masked.</p>
</main></body></html>"""
    path.write_text(page, encoding="utf-8")
    return path
