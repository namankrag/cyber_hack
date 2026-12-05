"""Render the pipeline result as JSON and a self-contained HTML report.

The HTML shows exactly what PS-02 asks to display for each issue: severity
rationale, exact affected code location, the patch diff + rationale, and the
test status (exploit blocked? regression green?).
"""
from __future__ import annotations

import html
import json
from pathlib import Path

from .redact import redact_obj, redact_text

from .pipeline import PipelineResult

_BADGE = {
    "FIXED & VERIFIED": ("#15803d", "#dcfce7"),
    "PATCH BREAKS APP": ("#b45309", "#fef3c7"),
    "PATCH INEFFECTIVE": ("#b91c1c", "#fee2e2"),
    "PATCH BYPASSABLE": ("#b91c1c", "#fee2e2"),
    "NOT CONFIRMED (likely false positive)": ("#64748b", "#f1f5f9"),
    "ERROR": ("#b91c1c", "#fee2e2"),
}


def _cvss_dict(finding) -> dict:
    """CVSS assessment for the report (never breaks rendering: {} on miss)."""
    try:
        from .models import cvss_for_finding
        a = cvss_for_finding(finding)
        return {"vector": a.vector, "base_score": a.base_score,
                "severity": a.severity, "metrics": dict(a.metrics)}
    except Exception:  # noqa: BLE001 - unmapped rule renders without CVSS
        return {}


def to_dict(result: PipelineResult) -> dict:
    issues = []
    for it in result.issues:
        f = it.finding
        v = it.verification
        issues.append({
            "rule_id": f.rule_id,
            "cwe": f.cwe,
            "title": f.title,
            "severity": f.severity.value,
            "severity_rationale": f.severity_rationale,
            "location": f"{f.file}:{f.line}",
            "route": f.route,
            "method": f.method,
            "param": f.param,
            "sink": f.sink,
            "snippet": f.snippet,
            "confirmed": it.confirmed,
            "exploit_evidence": it.exploit_evidence,
            "status": it.status,
            "patch_rationale": v.patch_rationale if v else None,
            "diff": v.diff if v else None,
            "regression_after": [
                {"name": c.name, "passed": c.passed} for c in v.regression_after
            ] if v else None,
            "exploit_blocked_after": (not v.patched_exploited) if v else None,
            "accepted": v.accepted if v else None,
            "variants_blocked": v.variants_blocked if v else None,
            "variants_total": v.variants_total if v else None,
            "bypass_payload": v.bypass_payload if v else None,
            "coverage": dict(v.coverage) if v else None,
            "lines_added": v.lines_added if v else None,
            "lines_removed": v.lines_removed if v else None,
            "functions_touched": list(v.functions_touched) if v else None,
            "is_minimal": v.is_minimal if v else None,
            "cvss": _cvss_dict(it.finding),
        })
    return {
        "target": result.target,
        "engine": result.engine,
        "engine_warnings": list(result.engine_warnings),
        "summary": {"confirmed": result.confirmed, "fixed": result.fixed,
                    "total_findings": len(result.issues),
                    # Noise funnel: raw alerts N -> confirmed M -> fixed K,
                    # plus scanner precision before vs after exploit
                    # confirmation. Old keys are kept unchanged.
                    "raw_alerts": result.raw_alerts,
                    "precision_before": round(result.precision_before, 4),
                    "precision_after": round(result.precision_after, 4)},
        "issues": issues,
    }


def write_json(result: PipelineResult, path: str | Path) -> None:
    Path(path).write_text(json.dumps(redact_obj(to_dict(result)), indent=2),
                           encoding="utf-8")


def write_html(result: PipelineResult, path: str | Path) -> None:
    d = redact_obj(to_dict(result))
    rows = []
    for it in d["issues"]:
        color, bg = _BADGE.get(it["status"], ("#334155", "#f1f5f9"))
        reg = it["regression_after"] or []
        reg_pass = sum(1 for c in reg if c["passed"])
        exploit_line = ("✓ blocked" if it["exploit_blocked_after"]
                        else "✗ still exploitable") if it["confirmed"] else "—"
        cvss = it.get("cvss") or {}
        cvss_row = ""
        if cvss:
            cvss_row = (f"<tr><th>CVSS v3.1</th><td><code>"
                        f"{html.escape(cvss['vector'])}</code> "
                        f"<b>{cvss['base_score']:.1f} "
                        f"{html.escape(cvss['severity'])}</b></td></tr>")
        size_row = ""
        if it.get("functions_touched") is not None and it.get("diff"):
            funcs = ", ".join(html.escape(f) for f in it["functions_touched"])
            minimal = ("minimal" if it.get("is_minimal")
                       else "<b>NOT MINIMAL</b>")
            size_row = (f"<tr><th>Patch size</th><td>"
                        f"+{it['lines_added']}/-{it['lines_removed']} "
                        f"in {funcs} &middot; {minimal}</td></tr>")
        cov = it.get("coverage") or {}
        cov_line = ""
        if cov:
            cells = " · ".join(f"{html.escape(name)} {frac:.0%}"
                               for name, frac in sorted(cov.items()))
            cov_line = (f"<tr><th>Patch coverage</th><td>{cells}</td></tr>")
        var_line = cov_line
        if it.get("variants_total"):
            var_line = (f"<tr><th>Payload variants</th><td>"
                        f"{it['variants_blocked']}/{it['variants_total']} "
                        f"blocked</td></tr>")
            if it.get("bypass_payload"):
                var_line += (f"<tr><th>Bypass variant</th><td><code>"
                             f"{html.escape(it['bypass_payload'])}</code></td></tr>")
        diff_html = (f"<pre class='diff'>{_color_diff(it['diff'])}</pre>"
                     if it["diff"] else "<p class='muted'>no patch applied</p>")
        rows.append(f"""
        <section class="card">
          <div class="head">
            <div>
              <span class="cwe">{html.escape(it['cwe'])}</span>
              <span class="title">{html.escape(it['title'])}</span>
            </div>
            <span class="badge" style="color:{color};background:{bg}">{html.escape(it['status'])}</span>
          </div>
          <table class="meta">
            <tr><th>Severity</th><td><b>{it['severity'].upper()}</b> — {html.escape(it['severity_rationale'])}</td></tr>
            <tr><th>Location</th><td><code>{html.escape(it['location'])}</code></td></tr>
            {cvss_row}
            {size_row}
          <tr><th>Request shape</th><td><code>{html.escape(it['method'])} {html.escape(it['route'])}</code> · param <code>{html.escape(it['param'])}</code> → sink <code>{html.escape(it['sink'])}</code></td></tr>
            <tr><th>Offending code</th><td><code>{html.escape(it['snippet'])}</code></td></tr>
            <tr><th>Exploit (proof it's real)</th><td>{html.escape(it['exploit_evidence'])}</td></tr>
            <tr><th>Patch rationale</th><td>{html.escape(it['patch_rationale'] or '—')}</td></tr>
            <tr><th>Test status</th><td>exploit after patch: <b>{exploit_line}</b> &nbsp;·&nbsp; regression: <b>{reg_pass}/{len(reg)} passing</b></td></tr>
            {var_line}
          </table>
          {diff_html}
        </section>""")

    s = d["summary"]
    funnel = (f"Raw alerts <b>{s['raw_alerts']}</b> &rarr; confirmed "
              f"<b>{s['confirmed']}</b> &rarr; fixed <b>{s['fixed']}</b> "
              f"&nbsp;·&nbsp; scanner precision before confirmation "
              f"<b>{s['precision_before']:.0%}</b>, after "
              f"<b>{s['precision_after']:.0%}</b> "
              f"(unconfirmed alerts are dropped, never patched).")
    doc = f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PatchProof Report</title>
<style>
  :root {{ --ink:#0f172a; --muted:#64748b; --line:#e2e8f0; --accent:#1e3a8a; }}
  * {{ box-sizing:border-box; }}
  body {{ font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;
         color:var(--ink); max-width:900px; margin:0 auto; padding:24px 16px; background:#fff; }}
  h1 {{ margin:0 0 4px; }}
  .sub {{ color:var(--muted); margin:0 0 16px; }}
  .kpis {{ display:flex; gap:12px; margin:0 0 20px; }}
  .kpi {{ flex:1; background:#f1f5f9; border:1px solid var(--line); border-radius:10px; padding:12px; text-align:center; }}
  .kpi b {{ display:block; font-size:26px; color:var(--accent); }}
  .kpi span {{ color:var(--muted); font-size:12px; }}
  .card {{ border:1px solid var(--line); border-radius:12px; padding:16px; margin:0 0 16px; }}
  .head {{ display:flex; justify-content:space-between; align-items:center; gap:10px; margin-bottom:10px; }}
  .cwe {{ font:600 12px/1 ui-monospace,monospace; background:#eef2ff; color:var(--accent); padding:4px 7px; border-radius:6px; margin-right:8px; }}
  .title {{ font-weight:600; }}
  .badge {{ font:600 12px/1 sans-serif; padding:6px 10px; border-radius:999px; white-space:nowrap; }}
  table.meta {{ width:100%; border-collapse:collapse; margin:6px 0; }}
  table.meta th {{ text-align:left; color:var(--muted); font-weight:500; width:190px; vertical-align:top; padding:4px 8px 4px 0; font-size:13px; }}
  table.meta td {{ padding:4px 0; font-size:13px; }}
  code {{ background:#f1f5f9; padding:1px 5px; border-radius:4px; font-size:12px; }}
  pre.diff {{ background:#0f172a; color:#e2e8f0; padding:12px; border-radius:8px; overflow:auto; font-size:12px; line-height:1.5; }}
  pre.diff .add {{ color:#4ade80; }} pre.diff .del {{ color:#f87171; }} pre.diff .hdr {{ color:#94a3b8; }}
  .muted {{ color:var(--muted); }}
  footer {{ color:var(--muted); font-size:12px; margin-top:24px; border-top:1px solid var(--line); padding-top:10px; }}
</style></head><body>
<h1>🛡️ PatchProof Report</h1>
<p class="sub">Find the flaw, prove the fix. Target: <code>{html.escape(d['target'])}</code></p>
<p class="sub">{funnel}</p>
<div class="kpis">
  <div class="kpi"><b>{s['total_findings']}</b><span>findings</span></div>
  <div class="kpi"><b>{s['confirmed']}</b><span>confirmed by exploit</span></div>
  <div class="kpi"><b>{s['fixed']}</b><span>fixed &amp; verified</span></div>
</div>
{''.join(rows)}
<footer>Every finding above is confirmed by an executable exploit before it is acted on, and every accepted
fix is proven to block that exploit while the regression suite stays green. Synthetic data only.</footer>
</body></html>"""
    Path(path).write_text(redact_text(doc), encoding="utf-8")


# --------------------------------------------------------------------------
# Item-6 SARIF 2.1.0 output: the same findings, machine-readable for PR gates.
# Every issue becomes one SARIF result carrying rule/CWE/severity/location +
# patch status; the run carries the noise-funnel summary as properties. The
# CI gate (`.github/workflows/patchproof.yml`) uploads this file and fails
# unless every confirmed finding is FIXED & VERIFIED.
# --------------------------------------------------------------------------

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

_SEVERITY_TO_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}


def _sarif_uri(path: str) -> str:
    """Repo-relative artifact URI with forward slashes (SARIF wants URIs)."""
    return str(path).replace("\\", "/")


def to_sarif(result: PipelineResult) -> dict:
    """Render a pipeline result as a SARIF 2.1.0 log dict."""
    rules: list[dict] = []
    rule_index: dict[str, int] = {}
    for it in result.issues:
        if it.finding.rule_id not in rule_index:
            rule_index[it.finding.rule_id] = len(rules)
            rules.append({
                "id": it.finding.rule_id,
                "name": it.finding.title,
                "shortDescription": {"text": it.finding.title},
                "fullDescription": {"text": it.finding.severity_rationale},
                "properties": {
                    "cwe": it.finding.cwe,
                    "severity": it.finding.severity.value,
                },
            })
    sarif_results = []
    for it in result.issues:
        f = it.finding
        v = it.verification
        reg = v.regression_after if v else []
        sarif_results.append({
            "ruleId": f.rule_id,
            "ruleIndex": rule_index[f.rule_id],
            # M23: unconfirmed findings (incl. planted decoys) are notes,
            # never error-level results, and say so in the message.
            "level": (_SEVERITY_TO_SARIF_LEVEL.get(f.severity.value, "warning")
                      if it.confirmed else "note"),
            "message": {
                "text": (("" if it.confirmed else
                          ("UNCONFIRMED (decoy) - " if f.rule_id.endswith("-decoy")
                           else "UNCONFIRMED (likely false positive) - "))
                         + f"{it.status}: {f.title} "
                         f"({f.cwe}, severity {f.severity.value}). "
                         f"{it.exploit_evidence or ''}").strip(),
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": _sarif_uri(f.file)},
                    "region": {
                        "startLine": f.line,
                        "snippet": {"text": f.snippet},
                    },
                },
            }],
            "properties": {
                "cwe": f.cwe,
                "severity": f.severity.value,
                "severity_rationale": f.severity_rationale,
                "confirmed": it.confirmed,
                "decoy": f.rule_id.endswith("-decoy"),
                "patch_status": it.status,
                "patch_accepted": bool(v and v.accepted),
                "exploit_blocked_after": (not v.patched_exploited) if v else None,
                "regression_passed": (
                    f"{sum(1 for c in reg if c.passed)}/{len(reg)}"
                    if v else None),
                "variants_blocked": v.variants_blocked if v else None,
                "variants_total": v.variants_total if v else None,
                "bypass_payload": v.bypass_payload if v else None,
            },
        })
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {
                "driver": {
                    "name": "PatchProof",
                    "version": "0.1.0",
                    "informationUri": "https://github.com/agentshield/patchproof",
                    "rules": rules,
                },
            },
            "results": sarif_results,
            "properties": {
                "patchproof": {
                    "target": result.target,
                    "engine": result.engine,
                    "engine_warnings": list(result.engine_warnings),
                    "raw_alerts": result.raw_alerts,
                    "confirmed": result.confirmed,
                    "fixed": result.fixed,
                    "precision_before": round(result.precision_before, 4),
                    "precision_after": round(result.precision_after, 4),
                },
            },
        }],
    }


def validate_sarif(doc: dict) -> list[str]:
    """Shape-check a SARIF log dict. Returns error strings ([] means valid).

    Used by `patchproof sarif --check`-style flows and the CI workflow step:
    it asserts SARIF 2.1.0 shape plus the PatchProof gate contract (every
    result names a declared rule/CWE/severity/location and carries a patch
    status). It is not a JSON-schema validator — just the load-bearing shape.
    """
    errors: list[str] = []
    if not isinstance(doc, dict):
        return ["top level must be an object"]
    if doc.get("version") != SARIF_VERSION:
        errors.append(f"version must be {SARIF_VERSION!r}, "
                      f"got {doc.get('version')!r}")
    runs = doc.get("runs")
    if not isinstance(runs, list) or not runs:
        return errors + ["runs must be a non-empty array"]
    for ri, run in enumerate(runs):
        driver = (run.get("tool") or {}).get("driver") or {}
        if driver.get("name") != "PatchProof":
            errors.append(f"runs[{ri}].tool.driver.name must be 'PatchProof'")
        rule_ids = {r.get("id") for r in driver.get("rules", [])}
        if not rule_ids or None in rule_ids:
            errors.append(f"runs[{ri}].tool.driver.rules must declare rule ids")
        results = run.get("results")
        if not isinstance(results, list):
            errors.append(f"runs[{ri}].results must be an array")
            continue
        for n, res in enumerate(results):
            where = f"runs[{ri}].results[{n}]"
            if res.get("ruleId") not in rule_ids:
                errors.append(f"{where}.ruleId {res.get('ruleId')!r} "
                              f"is not a declared rule")
            if res.get("level") not in {"none", "note", "warning", "error"}:
                errors.append(f"{where}.level {res.get('level')!r} is invalid")
            locs = res.get("locations") or []
            try:
                phys = locs[0]["physicalLocation"]
                uri = phys["artifactLocation"]["uri"]
                line = phys["region"]["startLine"]
            except (IndexError, KeyError, TypeError):
                errors.append(f"{where} must carry "
                              f"locations[0].physicalLocation.artifactLocation.uri "
                              f"+ region.startLine")
            else:
                if not uri or not isinstance(line, int) or line < 1:
                    errors.append(f"{where} has a bad location "
                                  f"(uri={uri!r}, startLine={line!r})")
            props = res.get("properties") or {}
            for key in ("cwe", "severity", "confirmed", "patch_status"):
                if key not in props:
                    errors.append(f"{where}.properties.{key} is missing")
    return errors


def write_sarif(result: PipelineResult, path: str | Path) -> None:
    Path(path).write_text(json.dumps(redact_obj(to_sarif(result)), indent=2),
                           encoding="utf-8")


def _color_diff(diff: str) -> str:
    out = []
    for line in diff.splitlines():
        e = html.escape(line)
        if line.startswith("+") and not line.startswith("+++"):
            out.append(f"<span class='add'>{e}</span>")
        elif line.startswith("-") and not line.startswith("---"):
            out.append(f"<span class='del'>{e}</span>")
        elif line.startswith(("@@", "+++", "---")):
            out.append(f"<span class='hdr'>{e}</span>")
        else:
            out.append(e)
    return "\n".join(out)
