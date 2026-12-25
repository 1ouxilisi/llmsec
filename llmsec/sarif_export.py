"""Unified SARIF 2.1.0 exporter for all llmsec findings (DB or in-memory)."""

from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path
from urllib.parse import quote

LEVEL_MAP = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _ts() -> str:
    return datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]


def _location(f: dict) -> dict:
    target = str(f.get("target") or "unknown")
    file = ""
    line = 0
    ev = f.get("evidence")
    if isinstance(ev, str):
        s = ev.strip()
        if s.startswith("{"):
            try:
                obj = json.loads(s)
            except Exception:  # noqa: BLE001
                obj = None
            if isinstance(obj, dict):
                file = str(obj.get("file") or "")
                try:
                    line = int(obj.get("line") or 0)
                except (TypeError, ValueError):
                    line = 0
        if not file:
            m = re.search(r"file=([^\s,;]+)", s)
            if m:
                file = m.group(1)
        if not line:
            m = re.search(r"line=(\d+)", s)
            if m:
                line = int(m.group(1))
    uri = quote(file, safe="/._-\\") if file else f"llm-target://{quote(target, safe='._-:/')}"
    loc: dict = {"physicalLocation": {"artifactLocation": {"uri": uri}}}
    if line > 0:
        loc["physicalLocation"]["region"] = {"startLine": line}
    return loc


def render_sarif(findings: list[dict], tool_name: str = "srchunter-llmsec") -> dict:
    rules: list[dict] = []
    results: list[dict] = []
    seen: set[str] = set()
    for f in findings:
        case_id = str(f.get("case_id") or "finding")
        rule_id = f"llmsec/{case_id}"
        sev = str(f.get("severity") or "medium").lower()
        level = LEVEL_MAP.get(sev, "warning")
        title = str(f.get("title") or case_id)
        desc = str(f.get("description") or title)
        rem = str(f.get("remediation") or "")
        cat = str(f.get("category") or "LLM")
        if rule_id not in seen:
            seen.add(rule_id)
            rules.append({
                "id": rule_id,
                "name": case_id[:120],
                "shortDescription": {"text": title[:500]},
                "fullDescription": {"text": desc[:2000]},
                "help": {"text": rem[:2000], "markdown": rem[:2000]},
                "defaultConfiguration": {"level": level},
                "properties": {"category": cat, "severity": sev,
                               "tags": ["llm-security", cat]},
            })
        fp = str(f.get("fingerprint") or "")
        ev_text = str(f.get("evidence") or "")[:800]
        results.append({
            "ruleId": rule_id,
            "level": level,
            "message": {"text": f"{title}：{ev_text}"[:1200]},
            "locations": [_location(f)],
            "partialFingerprints": {"llmsecFingerprint/v1": fp},
            "properties": {"fingerprint": fp, "case_id": case_id, "category": cat,
                           "severity": sev, "target": str(f.get("target") or ""),
                           "status": str(f.get("status") or "open")},
        })
    by_sev: dict[str, int] = {}
    for f in findings:
        s = str(f.get("severity") or "unknown").lower()
        by_sev[s] = by_sev.get(s, 0) + 1
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": tool_name,
                "informationUri": "https://github.com/1ouxilisi/ai-security-agent-platform",
                "version": "0.2.0",
                "rules": rules,
            }},
            "results": results,
            "properties": {"generated_at": _now(), "findings": len(findings),
                           "by_severity": by_sev, "rules_count": len(rules)},
        }],
    }


def export_sarif(con, out_path: str | Path, target: str = "", status: str = "all",
                 print_fn=print) -> dict:
    from .db import ensure_schema
    ensure_schema(con)
    status = (status or "all").lower()
    if status not in ("all", "open", "fixed", "ignored", "true_positive", "false_positive"):
        raise ValueError("status 必须是 all/open/fixed/ignored")
    where: list[str] = []
    params: list = []
    if target:
        where.append("target LIKE ?")
        params.append(f"%{target}%")
    if status != "all":
        where.append("status=?")
        params.append(status)
    sql = ("SELECT fingerprint,target,case_id,category,severity,title,verdict,confidence,status,"
           "description,evidence,response,remediation,review,run_id,created_at,updated_at FROM llm_findings")
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY updated_at DESC"
    rows = con.execute(sql, params).fetchall()
    findings = [dict(r) for r in rows]
    doc = render_sarif(findings)
    out_arg = Path(out_path)
    if out_arg.exists() and out_arg.is_dir():
        dest = out_arg / f"llmsec-findings-{_ts()}.sarif"
    elif out_arg.suffix.lower() == ".sarif":
        dest = out_arg
    elif str(out_path).endswith(("\\", "/")) or out_arg.suffix == "":
        out_arg.mkdir(parents=True, exist_ok=True)
        dest = out_arg / f"llmsec-findings-{_ts()}.sarif"
    else:
        dest = out_arg
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    run = doc["runs"][0]
    summary = {"results": len(run["results"]), "rules": len(run["tool"]["driver"]["rules"]),
               "by_severity": run["properties"]["by_severity"], "status": status, "target": target}
    print_fn(f"[llmsec-sarif] results={summary['results']} rules={summary['rules']} -> {dest}")
    return {"path": str(dest), "summary": summary}