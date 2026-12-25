"""MCP gateway audit-log assessment step (v47).

Wraps `gateway_audit.write_gateway_audit_report` for `llm-assess` bundles:
runs the analyzer, converts every aggregated gateway finding (plus chain /
parse anomalies) into canonical findings with stable fingerprints, persists
them to `llm_findings` / `llm_runs`, optionally records an AgentProof audit,
and returns report paths for the aggregated report, Gate, baseline and SARIF.
"""

from __future__ import annotations

import json
import os
from datetime import datetime
from pathlib import Path

from .db import ensure_schema
from .gateway_audit import write_gateway_audit_report

try:
    from agentproof import Recorder as AgentProofRecorder, Finding as AgentProofFinding
    from agentproof.export import (render_markdown as ap_render_markdown,
                                   render_jsonl as ap_render_jsonl,
                                   render_attribution_json as ap_render_attribution)
except Exception:  # noqa: BLE001
    AgentProofRecorder = AgentProofFinding = None
    ap_render_markdown = ap_render_jsonl = ap_render_attribution = None

CATEGORY_BY_CODE = {
    "MCP-GW-RESULT-INJECTION": "LLM01",
    "MCP-GW-TOOL-DENIED": "LLM06",
    "MCP-GW-ARG-BLOCKED": "LLM06",
    "MCP-GW-TOOL-NOT-PINNED": "LLM06",
    "MCP-MANIFEST-TOOL-CHANGED": "LLM06",
    "MCP-MANIFEST-TOOL-ADDED": "LLM06",
    "MCP-MANIFEST-TOOL-REMOVED": "LLM06",
    "MCP-GW-AUDIT-CHAIN-INVALID": "AUDIT",
    "MCP-GW-AUDIT-NO-CHAIN": "AUDIT",
    "MCP-GW-AUDIT-PARSE-ERROR": "AUDIT",
    "MCP-GW-AUDIT-ANCHOR-MISMATCH": "AUDIT",
    "MCP-GW-AUDIT-ANCHOR-SIGNATURE-INVALID": "AUDIT",
    "MCP-GW-AUDIT-ANCHOR-UNSIGNED": "AUDIT",
    "MCP-GW-AUDIT-ANCHOR-ROLLBACK": "AUDIT",
    "MCP-GW-AUDIT-ANCHOR-HISTORY-INVALID": "AUDIT",
}
DEFAULT_CATEGORY = "MCP"
DEFAULT_REMEDIATION = "人工复核该 MCP 网关审计事件对应的工具、调用来源与策略配置，必要时收紧清单或策略。"


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _ts() -> str:
    return datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]


def run_gateway_audit_step(cfg: dict, con, paths: list[str] | list[Path], out_dir: str | Path, *,
                           fail_on: str = "high", require_chain: bool = False,
                           ignore_monitor: bool = False, anchor: str | Path | None = None,
                           anchor_out: str | Path | None = None,
                           anchor_history: str | Path | None = None,
                           anchor_secret: str = "",
                           anchor_key_id: str = "", require_signed_anchor: bool = False,
                           audit_enabled: bool = True,
                           operator: str = "", print_fn=print) -> dict:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    started = _now()
    res = write_gateway_audit_report(list(paths), out, fail_on=fail_on,
                                     require_chain=require_chain,
                                     ignore_monitor=ignore_monitor,
                                     anchor=anchor, anchor_out=anchor_out,
                                     anchor_history=anchor_history,
                                     anchor_secret=anchor_secret,
                                     anchor_key_id=anchor_key_id,
                                     require_signed_anchor=require_signed_anchor,
                                     print_fn=print_fn)
    file_infos = list(res.get("files") or [])
    names = [str(x.get("file") or "") for x in file_infos if x.get("file")]
    target = "gateway-audit:" + (",".join(names) if names else "logs")
    label = f"{len(names)} 个网关日志" if names else "MCP 网关日志"
    raw_findings = list(res.get("findings") or [])

    ensure_schema(con)
    cur = con.execute("INSERT INTO llm_runs(target,target_type,started_at,profile) VALUES(?,?,?,?)",
                      (target, "gateway_audit", started, "internal"))
    run_id = cur.lastrowid
    con.commit()

    audit = None
    ap_parent = None
    audit_stem = f"agentproof-gateway-audit-{_ts()}"
    if audit_enabled and AgentProofRecorder is not None:
        op = operator or os.environ.get("SRCHUNTER_OPERATOR") or os.environ.get("USERNAME") or "operator"
        audit = AgentProofRecorder(title=f"srchunter llm-gateway-audit {started} — {target}",
                                   scope=f"mcp gateway audit logs: {target}", operator=op)
        audit.episode.meta.update({"started_at": started, "command": "llm-gateway-audit (assess step)",
                                   "target": target, "files": names,
                                   "require_chain": bool(require_chain),
                                   "ignore_monitor": bool(ignore_monitor), "fail_on": fail_on,
                                   "anchor": str(anchor) if anchor else "",
                                   "anchor_out": str(anchor_out) if anchor_out else "",
                                   "anchor_history": str(anchor_history) if anchor_history else "",
                                   "anchor_key_id": str(anchor_key_id or ""),
                                   "require_signed_anchor": bool(require_signed_anchor),
                                   "anchor_secret_provided": bool(anchor_secret),
                                   "anchor_signed": res["summary"].get("anchor_signed"),
                                   "anchor_signature_valid": res["summary"].get("anchor_signature_valid")})
        ap_parent = audit.plan("开始分析 MCP 网关审计日志", detail={"files": names, "require_chain": bool(require_chain)},
                               reasoning="校验哈希链并聚合网关阻断/监控事件为规范发现").seq
        ap_parent = audit.tool_call("分析 MCP 网关 JSONL 审计日志",
                                    detail={"events": res["summary"].get("events", 0),
                                            "findings": len(raw_findings)},
                                    parent=ap_parent, target=target).seq

    findings: list[dict] = []
    excluded_monitor = 0
    now_s = _now()
    for f in raw_findings:
        decision = str(f.get("decision") or "")
        if ignore_monitor and decision == "monitor":
            excluded_monitor += 1
            continue
        fp = str(f.get("fingerprint") or "")
        if not fp:
            continue
        code = str(f.get("case_id") or "MCP-GW-EVENT")
        sev = str(f.get("severity") or "medium").lower()
        title = str(f.get("title") or code)
        evidence = str(f.get("evidence") or "")
        remediation = str(f.get("remediation") or DEFAULT_REMEDIATION)
        description = f"MCP 网关审计发现 {code}：{title}；{evidence}"
        finding = {
            "fingerprint": fp, "target": str(f.get("target") or target), "case_id": code,
            "category": CATEGORY_BY_CODE.get(code, DEFAULT_CATEGORY), "severity": sev,
            "title": title, "verdict": "true_positive",
            "confidence": int(f.get("confidence") or 80), "status": "open",
            "description": description, "evidence": evidence, "response": "",
            "remediation": remediation, "review": None,
            "tool": str(f.get("tool") or "-"), "decision": decision,
        }
        findings.append(finding)
        if audit is not None:
            ob = audit.observe(f"MCP 网关审计发现 {code}",
                               detail={"code": code, "severity": sev, "decision": decision,
                                       "target": finding["target"], "tool": finding["tool"]},
                               parent=ap_parent, target=finding["target"])
            audit.verify(f"确认 MCP 网关审计发现：{code}",
                         finding=AgentProofFinding(id=fp[:8], title=title, severity=sev,
                                                   evidence_step=0, asset=finding["target"], rule_id=code),
                         parent=ob.seq, target=finding["target"])
        existing = con.execute("SELECT status,review FROM llm_findings WHERE fingerprint=?", (fp,)).fetchone()
        status_to_save = existing["status"] if (existing is not None and existing["status"] in ("ignored", "fixed")) else "open"
        review_to_save = str(existing["review"] or "") if existing is not None else ""
        if existing is None:
            con.execute(
                "INSERT INTO llm_findings(fingerprint,target,case_id,category,severity,title,verdict,confidence,status,description,evidence,response,remediation,review,run_id,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (fp, finding["target"], code, finding["category"], sev, title, "true_positive",
                 finding["confidence"], status_to_save, description, evidence, "", remediation,
                 review_to_save, run_id, now_s, now_s))
        else:
            con.execute(
                "UPDATE llm_findings SET target=?,case_id=?,category=?,severity=?,title=?,verdict=?,confidence=?,status=?,description=?,evidence=?,response=?,remediation=?,review=?,run_id=?,updated_at=? WHERE fingerprint=?",
                (finding["target"], code, finding["category"], sev, title, "true_positive",
                 finding["confidence"], status_to_save, description, evidence, "", remediation,
                 review_to_save, run_id, now_s, fp))
    con.commit()

    by_sev: dict[str, int] = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
    summary = dict(res["summary"])
    summary.update({"target": target, "files": len(names), "findings": len(findings),
                    "findings_total": int(res["summary"].get("findings", len(raw_findings))),
                    "monitor_excluded": excluded_monitor, "by_severity": by_sev})
    finished = _now()

    audit_info = None
    if audit is not None:
        audit.report(f"生成 MCP 网关审计分析报告：{len(findings)} 条发现",
                     detail={"findings": len(findings), "excluded_monitor": excluded_monitor},
                     parent=ap_parent, target=target)
        jp = out / f"{audit_stem}.json"
        audit.save(jp)
        ok, bad = audit.verify_chain()
        mp = out / f"{audit_stem}.md"
        mp.write_text(ap_render_markdown(audit.episode), encoding="utf-8")
        (out / f"{audit_stem}.jsonl").write_text(ap_render_jsonl(audit.episode), encoding="utf-8")
        (out / f"{audit_stem}_attribution.json").write_text(
            json.dumps(ap_render_attribution(audit.episode), ensure_ascii=False, indent=2), encoding="utf-8")
        audit_info = {"json": jp.name, "md": mp.name, "jsonl": f"{audit_stem}.jsonl",
                      "attribution": f"{audit_stem}_attribution.json", "valid": bool(ok),
                      "first_bad": bad, "head_hash": audit.episode.head_hash()[:16],
                      "episode_id": audit.episode.id, "steps": len(audit.episode.steps),
                      "findings": len(audit.episode.findings)}
        summary["audit"] = audit_info

    con.execute("UPDATE llm_runs SET finished_at=?, stats=?, report=?, audit_json=? WHERE id=?",
                (finished, json.dumps(summary, ensure_ascii=False), str(res["paths"]["md"]),
                 json.dumps(audit_info, ensure_ascii=False) if audit_info else "", run_id))
    con.commit()
    print_fn(f"[llmsec-gateway-audit-step] target={target} files={len(names)} events={summary.get('events', 0)} "
             f"blocked={summary.get('blocked', 0)} monitor={summary.get('monitor', 0)} findings={len(findings)}")
    return {"summary": summary, "findings": findings, "audit": audit_info,
            "target": target, "label": label, "paths": res["paths"],
            "_detail": {"files": len(names), "events": summary.get("events", 0),
                        "allowed": summary.get("allowed", 0), "blocked": summary.get("blocked", 0),
                        "monitor": summary.get("monitor", 0),
                        "findings": len(findings), "monitor_excluded": excluded_monitor,
                        "chain_valid": bool(summary.get("chain_valid")),
                        "parse_errors": int(summary.get("parse_errors", 0)),
                        "verdict": summary.get("verdict", ""),
                        **({"anchor_valid": summary.get("anchor_valid")} if summary.get("anchor_valid") is not None else {}),
                        **({"anchor_issues": summary.get("anchor_issues", 0)} if summary.get("anchor_valid") is not None else {}),
                        **({"anchor_signed": summary.get("anchor_signed")} if summary.get("anchor_signed") is not None else {}),
                        **({"anchor_signature_valid": summary.get("anchor_signature_valid")} if summary.get("anchor_signature_valid") is not None else {}),
                        **({"anchor_key_id": summary.get("anchor_key_id")} if summary.get("anchor_key_id") else {}),
                        **({"anchor_out_signed": True} if summary.get("anchor_out_signed") else {}),
                        **({"anchor_history_valid": summary.get("anchor_history_valid")} if summary.get("anchor_history_valid") is not None else {}),
                        **({"anchor_history_issues": summary.get("anchor_history_issues", 0)} if summary.get("anchor_history_valid") is not None else {}),
                        **({"anchor_history_entries": summary.get("anchor_history_entries", 0)} if summary.get("anchor_history_valid") is not None else {}),
                        **({"anchor_history_appended": True} if summary.get("anchor_history_appended") else {}),
                        **({"require_chain": True} if require_chain else {}),
                        **({"ignore_monitor": True} if ignore_monitor else {})}}