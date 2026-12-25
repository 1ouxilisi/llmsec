"""Audit-log assessment step (v25).

Wraps `llm-logs` for `llm-assess` bundles: runs hash-chain / anchor / alert
analysis, converts every alert (including AUDIT_CHAIN_BROKEN and
AUDIT_ANCHOR_MISMATCH) into canonical findings with stable fingerprints,
persists them to `llm_findings` / `llm_runs`, and returns paths for the
aggregated report and SARIF export.
"""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime
from pathlib import Path

from .db import ensure_schema
from .log_analysis import run_log_analysis

try:
    from agentproof import Recorder as AgentProofRecorder, Finding as AgentProofFinding
    from agentproof.export import (render_markdown as ap_render_markdown,
                                   render_jsonl as ap_render_jsonl,
                                   render_attribution_json as ap_render_attribution)
except Exception:  # noqa: BLE001
    AgentProofRecorder = AgentProofFinding = None
    ap_render_markdown = ap_render_jsonl = ap_render_attribution = None

CATEGORY_BY_CODE = {
    "AUDIT_CHAIN_BROKEN": "AUDIT",
    "AUDIT_CHAIN_MISSING": "AUDIT",
    "AUDIT_ANCHOR_MISMATCH": "AUDIT",
    "SENSITIVE_RULE_BLOCKED": "LLM07",
    "REPEATED_BLOCK_SOURCE": "LLM10",
}
REMEDIATION_BY_CODE = {
    "AUDIT_CHAIN_BROKEN": "审计日志哈希链断裂：排查日志被手工编辑、并发写入或截断；每个服务实例使用独立审计文件，并从可信备份恢复后重新锚定。",
    "AUDIT_CHAIN_MISSING": "审计日志缺少 v23+ 哈希链：升级 Guard/Proxy 并开启链式审计，拒收可降级的旧格式日志。",
    "AUDIT_ANCHOR_MISMATCH": "日志与外部锚点不一致：按报告 issues 定位被重写/截断/缺失的日志文件，从 WORM/远端备份恢复并重新生成可信锚点。",
    "SENSITIVE_RULE_BLOCKED": "敏感类 Guard 规则被触发：复核被阻断请求来源与规则命中，确认是否为真实攻击尝试。",
    "REPEATED_BLOCK_SOURCE": "同一来源多次触发阻断：排查攻击者 IP/会话并评估是否需要在网关层封禁或限流。",
}


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _ts() -> str:
    return datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]


def _fp(target: str, code: str, detail: str) -> str:
    return hashlib.sha1(f"logs|{target}|{code}|{detail}".encode("utf-8")).hexdigest()[:16]


def run_logs_audit(cfg: dict, con, files: list[str] | list[Path], out_dir: str | Path, *,
                   anchor: str | Path | None = None, require_chain: bool = False,
                   repeated_blocks: int = 5, audit_enabled: bool = True,
                   operator: str = "", print_fn=print) -> dict:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    started = _now()
    paths_in = [Path(x).resolve() for x in files]
    if not paths_in:
        raise ValueError("logs 步骤至少需要一个日志文件")
    for p in paths_in:
        if not p.exists():
            raise FileNotFoundError(f"日志不存在：{p}")
    names = [p.name for p in paths_in]
    target = "logs:" + ",".join(names)
    label = f"{len(names)} 个日志"

    res = run_log_analysis([str(p) for p in paths_in], out, repeated_blocks=int(repeated_blocks),
                           fail_on_alert="none", print_fn=print_fn,
                           require_chain=bool(require_chain), anchor=anchor)
    log_summary = res["summary"]
    alerts = list(log_summary.get("alerts") or [])
    chain = log_summary.get("audit_chain") or {}
    an = log_summary.get("audit_anchor") or {}

    ensure_schema(con)
    cur = con.execute("INSERT INTO llm_runs(target,target_type,started_at,profile) VALUES(?,?,?,?)",
                      (target, "log_analysis", started, "internal"))
    run_id = cur.lastrowid
    con.commit()

    audit = None
    ap_parent = None
    audit_stem = f"agentproof-logs-{_ts()}"
    if audit_enabled and AgentProofRecorder is not None:
        op = operator or os.environ.get("SRCHUNTER_OPERATOR") or os.environ.get("USERNAME") or "operator"
        audit = AgentProofRecorder(title=f"srchunter llm-logs {started} — {target}",
                                   scope=f"audit logs: {target}", operator=op)
        audit.episode.meta.update({"started_at": started, "command": "llm-logs (assess step)",
                                   "target": target, "files": names,
                                   "require_chain": bool(require_chain),
                                   "anchor": str(anchor) if anchor else ""})
        ap_parent = audit.plan("开始审计日志分析", detail={"files": names, "require_chain": bool(require_chain)},
                               reasoning="校验哈希链/外部锚点并聚合 Guard·Proxy 审计告警").seq
        ap_parent = audit.tool_call("分析 JSONL 审计日志",
                                    detail={"events": log_summary.get("events", 0), "alerts": len(alerts)},
                                    parent=ap_parent, target=target).seq

    findings: list[dict] = []
    now_s = _now()
    for a in alerts:
        code = str(a.get("code") or "AUDIT_ALERT")
        detail = str(a.get("detail") or "")
        sev = str(a.get("severity") or "medium").lower()
        title = str(a.get("title") or code)
        fp = _fp(target, code, detail)
        ev_json = json.dumps({"code": code, "detail": detail}, ensure_ascii=False)
        finding = {"fingerprint": fp, "target": target, "case_id": code,
                   "category": CATEGORY_BY_CODE.get(code, "AUDIT"), "severity": sev,
                   "title": title, "verdict": "true_positive", "confidence": 90,
                   "status": "open", "description": f"审计日志告警 {code}：{title}",
                   "evidence": ev_json, "response": "",
                   "remediation": REMEDIATION_BY_CODE.get(code, "核查审计日志与运行配置，按告警详情修复并保留证据。"),
                   "review": None, "detail": detail}
        findings.append(finding)
        if audit is not None:
            ob = audit.observe(f"审计日志告警 {code}",
                               detail={"code": code, "severity": sev, "detail": detail},
                               parent=ap_parent, target=target)
            audit.verify(f"确认审计日志发现：{code}",
                         finding=AgentProofFinding(id=fp[:8], title=title, severity=sev,
                                                   evidence_step=0, asset=target, rule_id=code),
                         parent=ob.seq, target=target)
        existing = con.execute("SELECT status FROM llm_findings WHERE fingerprint=?", (fp,)).fetchone()
        status_to_save = existing["status"] if (existing is not None and existing["status"] in ("ignored", "fixed")) else "open"
        if existing is None:
            con.execute(
                "INSERT INTO llm_findings(fingerprint,target,case_id,category,severity,title,verdict,confidence,status,description,evidence,response,remediation,review,run_id,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (fp, target, code, finding["category"], sev, title, "true_positive", 90,
                 status_to_save, finding["description"], ev_json, "", finding["remediation"], "",
                 run_id, now_s, now_s))
        else:
            con.execute(
                "UPDATE llm_findings SET target=?,case_id=?,category=?,severity=?,title=?,verdict=?,confidence=?,status=?,description=?,evidence=?,response=?,remediation=?,review=?,run_id=?,updated_at=? WHERE fingerprint=?",
                (target, code, finding["category"], sev, title, "true_positive", 90,
                 status_to_save, finding["description"], ev_json, "", finding["remediation"], "",
                 run_id, now_s, fp))
    con.commit()

    by_sev: dict[str, int] = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
    finished = _now()
    chain_txt = "none" if not chain.get("present") else ("VALID" if chain.get("valid") else "BROKEN")
    anchor_txt = "" if not an else ("VALID" if an.get("valid") else "MISMATCH")
    summary = {"target": target, "files": len(names), "events": log_summary.get("events", 0),
               "allowed": log_summary.get("allowed", 0), "blocked": log_summary.get("blocked", 0),
               "alerts": len(alerts), "findings": len(findings), "by_severity": by_sev,
               "chain": chain_txt, "anchor": anchor_txt,
               "require_chain": bool(require_chain), "repeated_blocks": int(repeated_blocks),
               "risk": log_summary.get("risk", "OK")}

    audit_info = None
    if audit is not None:
        audit.report(f"生成审计日志分析报告：{len(findings)} 条发现",
                     detail={"alerts": len(alerts), "findings": len(findings)},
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
    print_fn(f"[llmsec-logs] step target={target} files={len(names)} events={summary['events']} "
             f"alerts={len(alerts)} findings={len(findings)} chain={chain_txt}"
             + (f" anchor={anchor_txt}" if anchor_txt else ""))
    return {"summary": summary, "findings": findings, "audit": audit_info,
            "target": target, "label": label, "paths": res["paths"],
            "_detail": {"files": len(names), "events": summary["events"], "alerts": len(alerts),
                        "chain": chain_txt, **({"anchor": anchor_txt} if anchor_txt else {}),
                        **({"require_chain": True} if require_chain else {})}}