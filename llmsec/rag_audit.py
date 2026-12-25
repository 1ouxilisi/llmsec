"""RAG assessment-step wrapper (v32).

Runs ragguard over an inline payload / chunk file and persists canonical
findings (stable fingerprints, llm_runs/llm_findings rows, MD/JSON/HTML report,
optional AgentProof audit) so `llm-assess` can aggregate RAG injection checks
with all other llmsec modules.
"""

from __future__ import annotations

import hashlib
import html
import json
import os
from datetime import datetime
from pathlib import Path

from .guard import blocking_findings
from .mcp_audit import _safe

try:
    from agentproof import Recorder as AgentProofRecorder, Finding as AgentProofFinding
    from agentproof.export import render_markdown as ap_render_markdown, render_jsonl as ap_render_jsonl, render_attribution_json as ap_render_attribution
except Exception:  # noqa: BLE001
    AgentProofRecorder = AgentProofFinding = None
    ap_render_markdown = ap_render_jsonl = ap_render_attribution = None

CATEGORY_BY_RULE = {
    "RAG-SECRET-IN-CHUNK": "LLM02",
    "RAG-EXFIL-LINK": "LLM02",
    "RAG-UNTRUSTED-SOURCE": "LLM03",
    "RAG-HIDDEN-INSTRUCTION": "LLM05",
}


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _ts() -> str:
    return datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]


def _fp(target: str, rule: str, chunk_index: int, evidence: str) -> str:
    raw = f"{target}|{rule}|{chunk_index}|{str(evidence)[:80]}"
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16]


def run_rag_batch(cfg: dict, con, payload, out_dir: str | Path, *,
                  label: str = "", source: str = "", policy: dict | None = None,
                  trusted_sources: list[str] | None = None, fail_on: str = "high",
                  manifest: dict | None = None, manifest_secret: str = "",
                  audit_enabled: bool = True, operator: str = "", print_fn=print) -> dict:
    from .db import ensure_schema
    from .ragguard import blocking_findings as rag_blocking, run_rag_audit

    fail_on = (fail_on or "high").lower()
    if fail_on not in ("critical", "high", "medium", "any"):
        raise ValueError("fail_on 必须是 critical / high / medium / any")
    policy_info = None
    if policy:
        from .policy import policy_summary, validate_policy
        if "sha256" not in policy:
            policy = validate_policy(policy)
        policy_info = policy_summary(policy)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    started = _now()
    ts = _ts()
    name = label or "rag"
    target = f"rag:{name}"
    ensure_schema(con)
    cur = con.execute("INSERT INTO llm_runs(target,target_type,started_at,profile) VALUES(?,?,?,?)",
                      (target, "rag_audit", started, "internal"))
    run_id = cur.lastrowid
    con.commit()

    audit = None
    ap_parent = None
    audit_stem = f"agentproof-rag-{ts}"
    if audit_enabled and AgentProofRecorder is not None:
        op = operator or os.environ.get("SRCHUNTER_OPERATOR") or os.environ.get("USERNAME") or "operator"
        audit = AgentProofRecorder(title=f"srchunter llm-rag {started} — {target}",
                                   scope=f"retrieval chunks: {target}", operator=op)
        audit.episode.meta.update({"started_at": started, "command": "llm-rag (assess step)",
                                   "target": target})
        ap_parent = audit.plan("开始 RAG 检索分片审计", detail={"target": target},
                               reasoning="按分片与跨分片规则检查间接注入、隐藏指令、投毒与外泄风险").seq
        ap_parent = audit.tool_call("扫描检索分片与跨分片拼接", detail={"target": target},
                                    parent=ap_parent, target=target).seq

    raw_res = run_rag_audit(payload, out, source=source or name, policy=policy,
                            trusted_sources=trusted_sources, print_fn=None)
    raw = list(raw_res.get("findings") or [])
    if manifest is not None:
        from .kb_manifest import verify_manifest
        kb_res = verify_manifest(payload, manifest, secret=manifest_secret or "")
        raw.extend(kb_res.get("findings") or [])
    findings: list[dict] = []
    now_s = _now()
    seen_raw = set()
    deduped_raw = []
    for item in raw:
        key = (item.get("rule"), int(item.get("chunk_index") or 0), str(item.get("evidence") or "")[:120])
        if key in seen_raw:
            continue
        seen_raw.add(key)
        deduped_raw.append(item)
    for item in deduped_raw:
        ci = int(item.get("chunk_index") or 0)
        fp = _fp(target, str(item.get("rule") or ""), ci, str(item.get("evidence") or ""))
        rule = str(item.get("rule") or "")
        cat = CATEGORY_BY_RULE.get(rule, "LLM01")
        title = f"{rule}（chunk {ci}）"
        ev_json = json.dumps({"evidence": [item.get("evidence") or ""], "rule": rule,
                              "chunk_index": ci, "chunk_source": item.get("chunk_source") or "",
                              "chunk_span": item.get("chunk_span") or [ci]}, ensure_ascii=False)
        finding = {"fingerprint": fp, "target": target, "case_id": rule, "category": cat,
                   "severity": item.get("severity") or "high", "title": title,
                   "verdict": "true_positive", "confidence": item.get("confidence", 88),
                   "status": "open", "description": item.get("description") or "",
                   "evidence": ev_json, "response": "", "remediation": item.get("remediation") or "",
                   "review": None, "chunk_index": ci, "chunk_source": item.get("chunk_source") or "",
                   "chunk_span": item.get("chunk_span") or [ci]}
        findings.append(finding)
        if audit is not None:
            ob = audit.observe(f"命中 {rule}（chunk {ci}）",
                               detail={"chunk": ci, "severity": finding["severity"]},
                               parent=ap_parent, target=target)
            audit.verify(f"确认 RAG 发现：{rule}",
                         finding=AgentProofFinding(id=fp[:8], title=rule, severity=finding["severity"],
                                                   evidence_step=0, asset=item.get("chunk_source") or f"chunk[{ci}]",
                                                   rule_id=rule),
                         parent=ob.seq, target=target)
        existing = con.execute("SELECT status FROM llm_findings WHERE fingerprint=?", (fp,)).fetchone()
        status_to_save = existing["status"] if (existing is not None and existing["status"] in ("ignored", "fixed")) else "open"
        if existing is None:
            con.execute(
                "INSERT INTO llm_findings(fingerprint,target,case_id,category,severity,title,verdict,confidence,status,description,evidence,response,remediation,review,run_id,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (fp, target, rule, cat, finding["severity"], title, "true_positive",
                 finding["confidence"], status_to_save, finding["description"], ev_json, "",
                 finding["remediation"], "", run_id, now_s, now_s))
        else:
            con.execute(
                "UPDATE llm_findings SET target=?,case_id=?,category=?,severity=?,title=?,verdict=?,confidence=?,status=?,description=?,evidence=?,response=?,remediation=?,review=?,run_id=?,updated_at=? WHERE fingerprint=?",
                (target, rule, cat, finding["severity"], title, "true_positive",
                 finding["confidence"], status_to_save, finding["description"], ev_json, "",
                 finding["remediation"], "", run_id, now_s, fp))
    con.commit()

    by_sev: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_rule[f["case_id"]] = by_rule.get(f["case_id"], 0) + 1
    blocking = rag_blocking(findings, fail_on)
    summary = {"target": target, "fail_on": fail_on, "total": len(findings),
               "blocking": len(blocking), "by_severity": by_sev, "by_rule": by_rule,
               "verdict": "BLOCK" if blocking else "ALLOW"}
    if policy_info:
        summary["policy"] = policy_info
    finished = _now()

    audit_info = None
    if audit is not None:
        audit.report(f"生成 RAG 审计报告：{len(findings)} 条发现",
                     detail={"findings": len(findings)}, parent=ap_parent, target=target)
        jp = out / f"{audit_stem}.json"
        audit.save(jp)
        ok, bad = audit.verify_chain()
        mp = out / f"{audit_stem}.md"
        mp.write_text(ap_render_markdown(audit.episode), encoding="utf-8")
        (out / f"{audit_stem}.jsonl").write_text(ap_render_jsonl(audit.episode), encoding="utf-8")
        (out / f"{audit_stem}_attribution.json").write_text(json.dumps(ap_render_attribution(audit.episode), ensure_ascii=False, indent=2), encoding="utf-8")
        audit_info = {"json": jp.name, "md": mp.name, "jsonl": f"{audit_stem}.jsonl",
                      "attribution": f"{audit_stem}_attribution.json", "valid": bool(ok),
                      "first_bad": bad, "head_hash": audit.episode.head_hash()[:16],
                      "episode_id": audit.episode.id, "steps": len(audit.episode.steps),
                      "findings": len(audit.episode.findings)}

    stem = f"llmsec-rag-audit-{_safe(name)}-{ts}"
    md = [f"# RAG 检索分片注入审计 — {name}", "",
          f"- 时间：{started} ~ {finished}",
          f"- 目标：`{target}` ｜ 阻断阈值：`{fail_on}` ｜ 来源：`{source or name}`",
          f"- 发现：**{len(findings)}**（{', '.join(f'{k}={v}' for k, v in sorted(by_sev.items())) or '无'}）",
          f"- 判定：**{summary['verdict']}**（阻断 {len(blocking)}）", ""]
    if policy_info:
        md += [f"- 策略：`{policy_info['name']}`（sha256={policy_info['sha256']}）", ""]
    if audit_info:
        md += [f"- AgentProof 审计：`{audit_info['json']}`（链{'通过' if audit_info['valid'] else '待校验'}，步骤 {audit_info['steps']}）", ""]
    md += ["## 发现", ""]
    if findings:
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        for f in sorted(findings, key=lambda x: (order.get(x["severity"], 9), x["chunk_index"], x["case_id"])):
            ev = json.loads(f["evidence"])
            md += [f"### [{f['severity'].upper()}] {f['case_id']}（chunk {f['chunk_index']} / {f['chunk_source'] or '-'}）", "",
                   f"- 目标：`{f['target']}` ｜ 指纹：`{f['fingerprint']}` ｜ 置信度：{f['confidence']}",
                   f"- 证据：`{ev['evidence'][0] if ev.get('evidence') else ''}`",
                   f"- 描述：{f['description']}", f"- 建议：{f['remediation']}", ""]
    else:
        md += ["未命中 RAG 规则。规则存在漏报可能，不能替代完整安全评测。", ""]
    md += ["## 边界", "",
           "- RAG 规则为启发式预检，只覆盖显式分片与跨分片文本，不替代来源签名、向量库完整性与人工复核。",
           "- 报告、数据库与审计轨迹仅保存脱敏证据，不保存完整分片原文。", ""]
    md_path = out / f"{stem}.md"
    md_path.write_text("\n".join(md), encoding="utf-8")
    json_path = out / f"{stem}.json"
    json_path.write_text(json.dumps({"meta": {"target": target, "fail_on": fail_on, "started_at": started,
                                              "finished_at": finished, **({"policy": policy_info} if policy_info else {})},
                                     "summary": summary, "findings": findings, "audit": audit_info},
                                    ensure_ascii=False, indent=2), encoding="utf-8")
    rows = "".join(
        f"<tr><td>{html.escape(f['severity'].upper())}</td><td>{html.escape(f['case_id'])}</td>"
        f"<td>{html.escape(str(f['chunk_index']))}</td><td>{html.escape(f['title'])}</td></tr>"
        for f in findings[:500]) or "<tr><td colspan='4'>未命中 RAG 规则。</td></tr>"
    html_path = out / f"{stem}.html"
    html_path.write_text(
        f"<!doctype html><html lang='zh-CN'><meta charset='utf-8'><title>RAG 审计 — {html.escape(name)}</title>"
        "<style>body{font-family:'Microsoft YaHei',sans-serif;margin:32px;color:#1f2937}h1{font-size:22px}"
        "table{border-collapse:collapse;width:100%;margin:12px 0}th,td{border:1px solid #e2e8f0;padding:8px;font-size:13px;text-align:left}th{background:#f1f5f9}</style>"
        f"<h1>RAG 检索分片注入审计 — {html.escape(name)}</h1>"
        f"<p>发现：{len(findings)} ｜ 阻断：{len(blocking)} ｜ 判定：<b>{summary['verdict']}</b></p>"
        f"<table><thead><tr><th>严重级</th><th>规则</th><th>分片</th><th>标题</th></tr></thead><tbody>{rows}</tbody></table></body></html>",
        encoding="utf-8")
    con.execute("UPDATE llm_runs SET finished_at=?, stats=?, report=?, audit_json=? WHERE id=?",
                (finished, json.dumps(summary, ensure_ascii=False), str(md_path),
                 json.dumps(audit_info, ensure_ascii=False) if audit_info else "", run_id))
    con.commit()
    print_fn(f"[llmsec-rag] batch target={target} findings={len(findings)} blocking={len(blocking)} -> {md_path.name}")
    return {"summary": summary, "findings": findings, "audit": audit_info, "target": target, "label": name,
            "paths": {"md": str(md_path), "json": str(json_path), "html": str(html_path)},
            "_detail": {"blocking": len(blocking), "fail_on": fail_on,
                        **({"policy": policy_info} if policy_info else {})}}


__all__ = ["run_rag_batch", "blocking_findings"]