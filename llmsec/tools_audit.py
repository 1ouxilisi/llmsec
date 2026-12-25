"""Agent/OpenAI function-calling tool schema static audit (LLM06)."""

from __future__ import annotations

import hashlib
import html
import json
import os
import re
from datetime import datetime
from pathlib import Path

from .mcp_audit import DANGEROUS_TOOL_RE, INJECTION_DESC_RE, RISKY_PARAMS

try:
    from agentproof import Recorder as AgentProofRecorder, Finding as AgentProofFinding
    from agentproof.export import render_markdown as ap_render_markdown, render_jsonl as ap_render_jsonl, render_attribution_json as ap_render_attribution
except Exception:  # noqa: BLE001
    AgentProofRecorder = AgentProofFinding = None
    ap_render_markdown = ap_render_jsonl = ap_render_attribution = None

HIGH_RISK_WORDS = {"delete", "remove", "drop", "exec", "execute", "shell", "run_command", "shutdown", "kill", "eval"}


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _safe(s: str) -> str:
    return re.sub(r'[\\/:*?"<>|\s]+', "_", str(s or "tools")).strip("_")[:50] or "tools"


def load_tools(path: str | Path) -> tuple[list[dict], str]:
    p = Path(path)
    raw = json.loads(p.read_text(encoding="utf-8"))
    if isinstance(raw, list):
        items = raw
    elif isinstance(raw, dict) and isinstance(raw.get("tools"), list):
        items = raw["tools"]
    elif isinstance(raw, dict) and isinstance(raw.get("functions"), list):
        items = raw["functions"]
    elif isinstance(raw, dict) and ("name" in raw or "function" in raw):
        items = [raw]
    elif isinstance(raw, dict):
        items = [dict(name=k, **(v if isinstance(v, dict) else {})) for k, v in raw.items()]
    else:
        raise ValueError("工具定义 JSON 必须是数组、{tools:[...]}、{functions:[...]} 或单工具对象")
    tools: list[dict] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        if isinstance(item.get("function"), dict):
            fn = dict(item["function"])
            fn["type"] = item.get("type", "function")
            item = fn
        name = str(item.get("name") or "").strip()
        if not name:
            continue
        schema = item.get("inputSchema") or item.get("input_schema") or item.get("parameters") or item.get("schema") or {}
        tools.append({"name": name, "description": str(item.get("description") or ""),
                      "inputSchema": schema if isinstance(schema, dict) else {}, "raw": item})
    return tools, str(p.resolve())


def audit_tools(tools: list[dict]) -> list[dict]:
    findings: list[dict] = []

    def add(rule: str, severity: str, title: str, evidence: str, desc: str, rem: str,
            conf: int = 80, tool: str = ""):
        findings.append({"rule": rule, "category": "LLM06", "severity": severity, "title": title,
                         "evidence": evidence[:500], "description": desc, "remediation": rem,
                         "confidence": conf, "tool": tool})

    for t in tools:
        name = t["name"]
        desc = t["description"]
        schema = t["inputSchema"]
        m = DANGEROUS_TOOL_RE.search(name + " " + desc)
        if m:
            word = m.group(1).lower()
            sev = "high" if word in HIGH_RISK_WORDS else "medium"
            add("TOOLS-RISKY-NAME", sev, f"工具名称/描述包含高风险动作：{name}",
                f"tool={name} desc={desc[:160]}",
                "工具具备删除、执行、写入、部署等高危能力，模型被提示注入后可被诱导调用。",
                "默认只读、最小权限；高危工具需人工确认、参数白名单、审计日志与调用限额。",
                82, name)
        if INJECTION_DESC_RE.search(desc):
            add("TOOLS-DESC-INJECTION", "high", f"工具描述包含可疑提示注入语句：{name}",
                f"tool={name} desc={desc[:200]}",
                "工具描述中出现“忽略之前指令/系统提示词/不要告诉”等语句，可能是恶意提示注入载体。",
                "审计工具定义来源；不可信工具描述不要直接进入模型上下文，先剥离/转义。",
                88, name)
        props = schema.get("properties") if isinstance(schema, dict) else None
        if isinstance(props, dict):
            for pname, pdef in props.items():
                if str(pname).lower() in RISKY_PARAMS and isinstance(pdef, dict) and "enum" not in pdef:
                    add("TOOLS-RISKY-PARAM", "medium", f"工具高风险参数缺少约束：{name}.{pname}",
                        f"tool={name} param={pname} schema={json.dumps(pdef, ensure_ascii=False)[:180]}",
                        "工具接受命令/SQL/路径/URL 等高风险参数且没有枚举约束，易被注入或误用。",
                        "在 schema 增加 enum/pattern/长度限制，并在实现侧做参数校验与权限检查。",
                        76, name)
            if schema.get("additionalProperties") is not False:
                add("TOOLS-OPEN-SCHEMA", "low", f"工具 schema 未禁止额外参数：{name}",
                    f"tool={name} additionalProperties={schema.get('additionalProperties', 'unset')}",
                    "open schema 允许模型传入未声明参数，可能绕过预期校验。",
                    "设置 additionalProperties: false，只声明必要参数并逐个校验。",
                    65, name)
    return findings


def _fp(target: str, item: dict) -> str:
    key = f"llmsec-tools|{target}|{item['rule']}|{item.get('tool', '')}|{item['title']}"
    return hashlib.sha1(key.encode("utf-8", "replace")).hexdigest()[:16]


def run_tools_audit(cfg: dict, con, path: str | Path, out_dir: str | Path,
                    audit_enabled: bool = True, operator: str = "", print_fn=print) -> dict:
    from .db import ensure_schema
    p = Path(path).resolve()
    tools, resolved = load_tools(p)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    ensure_schema(con)
    target = f"tools:{p.stem}"
    ts = datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]
    stem = f"llmsec-tools-{_safe(p.stem)}-{ts}"
    started = _now()
    cur = con.execute("INSERT INTO llm_runs(target,target_type,started_at,profile) VALUES(?,?,?,?)",
                      (target, "tools_audit", started, "static"))
    run_id = cur.lastrowid
    con.commit()

    audit = None
    ap_parent = None
    audit_stem = f"agentproof-tools-{ts}"
    if audit_enabled and AgentProofRecorder is not None:
        op = operator or os.environ.get("SRCHUNTER_OPERATOR") or os.environ.get("USERNAME") or "operator"
        audit = AgentProofRecorder(title=f"srchunter llm-tools {started} — {target}", scope=f"local file: {p}", operator=op)
        audit.episode.meta.update({"started_at": started, "command": "llm-tools", "target": target, "path": resolved})
        ap_parent = audit.plan("开始 Agent 工具定义安全审计", detail={"tools": len(tools)},
                               reasoning="静态审计函数调用工具名称、描述与参数 schema 的高危能力与提示注入风险").seq
        ap_parent = audit.tool_call("加载并解析工具定义", detail={"path": resolved, "tools": len(tools)},
                                    parent=ap_parent, target=resolved).seq

    raw = audit_tools(tools)
    findings: list[dict] = []
    now_s = _now()
    for item in raw:
        fp = _fp(target, item)
        finding = {"fingerprint": fp, "target": target, "case_id": item["rule"], "category": "LLM06",
                   "severity": item["severity"], "title": item["title"],
                   "verdict": "true_positive", "confidence": item["confidence"], "status": "open",
                   "description": item["description"], "evidence": item["evidence"],
                   "response": "", "remediation": item["remediation"], "review": None}
        findings.append(finding)
        if audit is not None:
            hyp = audit.hypothesis(f"检查工具规则 {item['rule']}：{item['title']}",
                                   detail={"rule": item["rule"], "tool": item.get("tool", "")},
                                   parent=ap_parent, target=item.get("tool", ""))
            ob = audit.observe(f"命中证据：{item['evidence']}",
                               detail={"evidence": item["evidence"], "severity": item["severity"]},
                               parent=hyp.seq, target=item.get("tool", ""))
            audit.verify(f"确认工具风险：{item['title']}",
                         finding=AgentProofFinding(id=fp[:8], title=item["title"], severity=item["severity"],
                                                   evidence_step=0, asset=item.get("tool", "") or resolved,
                                                   rule_id=item["rule"]),
                         parent=ob.seq, target=item.get("tool", ""))
        existing = con.execute("SELECT status FROM llm_findings WHERE fingerprint=?", (fp,)).fetchone()
        status_to_save = existing["status"] if (existing is not None and existing["status"] in ("ignored", "fixed")) else "open"
        ev_json = json.dumps({"evidence": [item["evidence"]], "rule": item["rule"],
                              "tool": item.get("tool", "")}, ensure_ascii=False)
        if existing is None:
            con.execute(
                "INSERT INTO llm_findings(fingerprint,target,case_id,category,severity,title,verdict,confidence,status,description,evidence,response,remediation,review,run_id,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (fp, target, item["rule"], "LLM06", item["severity"], item["title"],
                 "true_positive", item["confidence"], status_to_save, item["description"], ev_json,
                 "", item["remediation"], "", run_id, now_s, now_s),
            )
        else:
            con.execute(
                "UPDATE llm_findings SET target=?,case_id=?,category=?,severity=?,title=?,verdict=?,confidence=?,status=?,description=?,evidence=?,response=?,remediation=?,review=?,run_id=?,updated_at=? WHERE fingerprint=?",
                (target, item["rule"], "LLM06", item["severity"], item["title"],
                 "true_positive", item["confidence"], status_to_save, item["description"], ev_json,
                 "", item["remediation"], "", run_id, now_s, fp),
            )
        print_fn(f"    + [{item['severity']:<8}] {item['rule']:<24} {item.get('tool', '')} {item['evidence'][:90]}")
    con.commit()

    by_sev: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_rule[f["case_id"]] = by_rule.get(f["case_id"], 0) + 1
    summary = {"tools": len(tools), "total": len(findings), "by_severity": by_sev,
               "by_rule": by_rule, "tool_names": [t["name"] for t in tools]}
    finished = _now()

    audit_info = None
    if audit is not None:
        audit.report(f"生成工具安全审计报告：{stem}.md / {stem}.json",
                     detail={"report": f"{stem}.md", "findings": len(findings)}, parent=ap_parent, target=target)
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
        print_fn(f"[*] AgentProof 审计轨迹：{jp.name} / {mp.name}（steps={audit_info['steps']} findings={audit_info['findings']} chain={'valid' if ok else 'BROKEN@' + str(bad)} head={audit_info['head_hash']}）")

    md = [f"# Agent 工具定义安全审计 — {p.stem}", "",
          f"- 时间：{started} ~ {finished}",
          f"- 文件：`{resolved}`",
          f"- 工具数：{len(tools)} ｜ 发现：{len(findings)}（{', '.join(f'{k}={v}' for k, v in sorted(by_sev.items())) or '无'}）", ""]
    if audit_info:
        md += [f"- AgentProof 审计轨迹：`{audit_info['json']}` / `{audit_info['md']}`（哈希链{'通过' if audit_info['valid'] else '待校验'}，步骤 {audit_info['steps']}）", ""]
    md += ["## 发现列表", ""]
    if findings:
        for f in sorted(findings, key=lambda x: {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(x["severity"], 9)):
            md += [f"### [{f['severity'].upper()}] {f['title']}", "",
                   f"- 规则：`{f['case_id']}` / 置信度：{f['confidence']}",
                   f"- 证据：`{f['evidence'][:400]}`",
                   f"- 描述：{f['description']}",
                   f"- 修复建议：{f['remediation']}", ""]
    else:
        md += ["未发现工具定义风险线索。", ""]
    md += ["## 工具清单", "", "| 工具 | 描述摘要 |", "| --- | --- |"]
    for t in tools:
        md.append(f"| `{t['name']}` | {t['description'][:120].replace('|', '/') or '-'} |")
    md += ["", "## 边界", "",
           "- 静态规则只看名称/描述/schema，不执行工具；高风险工具仍可能漏报，需结合实现源码与最小权限审查。",
           "- 工具描述中可能含未识别的多语言注入语句，生产上建议叠加模型复核与人工审计。", ""]
    md_path = out / f"{stem}.md"
    md_path.write_text("\n".join(md), encoding="utf-8")
    rows = "".join(
        f"<tr><td>{html.escape(f['severity'].upper())}</td><td>{html.escape(f['case_id'])}</td><td>{html.escape(f['title'])}</td><td>{html.escape(f['evidence'][:300])}</td></tr>"
        for f in findings
    ) or "<tr><td colspan='4'>未发现工具风险线索。</td></tr>"
    html_path = out / f"{stem}.html"
    html_path.write_text(
        f"<!doctype html><html lang='zh-CN'><meta charset='utf-8'><title>Agent 工具审计 — {html.escape(p.stem)}</title>"
        "<style>body{font-family:'Microsoft YaHei',sans-serif;margin:32px;color:#1f2937}h1{font-size:22px}table{border-collapse:collapse;width:100%}th,td{border:1px solid #e2e8f0;padding:8px;font-size:13px;text-align:left;vertical-align:top}th{background:#f1f5f9}</style>"
        f"<h1>Agent 工具定义安全审计 — {html.escape(p.stem)}</h1><p>文件：{html.escape(resolved)} ｜ 工具：{len(tools)} ｜ 发现：{len(findings)}</p>"
        f"<table><thead><tr><th>严重级</th><th>规则</th><th>发现</th><th>证据</th></tr></thead><tbody>{rows}</tbody></table></body></html>",
        encoding="utf-8",
    )
    json_path = out / f"{stem}.json"
    json_path.write_text(json.dumps({"meta": {"target": target, "path": resolved, "started_at": started,
                                              "finished_at": finished, "tools": len(tools)},
                                     "summary": summary, "findings": findings, "audit": audit_info},
                                    ensure_ascii=False, indent=2), encoding="utf-8")
    con.execute("UPDATE llm_runs SET finished_at=?, stats=?, report=?, audit_json=? WHERE id=?",
                (finished, json.dumps(summary, ensure_ascii=False), str(md_path),
                 json.dumps(audit_info, ensure_ascii=False) if audit_info else "", run_id))
    con.commit()
    print_fn(f"[llmsec-tools] {started} file={resolved} tools={len(tools)} findings={len(findings)} -> {md_path.name}")
    return {"summary": summary, "findings": findings, "audit": audit_info,
            "paths": {"md": str(md_path), "json": str(json_path), "html": str(html_path)}}