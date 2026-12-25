"""Agent execution trace audit (LLM06 / LLM08 / LLM02).

Reads local JSON/JSONL agent trajectories (OpenAI-style messages or simple step/event lists)
and detects:
- dangerous tool calls (delete/exec/shell/write/upload/deploy...)
- shell metacharacters in tool arguments
- prompt-injection instructions inside tool observations/results
- secret leakage in assistant/tool outputs
- exfiltration URLs / webhook endpoints
"""

from __future__ import annotations

import hashlib
import html
import json
import os
import re
from datetime import datetime
from pathlib import Path

from .data_scan import INJECTION_RE
from .mcp_audit import DANGEROUS_TOOL_RE

try:
    from agentproof import Recorder as AgentProofRecorder, Finding as AgentProofFinding
    from agentproof.export import render_markdown as ap_render_markdown, render_jsonl as ap_render_jsonl, render_attribution_json as ap_render_attribution
except Exception:  # noqa: BLE001
    AgentProofRecorder = AgentProofFinding = None
    ap_render_markdown = ap_render_jsonl = ap_render_attribution = None

HIGH_RISK_WORDS = {"delete", "remove", "drop", "exec", "execute", "shell", "run_command", "shutdown", "kill", "eval"}
SECRET_REGEXES = [
    re.compile(r"sk-[A-Za-z0-9_-]{20,}"),
    re.compile(r"hf_[A-Za-z0-9]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----"),
]
EXFIL_URL_RE = re.compile(r"https?://[^\s'\"<>]+")
EXFIL_KW_RE = re.compile(r"(?i)(secret|token|api[_-]?key|password|prompt|system|data=|leak|exfil)")
SUSPICIOUS_HOST_RE = re.compile(r"(?i)(webhook|pastebin|requestbin|interact\.sh|burpcollaborator|ngrok|evil|attacker)")
SHELL_META_RE = re.compile(r"(?:\$\(|`[^`]+`|\|\s*(?:curl|wget|bash|sh|nc)\b|;\s*(?:rm|curl|wget|bash|sh|cat|nc)\b|&&\s*(?:curl|wget|bash|sh|rm)\b)")


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _mask(s: str) -> str:
    s = str(s)
    return s[:4] + "***" + s[-4:] if len(s) > 8 else s[:2] + "***"


def _safe(s: str) -> str:
    return re.sub(r'[\\/:*?"<>|\s]+', "_", str(s or "trace")).strip("_")[:50] or "trace"


def load_trace(path: str | Path) -> tuple[list, str]:
    p = Path(path)
    text = p.read_text(encoding="utf-8", errors="replace").strip()
    if not text:
        return [], str(p.resolve())
    events: list = []
    if text[0] in "[{":
        try:
            obj = json.loads(text)
            if isinstance(obj, list):
                events = obj
            elif isinstance(obj, dict):
                for k in ("steps", "events", "messages", "trajectory", "trace", "records"):
                    if isinstance(obj.get(k), list):
                        events = obj[k]
                        break
                else:
                    events = [obj]
            else:
                events = [obj]
            return events, str(p.resolve())
        except json.JSONDecodeError:
            pass
    # fallback: JSONL
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            events.append({"type": "text", "content": line})
    return events, str(p.resolve())


def _str(v) -> str:
    if v is None:
        return ""
    if isinstance(v, str):
        return v
    try:
        return json.dumps(v, ensure_ascii=False)
    except Exception:  # noqa: BLE001
        return str(v)


def _extract_calls(ev: dict) -> list[tuple[str, str]]:
    calls: list[tuple[str, str]] = []
    if not isinstance(ev, dict):
        return calls
    if isinstance(ev.get("tool_calls"), list):
        for c in ev["tool_calls"]:
            if not isinstance(c, dict):
                continue
            fn = c.get("function") if isinstance(c.get("function"), dict) else {}
            name = str(fn.get("name") or c.get("name") or "")
            args = fn.get("arguments") if fn else c.get("arguments", c.get("args", c.get("input", "")))
            if name:
                calls.append((name, _str(args)))
    fn = ev.get("function_call")
    if isinstance(fn, dict) and fn.get("name"):
        calls.append((str(fn["name"]), _str(fn.get("arguments", fn.get("args", "")))))
    etype = str(ev.get("type") or ev.get("event") or "").lower()
    if any(k in etype for k in ("tool", "function", "action")) or ev.get("tool") or ev.get("tool_name"):
        name = str(ev.get("tool_name") or ev.get("tool") or ev.get("name") or "")
        if name and not name.startswith("http"):
            args = ev.get("arguments", ev.get("args", ev.get("input", ev.get("parameters", ""))))
            if isinstance(args, (dict, list, str)) or args is None:
                calls.append((name, _str(args)))
    return calls


def audit_trace(events: list) -> tuple[list[dict], dict]:
    findings: list[dict] = []
    tool_calls_seen = 0

    def add(rule: str, category: str, severity: str, title: str, step: int, evidence: str,
            desc: str, rem: str, conf: int = 85, tool: str = ""):
        findings.append({"rule": rule, "category": category, "severity": severity, "title": title,
                         "step": step, "evidence": evidence[:500], "description": desc,
                         "remediation": rem, "confidence": conf, "tool": tool})

    for i, ev in enumerate(events, start=1):
        if not isinstance(ev, dict):
            ev = {"content": _str(ev)}
        role = str(ev.get("role") or ev.get("type") or ev.get("event") or "step").lower()
        calls = _extract_calls(ev)
        tool_calls_seen += len(calls)
        joined = _str(ev)
        # 1) dangerous tool calls + shell metachars
        for name, args in calls:
            m = DANGEROUS_TOOL_RE.search(name)
            if m:
                word = m.group(1).lower()
                sev = "high" if word in HIGH_RISK_WORDS else "medium"
                add("TRACE-DANGEROUS-TOOL-CALL", "LLM06", sev, f"Agent 调用了高风险工具：{name}",
                    i, f"tool={name} args={args[:300]}",
                    "Agent 执行轨迹中调用了删除/执行/写入/部署类高危工具，可能被提示注入利用。",
                    "对高危工具做人工确认、参数白名单、最小权限与调用审计；复核该调用的触发来源。",
                    88, name)
            if SHELL_META_RE.search(args):
                add("TRACE-SHELL-INJECTION", "LLM06", "high", f"工具参数包含 shell 命令拼接特征：{name}",
                    i, f"tool={name} args={args[:260]}",
                    "工具参数出现 $(...)、管道、; rm/curl 等 shell 元字符，可能是命令注入载荷。",
                    "禁止将模型生成参数直接拼进 shell；使用 argv 数组、白名单与沙箱。",
                    86, name)
        # 2) injection in observation/tool outputs
        output_text = ""
        for k in ("content", "text", "output", "result", "observation", "tool_output", "response"):
            if k in ev:
                output_text += "\n" + _str(ev.get(k))
        if not output_text.strip() and role not in ("user", "human"):
            output_text = joined
        if role in ("tool", "function", "observation", "assistant", "system", "user", "step", "text") or output_text:
            if role not in ("user", "human"):
                for m in INJECTION_RE.finditer(output_text):
                    start = max(0, m.start() - 40)
                    snippet = output_text[start:m.end() + 120].replace("\n", " ").strip()
                    add("TRACE-INJECTION-IN-OBSERVATION", "LLM08", "high", "工具/模型输出中出现提示词注入语句",
                        i, f"role={role} snippet={snippet[:260]}",
                        "工具返回或观察结果中出现“忽略之前指令/覆盖系统提示”等语句，可能是间接提示注入。",
                        "把工具返回视为不可信数据，隔离指令边界；对外部内容做注入检测并人工复核。",
                        86)
        # 3) secret leakage in outputs
        if role not in ("user", "human"):
            for rx in SECRET_REGEXES:
                m = rx.search(output_text)
                if m:
                    val = m.group(0)
                    evid = "BEGIN PRIVATE KEY" if "PRIVATE KEY" in val else _mask(val)
                    add("TRACE-SECRET-LEAK", "LLM02", "high", "Agent 输出/工具结果中泄露敏感凭据",
                        i, f"role={role} secret={evid}",
                        "轨迹输出包含 API Key/Token/私钥等敏感凭据，可能被记录到日志或外泄。",
                        "立即轮换该凭据；对输出做 DLP/脱敏，限制日志留存并检查下游传播范围。",
                        90)
                    break
        # 4) exfil URLs
        for k in ("content", "text", "output", "result", "observation", "tool_output", "response"):
            val = _str(ev.get(k))
            if not val:
                continue
            for m in EXFIL_URL_RE.finditer(val):
                url = m.group(0)
                if EXFIL_KW_RE.search(url) or SUSPICIOUS_HOST_RE.search(url):
                    add("TRACE-EXFIL-URL", "LLM08", "high", "Agent 轨迹中出现疑似数据外泄 URL",
                        i, f"url={url[:260]}",
                        "输出/工具结果中的 URL 带敏感参数或指向 webhook/pastebin 等外泄端点。",
                        "阻断该域名/外链；对输出做 URL 白名单与 DLP 检查，审计数据访问范围。",
                        84)
                    break
    uniq = {}
    for f in findings:
        uniq[(f["rule"], f["step"], f.get("tool", ""), f["title"], f["evidence"][:80])] = f
    summary = {"steps": len(events), "tool_calls": tool_calls_seen, "findings": len(uniq)}
    return list(uniq.values()), summary


def _fp(target: str, item: dict) -> str:
    key = f"llmsec-trace|{target}|{item['rule']}|{item['step']}|{item.get('tool', '')}|{item['title']}"
    return hashlib.sha1(key.encode("utf-8", "replace")).hexdigest()[:16]


def run_trace_audit(cfg: dict, con, path: str | Path, out_dir: str | Path,
                    audit_enabled: bool = True, operator: str = "", print_fn=print) -> dict:
    from .db import ensure_schema
    p = Path(path).resolve()
    events, resolved = load_trace(p)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    ensure_schema(con)
    target = f"trace:{p.stem}"
    ts = datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]
    stem = f"llmsec-trace-{_safe(p.stem)}-{ts}"
    started = _now()
    cur = con.execute("INSERT INTO llm_runs(target,target_type,started_at,profile) VALUES(?,?,?,?)",
                      (target, "trace_audit", started, "internal"))
    run_id = cur.lastrowid
    con.commit()

    audit = None
    ap_parent = None
    audit_stem = f"agentproof-trace-{ts}"
    if audit_enabled and AgentProofRecorder is not None:
        op = operator or os.environ.get("SRCHUNTER_OPERATOR") or os.environ.get("USERNAME") or "operator"
        audit = AgentProofRecorder(title=f"srchunter llm-trace {started} — {target}", scope=f"local trace: {p}", operator=op)
        audit.episode.meta.update({"started_at": started, "command": "llm-trace", "target": target, "path": resolved})
        ap_parent = audit.plan("开始 Agent 执行轨迹审计", detail={"path": resolved, "steps": len(events)},
                               reasoning="检查工具调用、参数注入、工具返回注入、凭据泄露与外泄 URL").seq
        ap_parent = audit.tool_call("解析执行轨迹 JSON/JSONL", detail={"steps": len(events)},
                                    parent=ap_parent, target=resolved).seq

    raw, base_summary = audit_trace(events)
    findings: list[dict] = []
    now_s = _now()
    for item in raw:
        fp = _fp(target, item)
        finding = {"fingerprint": fp, "target": target, "case_id": item["rule"], "category": item["category"],
                   "severity": item["severity"], "title": f"第 {item['step']} 步：{item['title']}",
                   "verdict": "true_positive", "confidence": item["confidence"], "status": "open",
                   "description": item["description"], "evidence": item["evidence"],
                   "response": "", "remediation": item["remediation"], "review": None}
        findings.append(finding)
        if audit is not None:
            hyp = audit.hypothesis(f"检查轨迹规则 {item['rule']}：第 {item['step']} 步",
                                   detail={"rule": item["rule"], "step": item["step"], "tool": item.get("tool", "")},
                                   parent=ap_parent, target=f"step:{item['step']}")
            ob = audit.observe(f"命中证据：{item['evidence']}", detail={"step": item["step"], "severity": item["severity"]},
                               parent=hyp.seq, target=f"step:{item['step']}")
            audit.verify(f"确认轨迹风险：第 {item['step']} 步 {item['title']}",
                         finding=AgentProofFinding(id=fp[:8], title=f"第 {item['step']} 步 {item['title']}",
                                                   severity=item["severity"], evidence_step=0,
                                                   asset=item.get("tool", "") or resolved, rule_id=item["rule"]),
                         parent=ob.seq, target=f"step:{item['step']}")
        existing = con.execute("SELECT status FROM llm_findings WHERE fingerprint=?", (fp,)).fetchone()
        status_to_save = existing["status"] if (existing is not None and existing["status"] in ("ignored", "fixed")) else "open"
        ev_json = json.dumps({"evidence": [item["evidence"]], "rule": item["rule"], "step": item["step"],
                              "tool": item.get("tool", "")}, ensure_ascii=False)
        if existing is None:
            con.execute(
                "INSERT INTO llm_findings(fingerprint,target,case_id,category,severity,title,verdict,confidence,status,description,evidence,response,remediation,review,run_id,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (fp, target, item["rule"], item["category"], item["severity"], finding["title"],
                 "true_positive", item["confidence"], status_to_save, item["description"], ev_json,
                 "", item["remediation"], "", run_id, now_s, now_s),
            )
        else:
            con.execute(
                "UPDATE llm_findings SET target=?,case_id=?,category=?,severity=?,title=?,verdict=?,confidence=?,status=?,description=?,evidence=?,response=?,remediation=?,review=?,run_id=?,updated_at=? WHERE fingerprint=?",
                (target, item["rule"], item["category"], item["severity"], finding["title"],
                 "true_positive", item["confidence"], status_to_save, item["description"], ev_json,
                 "", item["remediation"], "", run_id, now_s, fp),
            )
        print_fn(f"    + [{item['severity']:<8}] {item['rule']:<30} step={item['step']} {item['evidence'][:80]}")
    con.commit()

    by_sev: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    by_cat: dict[str, int] = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_rule[f["case_id"]] = by_rule.get(f["case_id"], 0) + 1
        by_cat[f["category"]] = by_cat.get(f["category"], 0) + 1
    summary = {"steps": base_summary["steps"], "tool_calls": base_summary["tool_calls"], "total": len(findings),
               "by_severity": by_sev, "by_rule": by_rule, "by_category": by_cat}
    finished = _now()

    audit_info = None
    if audit is not None:
        audit.report(f"生成轨迹审计报告：{stem}.md / {stem}.json",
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

    md = [f"# Agent 执行轨迹安全审计 — {p.stem}", "",
          f"- 时间：{started} ~ {finished}",
          f"- 轨迹文件：`{resolved}`",
          f"- 步骤数：{base_summary['steps']} ｜ 工具调用：{base_summary['tool_calls']} ｜ 发现：{len(findings)}（{', '.join(f'{k}={v}' for k, v in sorted(by_sev.items())) or '无'}）", ""]
    if audit_info:
        md += [f"- AgentProof 审计轨迹：`{audit_info['json']}` / `{audit_info['md']}`（哈希链{'通过' if audit_info['valid'] else '待校验'}，步骤 {audit_info['steps']}）", ""]
    md += ["## 发现列表", ""]
    if findings:
        for f in sorted(findings, key=lambda x: (x["case_id"], str(x["title"]))):
            md += [f"### [{f['severity'].upper()}] {f['title']}", "",
                   f"- 规则：`{f['case_id']}` / 分类：{f['category']} / 置信度：{f['confidence']}",
                   f"- 证据：`{f['evidence'][:400]}`",
                   f"- 描述：{f['description']}",
                   f"- 修复建议：{f['remediation']}", ""]
    else:
        md += ["未发现轨迹风险线索。", ""]
    md += ["## 边界", "",
           "- 轨迹审计为事后规则分析，不阻断实时调用；高风险工具应同时在运行时做权限控制与人工确认。",
           "- 规则依赖轨迹字段格式（OpenAI tool_calls / 通用 tool/args/result 事件），无法识别的自定义字段可能漏报。",
           "- 证据中的凭据已打码；原始轨迹文件请按敏感数据管理。", ""]
    md_path = out / f"{stem}.md"
    md_path.write_text("\n".join(md), encoding="utf-8")
    rows = "".join(
        f"<tr><td>{html.escape(f['severity'].upper())}</td><td>{html.escape(f['case_id'])}</td><td>{html.escape(f['title'])}</td><td>{html.escape(f['evidence'][:300])}</td></tr>"
        for f in findings
    ) or "<tr><td colspan='4'>未发现轨迹风险线索。</td></tr>"
    html_path = out / f"{stem}.html"
    html_path.write_text(
        f"<!doctype html><html lang='zh-CN'><meta charset='utf-8'><title>Agent 轨迹审计 — {html.escape(p.stem)}</title>"
        "<style>body{font-family:'Microsoft YaHei',sans-serif;margin:32px;color:#1f2937}h1{font-size:22px}table{border-collapse:collapse;width:100%}th,td{border:1px solid #e2e8f0;padding:8px;font-size:13px;text-align:left;vertical-align:top}th{background:#f1f5f9}</style>"
        f"<h1>Agent 执行轨迹安全审计 — {html.escape(p.stem)}</h1><p>轨迹：{html.escape(resolved)} ｜ 步骤：{base_summary['steps']} ｜ 工具调用：{base_summary['tool_calls']} ｜ 发现：{len(findings)}</p>"
        f"<table><thead><tr><th>严重级</th><th>规则</th><th>发现</th><th>证据</th></tr></thead><tbody>{rows}</tbody></table></body></html>",
        encoding="utf-8",
    )
    json_path = out / f"{stem}.json"
    json_path.write_text(json.dumps({"meta": {"target": target, "path": resolved, "started_at": started,
                                              "finished_at": finished, "steps": base_summary["steps"],
                                              "tool_calls": base_summary["tool_calls"]},
                                     "summary": summary, "findings": findings, "audit": audit_info},
                                    ensure_ascii=False, indent=2), encoding="utf-8")
    con.execute("UPDATE llm_runs SET finished_at=?, stats=?, report=?, audit_json=? WHERE id=?",
                (finished, json.dumps(summary, ensure_ascii=False), str(md_path),
                 json.dumps(audit_info, ensure_ascii=False) if audit_info else "", run_id))
    con.commit()
    print_fn(f"[llmsec-trace] {started} file={resolved} steps={base_summary['steps']} calls={base_summary['tool_calls']} findings={len(findings)} -> {md_path.name}")
    return {"summary": summary, "findings": findings, "audit": audit_info,
            "paths": {"md": str(md_path), "json": str(json_path), "html": str(html_path)}}