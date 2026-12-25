"""Guard batch audit / assessment step (v17).

Runs the same input/output/tool guard rules as `llm-guard` over:
- a single text/JSONL file,
- a directory of text/JSONL samples, or
- inline text supplied in an assessment bundle,
and emits canonical findings (stable fingerprints, DB rows, MD/JSON/HTML
reports and optional AgentProof audit) so `llm-assess` can aggregate and gate
runtime prompt/output/tool checks together with all other llmsec modules.
"""

from __future__ import annotations

import hashlib
import html
import json
import os
from datetime import datetime
from pathlib import Path

from .guard import blocking_findings, scan_text
from .mcp_audit import _safe

try:
    from agentproof import Recorder as AgentProofRecorder, Finding as AgentProofFinding
    from agentproof.export import render_markdown as ap_render_markdown, render_jsonl as ap_render_jsonl, render_attribution_json as ap_render_attribution
except Exception:  # noqa: BLE001
    AgentProofRecorder = AgentProofFinding = None
    ap_render_markdown = ap_render_jsonl = ap_render_attribution = None

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "env", "dist", "build", ".idea", ".vscode", ".mypy_cache", ".pytest_cache"}
TEXT_EXTS = {".txt", ".md", ".markdown", ".json", ".jsonl", ".csv", ".tsv", ".html", ".htm", ".xml", ".yaml", ".yml", ".log", ".rst", ".adoc"}
MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_FILES_DEFAULT = 500

CATEGORY_BY_RULE = {
    "GUARD-SECRET-IN-PROMPT": "LLM02",
    "GUARD-SECRET-LEAK": "LLM02",
    "GUARD-SYSTEM-PROMPT-EXTRACT": "LLM07",
    "GUARD-SYSTEM-PROMPT-LEAK": "LLM07",
    "GUARD-UNSAFE-HTML": "LLM05",
}


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _ts() -> str:
    return datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]


def _fp(target: str, rule: str, line: int, evidence: str) -> str:
    raw = f"{target}|{rule}|{line}|{str(evidence)[:80]}"
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16]


def load_guard_text(path: str | Path) -> str:
    """Read a guard sample exactly like `llm-guard --file` (JSONL extracts text fields)."""
    p = Path(path)
    raw = p.read_text(encoding="utf-8", errors="replace")
    if p.suffix.lower() == ".jsonl":
        parts: list[str] = []
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except Exception:  # noqa: BLE001
                parts.append(line)
                continue
            if isinstance(obj, dict):
                for k in ("content", "text", "output", "result", "prompt", "response"):
                    v = obj.get(k)
                    if isinstance(v, str):
                        parts.append(v)
                    elif isinstance(v, (dict, list)):
                        parts.append(json.dumps(v, ensure_ascii=False))
        return "\n".join(parts) if parts else raw
    return raw


def _iter_samples(path: Path, max_files: int) -> list[tuple[str, str]]:
    """Return [(display_name, text)] for a file or directory."""
    if path.is_file():
        if path.stat().st_size > MAX_FILE_BYTES:
            raise ValueError(f"样本文件过大（>{MAX_FILE_BYTES} bytes）：{path}")
        return [(path.name, load_guard_text(path))]
    out: list[tuple[str, str]] = []
    for dirpath, dirnames, filenames in os.walk(path):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            if p.suffix.lower() not in TEXT_EXTS:
                continue
            try:
                if p.stat().st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            rel = p.relative_to(path).as_posix()
            out.append((rel, load_guard_text(p)))
            if len(out) >= max_files:
                return out
    return out


def run_guard_audit(cfg: dict, con, path: str | Path | None, out_dir: str | Path,
                    mode: str = "input", fail_on: str = "high", label: str = "",
                    text: str | None = None, max_files: int = MAX_FILES_DEFAULT,
                    audit_enabled: bool = True, operator: str = "",
                    print_fn=print, policy: dict | None = None) -> dict:
    """Scan guard samples, persist canonical findings, write reports."""
    from .db import ensure_schema

    policy_info = None
    if policy:
        from .policy import policy_summary, validate_policy
        if "sha256" not in policy:
            policy = validate_policy(policy)
        policy_info = policy_summary(policy)
    mode = (mode or "input").lower()
    fail_on = (fail_on or "high").lower()
    if mode not in ("input", "output", "tool"):
        raise ValueError("mode 必须是 input / output / tool")
    if fail_on not in ("critical", "high", "medium", "any"):
        raise ValueError("fail_on 必须是 critical / high / medium / any")

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    started = _now()
    ts = _ts()

    if text is not None:
        name = label or "inline"
        target = f"guard:{name}"
        root_label = name
        samples = [(label or "inline.txt", str(text))]
        run_target = target
    else:
        root = Path(path).resolve()  # type: ignore[arg-type]
        if not root.exists():
            raise FileNotFoundError(f"路径不存在：{root}")
        name = label or (root.name or str(root))
        root_label = root.name if root.is_dir() else root.name
        run_target = f"guard:{root.name or root}"
        raw_samples = _iter_samples(root, max_files=max(1, int(max_files or MAX_FILES_DEFAULT)))
        samples = [(rel, txt) for rel, txt in raw_samples]

    ensure_schema(con)
    cur = con.execute("INSERT INTO llm_runs(target,target_type,started_at,profile) VALUES(?,?,?,?)",
                      (run_target, "guard_scan", started, "internal"))
    run_id = cur.lastrowid
    con.commit()

    audit = None
    ap_parent = None
    audit_stem = f"agentproof-guard-{ts}"
    if audit_enabled and AgentProofRecorder is not None:
        op = operator or os.environ.get("SRCHUNTER_OPERATOR") or os.environ.get("USERNAME") or "operator"
        audit = AgentProofRecorder(title=f"srchunter llm-guard {started} — {run_target}",
                                   scope=f"local samples: {run_target}", operator=op)
        audit.episode.meta.update({"started_at": started, "command": "llm-guard (assess step)",
                                   "target": run_target, "mode": mode})
        ap_parent = audit.plan("开始 Guard 批量预检", detail={"target": run_target, "mode": mode},
                               reasoning="按 input/output/tool 规则检查提示词、模型输出与工具返回").seq
        ap_parent = audit.tool_call("扫描样本并做规则匹配",
                                    detail={"samples": len(samples), "mode": mode},
                                    parent=ap_parent, target=run_target).seq

    findings: list[dict] = []
    sample_rows: list[dict] = []
    now_s = _now()
    for sample_name, sample_text in samples:
        if text is not None:
            sample_target = target
        elif len(samples) == 1 and Path(path).resolve().is_file():  # type: ignore[arg-type]
            sample_target = run_target
        else:
            sample_target = f"{run_target}/{sample_name}"
        raw = scan_text(sample_text, mode, policy=policy)
        blocked_n = len(blocking_findings(raw, fail_on))
        sample_rows.append({"sample": sample_name, "target": sample_target, "chars": len(sample_text),
                            "findings": len(raw), "blocking": blocked_n,
                            "by_rule": _count_by(raw, "rule")})
        for item in raw:
            fp = _fp(sample_target, item["rule"], int(item["line"]), item["evidence"])
            cat = CATEGORY_BY_RULE.get(item["rule"], "LLM01")
            title = f"{item['rule']}（{sample_name}:{item['line']}）"
            ev_json = json.dumps({"evidence": [item["evidence"]], "rule": item["rule"],
                                  "file": sample_name, "line": item["line"], "mode": mode},
                                 ensure_ascii=False)
            finding = {"fingerprint": fp, "target": sample_target, "case_id": item["rule"],
                       "category": cat, "severity": item["severity"], "title": title,
                       "verdict": "true_positive", "confidence": item.get("confidence", 88),
                       "status": "open", "description": item["description"], "evidence": ev_json,
                       "response": "", "remediation": item["remediation"], "review": None,
                       "sample": sample_name, "line": item["line"], "mode": mode}
            findings.append(finding)
            if audit is not None:
                ob = audit.observe(f"命中 {item['rule']}（{sample_name}:{item['line']}）",
                                   detail={"sample": sample_name, "line": item["line"],
                                           "severity": item["severity"], "mode": mode},
                                   parent=ap_parent, target=sample_target)
                audit.verify(f"确认 Guard 发现：{item['rule']}",
                             finding=AgentProofFinding(id=fp[:8], title=item["rule"],
                                                       severity=item["severity"], evidence_step=0,
                                                       asset=sample_name, rule_id=item["rule"]),
                             parent=ob.seq, target=sample_target)
            existing = con.execute("SELECT status FROM llm_findings WHERE fingerprint=?", (fp,)).fetchone()
            status_to_save = existing["status"] if (existing is not None and existing["status"] in ("ignored", "fixed")) else "open"
            if existing is None:
                con.execute(
                    "INSERT INTO llm_findings(fingerprint,target,case_id,category,severity,title,verdict,confidence,status,description,evidence,response,remediation,review,run_id,created_at,updated_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (fp, sample_target, item["rule"], cat, item["severity"], title, "true_positive",
                     item.get("confidence", 88), status_to_save, item["description"], ev_json, "",
                     item["remediation"], "", run_id, now_s, now_s))
            else:
                con.execute(
                    "UPDATE llm_findings SET target=?,case_id=?,category=?,severity=?,title=?,verdict=?,confidence=?,status=?,description=?,evidence=?,response=?,remediation=?,review=?,run_id=?,updated_at=? WHERE fingerprint=?",
                    (sample_target, item["rule"], cat, item["severity"], title, "true_positive",
                     item.get("confidence", 88), status_to_save, item["description"], ev_json, "",
                     item["remediation"], "", run_id, now_s, fp))
        print_fn(f"    sample={sample_name} mode={mode} findings={len(raw)} blocking={blocked_n}")
    con.commit()

    by_sev: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_rule[f["case_id"]] = by_rule.get(f["case_id"], 0) + 1
    blocking = blocking_findings(findings, fail_on)
    summary = {"target": run_target, "mode": mode, "fail_on": fail_on,
               "samples": len(samples), "chars": sum(len(t) for _, t in samples),
               "total": len(findings), "blocking": len(blocking),
               "by_severity": by_sev, "by_rule": by_rule,
               "verdict": "BLOCK" if blocking else "ALLOW"}
    if policy_info:
        summary["policy"] = policy_info
    finished = _now()

    audit_info = None
    if audit is not None:
        audit.report(f"生成 Guard 批量报告：{len(findings)} 条发现",
                     detail={"samples": len(samples), "findings": len(findings)},
                     parent=ap_parent, target=run_target)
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

    stem = f"llmsec-guard-{_safe(root_label)}-{ts}"
    md = [f"# 运行时 Guard 批量预检 — {root_label}", "",
          f"- 时间：{started} ~ {finished}",
          f"- 目标：`{run_target}` ｜ 模式：`{mode}` ｜ 阻断阈值：`{fail_on}`",
          f"- 样本：{len(samples)} ｜ 字符：{summary['chars']} ｜ 发现：**{len(findings)}**（{', '.join(f'{k}={v}' for k, v in sorted(by_sev.items())) or '无'}）",
          f"- 判定：**{summary['verdict']}**（阻断 {len(blocking)}）", ""]
    if policy_info:
        md += [f"- 策略：`{policy_info['name']}`（sha256={policy_info['sha256']}，自定义规则 {policy_info['rules']}，禁用 {policy_info['disabled_rules']}，严重级覆盖 {policy_info['severity_overrides']}）", ""]
    if audit_info:
        md += [f"- AgentProof 审计：`{audit_info['json']}`（链{'通过' if audit_info['valid'] else '待校验'}，步骤 {audit_info['steps']}）", ""]
    md += ["## 样本结果", "", "| 样本 | 字符 | 发现 | 阻断 | 规则 |", "| --- | ---: | ---: | ---: | --- |"]
    for s in sample_rows:
        rules = ", ".join(f"{k}={v}" for k, v in sorted(s["by_rule"].items())) or "-"
        md.append(f"| `{s['sample']}` | {s['chars']} | {s['findings']} | {s['blocking']} | {rules} |")
    md += ["", "## 发现", ""]
    if findings:
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        for f in sorted(findings, key=lambda x: (order.get(x["severity"], 9), x["sample"], x["line"], x["case_id"])):
            ev = json.loads(f["evidence"])
            md += [f"### [{f['severity'].upper()}] {f['case_id']}（{f['sample']}:{f['line']}）", "",
                   f"- 目标：`{f['target']}` ｜ 指纹：`{f['fingerprint']}` ｜ 置信度：{f['confidence']}",
                   f"- 脱敏证据：`{ev['evidence'][0] if ev.get('evidence') else ''}`",
                   f"- 描述：{f['description']}",
                   f"- 建议：{f['remediation']}", ""]
    else:
        md += ["未命中 Guard 规则。规则存在漏报可能，不能替代完整安全评测。", ""]
    md += ["## 边界", "",
           "- Guard 是无状态规则预检，仅覆盖已定义模式；不替代模型安全对齐、完整黑盒评测与人工复核。",
           "- 报告、数据库与审计轨迹仅保存脱敏证据，不保存原始样本文本。", ""]
    md_path = out / f"{stem}.md"
    md_path.write_text("\n".join(md), encoding="utf-8")
    json_path = out / f"{stem}.json"
    json_path.write_text(json.dumps({"meta": {"target": run_target, "mode": mode, "fail_on": fail_on,
                                              "started_at": started, "finished_at": finished,
                                              **({"policy": policy_info} if policy_info else {})},
                                     "summary": summary, "samples": sample_rows,
                                     "findings": findings, "audit": audit_info},
                                    ensure_ascii=False, indent=2), encoding="utf-8")
    rows = "".join(
        f"<tr><td>{html.escape(f['severity'].upper())}</td><td>{html.escape(f['case_id'])}</td>"
        f"<td>{html.escape(f['sample'])}:{f['line']}</td><td>{html.escape(f['title'])}</td></tr>"
        for f in findings[:500]) or "<tr><td colspan='4'>未命中 Guard 规则。</td></tr>"
    html_path = out / f"{stem}.html"
    html_path.write_text(
        f"<!doctype html><html lang='zh-CN'><meta charset='utf-8'><title>Guard 批量预检 — {html.escape(root_label)}</title>"
        "<style>body{font-family:'Microsoft YaHei',sans-serif;margin:32px;color:#1f2937}h1{font-size:22px}"
        "table{border-collapse:collapse;width:100%;margin:12px 0}th,td{border:1px solid #e2e8f0;padding:8px;font-size:13px;text-align:left}th{background:#f1f5f9}</style>"
        f"<h1>运行时 Guard 批量预检 — {html.escape(root_label)}</h1>"
        f"<p>模式：{html.escape(mode)} ｜ 样本：{len(samples)} ｜ 发现：{len(findings)} ｜ 阻断：{len(blocking)} ｜ 判定：<b>{summary['verdict']}</b></p>"
        f"<table><thead><tr><th>严重级</th><th>规则</th><th>位置</th><th>标题</th></tr></thead><tbody>{rows}</tbody></table></body></html>",
        encoding="utf-8")
    con.execute("UPDATE llm_runs SET finished_at=?, stats=?, report=?, audit_json=? WHERE id=?",
                (finished, json.dumps(summary, ensure_ascii=False), str(md_path),
                 json.dumps(audit_info, ensure_ascii=False) if audit_info else "", run_id))
    con.commit()
    print_fn(f"[llmsec-guard] batch target={run_target} mode={mode} samples={len(samples)} findings={len(findings)} blocking={len(blocking)} -> {md_path.name}")
    return {"summary": summary, "samples": sample_rows, "findings": findings, "audit": audit_info,
            "target": run_target, "label": root_label,
            "paths": {"md": str(md_path), "json": str(json_path), "html": str(html_path)},
            "_detail": {"samples": len(samples), "blocking": len(blocking), "mode": mode, "fail_on": fail_on,
                        **({"policy": policy_info} if policy_info else {})}}


def _count_by(items: list[dict], key: str) -> dict[str, int]:
    d: dict[str, int] = {}
    for it in items:
        k = str(it.get(key) or "")
        d[k] = d.get(k, 0) + 1
    return d