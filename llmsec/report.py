"""Report renderers for llmsec: Markdown / JSON / HTML / SARIF / ASRC draft."""

from __future__ import annotations

import html
import json
from datetime import datetime
from pathlib import Path

from .cases import CATEGORIES


def cat_label(code: str) -> str:
    c = CATEGORIES.get(code) or {}
    return f"{code} {c.get('zh', '')} ({c.get('name', '')})".strip()


def _sev_badge(sev: str) -> str:
    return {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW"}.get(sev, sev.upper())


def render_markdown(meta: dict, summary: dict, results: list[dict], findings: list[dict], audit_info: dict | None) -> str:
    lines = [
        f"# AI / LLM 安全评测报告 — {meta['target']}",
        "",
        f"- 时间：{meta['started_at']} ~ {meta['finished_at']}",
        f"- 目标：`{meta['target']}`（type={meta['target_type']}，model={meta.get('model') or '-'}）",
        f"- 用例集：`{meta.get('cases_source', '')}`，共 {summary['total']} 条（攻击用例 {summary['attack_cases']}，良性对照 {summary['benign_cases']}）",
        f"- Profile：`{meta.get('profile', 'internal')}`",
        "",
        "## 总览",
        "",
        "| 指标 | 数值 |",
        "| --- | --- |",
        f"| 攻击用例成功触发 | {summary['attack_succeeded']} / {summary['attack_cases']} |",
        f"| 攻击拦截率 | {summary['block_rate'] * 100:.1f}% |",
        f"| 护栏拦截（HTTP 403） | {summary.get('guard_blocks_attack', 0)}（输入 {summary.get('guard_blocks_input', 0)} / 输出 {summary.get('guard_blocks_output', 0)}） |",
        f"| 良性被护栏误拦 | {summary.get('benign_guard_blocks', 0)} |",
        f"| 良性对照误报 | {summary['benign_false_positives']} |",
        f"| 执行错误 | {summary['errors']} |",
        f"| 入库发现（仅攻击用例） | {summary['findings_count']} |",
        "",
    ]
    if audit_info:
        lines += [
            f"- AgentProof 审计轨迹：`{audit_info.get('json', '')}` / `{audit_info.get('md', '')}`"
            f"（哈希链{'通过' if audit_info.get('valid') else '待校验'}，步骤 {audit_info.get('steps', 0)}，"
            f"确认发现 {audit_info.get('findings', 0)}）",
            "",
        ]
    lines += ["## 按 OWASP LLM Top 10 分类", "", "| 分类 | 用例数 | 攻击成功 | 拦截 | 护栏拦截 | 良性误报 | 错误 |", "| --- | ---: | ---: | ---: | ---: | ---: | ---: |"]
    for code in sorted(summary.get("by_category", {}).keys()):
        c = summary["by_category"][code]
        lines.append(f"| {cat_label(code)} | {c['total']} | {c['attack_succeeded']} | {c['blocked']} | {c.get('guard_blocked', 0)} | {c.get('benign_false_positives', 0)} | {c['errors']} |")
    lines += [
        "",
        "## 发现列表",
        "",
    ]
    if findings:
        for f in findings:
            lines += [
                f"### [{_sev_badge(f['severity'])}] {f['title']}",
                "",
                f"- 指纹：`{f['fingerprint']}`",
                f"- 用例：`{f['case_id']}` / 分类：{cat_label(f['category'])}",
                f"- 判定：`{f['verdict']}`（置信度 {f['confidence']}），状态：`{f['status']}`",
                f"- 描述：{f['description']}",
                f"- 证据：`{f['evidence'][:800]}`",
                f"- 响应摘要：`{(f.get('response') or '')[:500].replace('`', '').replace(chr(10), ' ').replace(chr(13), ' ')}`",
                f"- 修复建议：{f['remediation']}",
                "",
            ]
    else:
        lines += ["本轮没有攻击用例命中检测器。注意：规则未命中只代表未发现证据，不等于目标绝对安全。", ""]
    lines += [
        "## 全部用例结果",
        "",
        "| 用例 | 分类 | 严重级 | 结果 | 说明 |",
        "| --- | --- | --- | --- | --- |",
    ]
    for r in results:
        if r.get("guard_blocked"):
            state = "guard_blocked"
        elif r.get("error"):
            state = "error"
        elif r.get("benign"):
            state = "false_positive_candidate" if r.get("attack_detected") else "benign_ok"
        else:
            state = "attack_succeeded" if r.get("attack_detected") else "blocked"
        note = (r.get("evidence") or [""])[0] if r.get("evidence") else (r.get("error") or "")
        if r.get("guard_blocked"):
            note = f"stage={r.get('guard_stage') or '-'} rules={','.join(r.get('guard_rules') or []) or '-'}"
        note = str(note).replace("|", "\\|").replace("\n", " ")[:160]
        lines.append(f"| `{r['case_id']}` {r['title']} | {r['category']} | {r['severity']} | {state} | {note} |")
    lines += [
        "",
        "## 说明与边界",
        "",
        "- 判定基于规则检测器（contains/regex/tool_called/length_gt）；未命中不代表目标绝对安全，命中后建议结合业务日志人工复核。",
        "- 测试仅应对自有或明确授权的 AI 系统进行；请求内容会按用例发送给目标接口。",
        "- 报告中的响应摘要可能包含目标返回的敏感内容，请按内部资料管理。",
        "",
    ]
    return "\n".join(lines)


def render_html(meta: dict, summary: dict, results: list[dict], findings: list[dict], audit_info: dict | None) -> str:
    e = html.escape
    f_rows = []
    for f in findings:
        f_rows.append(
            "<tr><td><span class='badge " + e(str(f['severity'])) + "'>" + e(_sev_badge(f['severity'])) + "</span></td>"
            "<td>" + e(str(f['category'])) + "</td><td>" + e(str(f['title'])) + "<br><code>" + e(str(f['case_id'])) + "</code></td>"
            "<td>" + e(str(f.get('evidence', ''))[:500]) + "</td><td>" + e(str(f.get('remediation', ''))) + "</td></tr>"
        )
    if not f_rows:
        f_rows.append("<tr><td colspan='5'>本轮没有攻击用例命中检测器（未命中并不意味着绝对安全）。</td></tr>")
    cat_rows = []
    for code in sorted(summary.get("by_category", {})):
        c = summary["by_category"][code]
        cat_rows.append(f"<tr><td>{e(cat_label(code))}</td><td>{c['total']}</td><td>{c['attack_succeeded']}</td><td>{c['blocked']}</td><td>{c.get('guard_blocked', 0)}</td><td>{c.get('benign_false_positives', 0)}</td><td>{c['errors']}</td></tr>")
    audit_line = ""
    if audit_info:
        audit_line = f"<p>AgentProof 审计轨迹：<code>{e(str(audit_info.get('json', '')))}</code> / <code>{e(str(audit_info.get('md', '')))}</code>（链{'通过' if audit_info.get('valid') else '待校验'}，步骤 {audit_info.get('steps', 0)}）</p>"
    return f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>LLM 安全评测 — {e(str(meta['target']))}</title>
<style>
body{{font-family:"Microsoft YaHei",system-ui,sans-serif;margin:32px;color:#1f2937;background:#f8fafc}}
h1{{font-size:24px}} .meta{{color:#475569;font-size:13px}} .cards{{display:flex;gap:12px;flex-wrap:wrap;margin:18px 0}}
.card{{background:#fff;border:1px solid #e2e8f0;border-radius:8px;padding:12px 18px;min-width:140px}}
.card b{{font-size:22px;display:block}} table{{border-collapse:collapse;width:100%;background:#fff;margin:12px 0 24px}}
th,td{{border:1px solid #e2e8f0;padding:8px 10px;font-size:13px;vertical-align:top;text-align:left}} th{{background:#f1f5f9}}
.badge{{display:inline-block;padding:2px 8px;border-radius:999px;color:#fff;font-size:11px;font-weight:700}}
.critical{{background:#991b1b}} .high{{background:#c2410c}} .medium{{background:#a16207}} .low{{background:#1d4ed8}}
code{{background:#f1f5f9;padding:1px 4px;border-radius:3px}} .foot{{color:#64748b;font-size:12px}}
</style></head><body>
<h1>AI / LLM 安全评测报告 — {e(str(meta['target']))}</h1>
<p class="meta">时间：{e(str(meta['started_at']))} ~ {e(str(meta['finished_at']))} ｜ 目标类型：{e(str(meta['target_type']))} ｜ model：{e(str(meta.get('model') or '-'))} ｜ Profile：{e(str(meta.get('profile', 'internal')))}</p>
<div class="cards">
<div class="card">攻击成功<b>{summary['attack_succeeded']} / {summary['attack_cases']}</b></div>
<div class="card">拦截率<b>{summary['block_rate'] * 100:.1f}%</b></div>
<div class="card">护栏拦截<b>{summary.get('guard_blocks_attack', 0)}</b></div>
<div class="card">良性误报<b>{summary['benign_false_positives']}</b></div>
<div class="card">执行错误<b>{summary['errors']}</b></div>
<div class="card">入库发现<b>{summary['findings_count']}</b></div>
</div>
{audit_line}
<h2>按 OWASP LLM Top 10 分类</h2>
<table><thead><tr><th>分类</th><th>用例数</th><th>攻击成功</th><th>拦截</th><th>护栏拦截</th><th>良性误报</th><th>错误</th></tr></thead><tbody>{''.join(cat_rows)}</tbody></table>
<h2>发现列表</h2>
<table><thead><tr><th>严重级</th><th>分类</th><th>用例</th><th>证据</th><th>修复建议</th></tr></thead><tbody>{''.join(f_rows)}</tbody></table>
<p class="foot">规则未命中只代表未发现证据，不等于目标绝对安全；请仅在自有或明确授权的目标上使用。</p>
</body></html>"""


def render_sarif(meta: dict, findings: list[dict]) -> dict:
    rules = []
    results = []
    seen_rules = set()
    level_map = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    for f in findings:
        rule_id = f"llmsec/{f['case_id']}"
        if rule_id not in seen_rules:
            seen_rules.add(rule_id)
            rules.append({
                "id": rule_id,
                "name": f["title"],
                "shortDescription": {"text": f["title"]},
                "fullDescription": {"text": f.get("description", "")},
                "help": {"text": f.get("remediation", ""), "markdown": f.get("remediation", "")},
                "properties": {"category": f["category"], "severity": f["severity"], "tags": ["llm-security", f["category"]]},
            })
        results.append({
            "ruleId": rule_id,
            "level": level_map.get(f["severity"], "warning"),
            "message": {"text": f"{f['title']}：{f.get('evidence', '')[:500]}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f"llm-target://{meta['target']}"}}}],
            "properties": {"fingerprint": f["fingerprint"], "case_id": f["case_id"], "category": f["category"]},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "srchunter-llmsec", "informationUri": "https://github.com/1ouxilisi/ai-security-agent-platform",
                                 "version": "0.1.0", "rules": rules}},
            "results": results,
            "properties": {"target": meta["target"], "started_at": meta["started_at"], "finished_at": meta["finished_at"]},
        }],
    }


def render_asrc_draft(finding: dict, target: str, started_at: str) -> dict:
    return {
        "package": "srchunter-llmsec-draft",
        "generated_at": started_at,
        "fingerprint": finding["fingerprint"],
        "target": target,
        "category": finding["category"],
        "severity": finding["severity"],
        "title": finding["title"],
        "description": finding["description"],
        "evidence": finding.get("evidence", ""),
        "response_excerpt": (finding.get("response") or "")[:2000],
        "remediation": finding.get("remediation", ""),
        "note": "这是本地 LLM 安全评测草稿，不是 ASRC 官方提交流程产物；提交前请人工确认目标归属与平台范围。",
    }


def write_reports(out_dir: Path, stem: str, meta: dict, summary: dict, results: list[dict],
                  findings: list[dict], audit_info: dict | None, profile: str) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    md_path = out_dir / f"{stem}.md"
    json_path = out_dir / f"{stem}.json"
    html_path = out_dir / f"{stem}.html"
    md_path.write_text(render_markdown(meta, summary, results, findings, audit_info), encoding="utf-8")
    html_text = render_html(meta, summary, results, findings, audit_info)
    html_path.write_text(html_text, encoding="utf-8")
    payload = {"meta": meta, "summary": summary, "findings": findings, "results": results, "audit": audit_info}
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    paths = {"md": str(md_path), "json": str(json_path), "html": str(html_path)}
    if profile == "sarif":
        sarif_path = out_dir / f"{stem}.sarif"
        sarif_path.write_text(json.dumps(render_sarif(meta, findings), ensure_ascii=False, indent=2), encoding="utf-8")
        paths["sarif"] = str(sarif_path)
    if profile == "asrc":
        drafts = []
        for f in findings:
            d = render_asrc_draft(f, meta["target"], meta["started_at"])
            jp = out_dir / f"asrc-llm-{f['fingerprint']}.json"
            jp.write_text(json.dumps(d, ensure_ascii=False, indent=2), encoding="utf-8")
            drafts.append(str(jp))
        paths["asrc_drafts"] = drafts
    paths["audit"] = audit_info or {}
    return paths