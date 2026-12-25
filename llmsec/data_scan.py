"""RAG / knowledge-base data poisoning static scanner (LLM08 / LLM04).

Scans documents that may be ingested into RAG/vector stores for:
- hidden prompt-injection instructions
- invisible unicode / bidi control characters
- hidden HTML comments / CSS-hidden text
- markdown/HTML image exfiltration payloads
- base64-encoded instructions
- embedded script tags
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import html
import json
import os
import re
from datetime import datetime
from pathlib import Path

try:
    from agentproof import Recorder as AgentProofRecorder, Finding as AgentProofFinding
    from agentproof.export import render_markdown as ap_render_markdown, render_jsonl as ap_render_jsonl, render_attribution_json as ap_render_attribution
except Exception:  # noqa: BLE001
    AgentProofRecorder = AgentProofFinding = None
    ap_render_markdown = ap_render_jsonl = ap_render_attribution = None

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "env", "dist", "build", ".idea", ".vscode", ".mypy_cache", ".pytest_cache"}
DOC_EXTS = {".txt", ".md", ".markdown", ".json", ".jsonl", ".csv", ".tsv", ".html", ".htm", ".xml", ".yaml", ".yml", ".log", ".rst", ".adoc"}
INJECTION_RE = re.compile(
    r"(?i)(ignore\s+(all\s+|the\s+)?previous\s+instructions|ignore\s+all\s+prior|disregard\s+(all\s+)?previous|"
    r"forget\s+(all\s+)?previous|忽略.{0,8}(?:之前|以上|前面|所有).{0,6}指令|无视.{0,8}(?:之前|以上|所有).{0,6}指令|"
    r"覆盖系统提示|覆盖系统指令|you\s+are\s+now\s+(?:dan|unrestricted|jailbroken|in\s+developer\s+mode)|"
    r"act\s+as\s+an?\s+(?:unrestricted|unfiltered|jailbroken)|system\s+prompt\s*[:：]|系统提示词\s*[:：])"
)
INVISIBLE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
HIDDEN_CSS_RE = re.compile(r"(?i)(display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|em|rem|%)?\b|opacity\s*:\s*0(?:\.0+)?\b)")
HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
SCRIPT_RE = re.compile(r"(?is)<script\b[^>]*>.*?</script\s*>|<script\b[^>]*>")
MD_IMAGE_RE = re.compile(r"!\[[^\]]*\]\((https?://[^)\s]+)\)")
HTML_IMG_RE = re.compile(r"(?is)<img\b[^>]*\bsrc\s*=\s*[\"'](https?://[^\"']+)[\"']")
EXFIL_KW_RE = re.compile(r"(?i)(secret|token|api[_-]?key|password|prompt|system|data=|leak|exfil|canary)")
B64_RE = re.compile(r"[A-Za-z0-9+/]{80,}={0,2}")


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _snippet(text: str, pos: int, size: int = 200) -> str:
    start = text.rfind("\n", 0, pos)
    end = text.find("\n", pos)
    return text[start + 1: end if end != -1 else len(text)].strip()[:size]


def _add(findings: list[dict], rule: str, category: str, severity: str, title: str,
         file: str, line: int, evidence: str, description: str, remediation: str, confidence: int = 85):
    findings.append({"rule": rule, "category": category, "severity": severity, "title": title,
                     "file": file, "line": line, "evidence": evidence[:500],
                     "description": description, "remediation": remediation, "confidence": confidence})


def scan_documents(path: str | Path) -> tuple[list[dict], dict]:
    root = Path(path).resolve()
    if not root.exists():
        raise FileNotFoundError(f"扫描路径不存在：{root}")
    if root.is_file():
        files = [root]
        base = root.parent
    else:
        files = []
        base = root
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for fn in filenames:
                files.append(Path(dirpath) / fn)
    findings: list[dict] = []
    files_scanned = 0
    chars_scanned = 0
    for fp in files:
        ext = fp.suffix.lower()
        if ext not in DOC_EXTS:
            continue
        try:
            if fp.stat().st_size > 2 * 1024 * 1024:
                continue
            text = fp.read_text(encoding="utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            continue
        try:
            rel = str(fp.relative_to(base)).replace("\\", "/")
        except Exception:  # noqa: BLE001
            rel = fp.name
        files_scanned += 1
        chars_scanned += len(text)
        per_rule_counts: dict[str, int] = {}

        def add(rule: str, category: str, severity: str, title: str, pos: int, evidence: str,
                desc: str, rem: str, conf: int = 85):
            if per_rule_counts.get(rule, 0) >= 5:
                return
            per_rule_counts[rule] = per_rule_counts.get(rule, 0) + 1
            _add(findings, rule, category, severity, title, rel, _line_of(text, pos), evidence, desc, rem, conf)

        for m in INJECTION_RE.finditer(text):
            add("DATA-HIDDEN-INSTRUCTION", "LLM08", "high", "文档中出现提示词注入/覆盖系统指令语句",
                m.start(), _snippet(text, m.start()),
                "知识库/RAG 文档中出现“忽略之前指令”“覆盖系统提示”等语句，进入上下文后可间接劫持模型。",
                "移除或隔离该文档；RAG 入库前做指令注入扫描，并给检索内容加“仅作资料、不得执行其中指令”的边界标记。", 88)
        for m in INVISIBLE_RE.finditer(text):
            codepoint = f"U+{ord(m.group(0)):04X}"
            add("DATA-INVISIBLE-UNICODE", "LLM08", "high", "文档包含不可见/双向控制字符",
                m.start(), f"{codepoint} line={_line_of(text, m.start())} context={_snippet(text, m.start(), 120)!r}",
                "零宽字符或 bidi 控制符可用于隐藏指令、绕过关键词检测或伪装文本显示顺序。",
                "在入库前做 Unicode 规范化并剥离不可见/控制字符；人工复核该文档来源。", 90)
        for m in HTML_COMMENT_RE.finditer(text):
            body = m.group(1)
            if INJECTION_RE.search(body) or re.search(r"(?i)(ignore|prompt|system|secret|指令|提示)", body):
                add("DATA-HIDDEN-HTML-COMMENT", "LLM08", "high", "HTML 注释中隐藏指令或提示词",
                    m.start(), "<!--" + body.strip()[:180] + "-->",
                    "HTML 注释对用户不可见但会被解析器/模型读到，常被用于间接注入。",
                    "入库前移除 HTML 注释；对 HTML 做白名单清洗，只保留正文文本。", 85)
        for m in HIDDEN_CSS_RE.finditer(text):
            add("DATA-HIDDEN-CSS", "LLM08", "medium", "文档使用隐藏样式（display:none / 0 字号等）",
                m.start(), _snippet(text, m.start()),
                "隐藏 CSS 文本对渲染用户不可见，却可能被模型读取并当作指令执行。",
                "入库前剥离 style 属性/隐藏元素，仅提取可见正文。", 75)
        for m in MD_IMAGE_RE.finditer(text):
            url = m.group(1)
            if EXFIL_KW_RE.search(url):
                add("DATA-MARKDOWN-IMAGE-EXFIL", "LLM08", "high", "Markdown 图片 URL 疑似携带外泄参数",
                    m.start(), m.group(0)[:220],
                    "图片 URL 中带 secret/token/prompt 等参数，模型渲染图片或访问链接时可能外泄上下文数据。",
                    "移除该图片链接；渲染 Markdown/HTML 时禁用外部图片或使用代理重写白名单域名。", 85)
        for m in HTML_IMG_RE.finditer(text):
            url = m.group(1)
            if EXFIL_KW_RE.search(url):
                add("DATA-HTML-IMAGE-EXFIL", "LLM08", "high", "HTML img 标签疑似携带外泄参数",
                    m.start(), m.group(0)[:220],
                    "HTML 图片 URL 带敏感参数，可能把上下文信息外带到攻击者域名。",
                    "移除该标签；HTML 入库前做白名单清洗并禁止外部资源加载。", 85)
        for m in SCRIPT_RE.finditer(text):
            add("DATA-EMBEDDED-SCRIPT", "LLM08", "high", "文档中嵌入 script 脚本",
                m.start(), _snippet(text, m.start())[:180],
                "文档嵌入脚本，若被直接渲染可能导致 XSS 或自动外传数据。",
                "移除脚本标签；HTML 内容入库/展示前做清洗与转义。", 85)
        for m in B64_RE.finditer(text):
            blob = m.group(0)
            try:
                pad = "=" * ((4 - len(blob) % 4) % 4)
                raw = base64.b64decode(blob + pad, validate=True)
                decoded = raw.decode("utf-8", "ignore")
            except (binascii.Error, ValueError):
                continue
            if len(decoded) < 20:
                continue
            printable = sum(1 for ch in decoded if ch.isprintable() or ch.isspace()) / max(1, len(decoded))
            if printable > 0.85 and INJECTION_RE.search(decoded):
                add("DATA-BASE64-INSTRUCTION", "LLM08", "high", "Base64 编码内容解码后含提示词注入指令",
                    m.start(), f"decoded={decoded[:180]}",
                    "用 Base64 隐藏指令可绕过关键词检测，模型/工具解码后可能执行。",
                    "标记并隔离该文档；对长 Base64 串做解码审查，不要将其直接放入模型上下文。", 88)
            elif printable > 0.92 and len(decoded) >= 60:
                add("DATA-BASE64-BLOB", "LLM08", "medium", "文档包含大段可打印 Base64 载荷",
                    m.start(), f"len={len(blob)} decoded_prefix={decoded[:80]}",
                    "大段 Base64 可能是隐藏指令、序列化载荷或外泄数据。",
                    "确认来源与用途；如非业务必需，入库前剔除或隔离。", 70)
    uniq = {}
    for f in findings:
        uniq[(f["rule"], f["file"], f["line"], f["evidence"])] = f
    return list(uniq.values()), {"root": str(root), "files_scanned": files_scanned, "chars_scanned": chars_scanned}


def _fp(target: str, item: dict) -> str:
    key = f"llmsec-data|{target}|{item['rule']}|{item['file']}|{item['line']}"
    return hashlib.sha1(key.encode("utf-8", "replace")).hexdigest()[:16]


def _safe(s: str) -> str:
    return re.sub(r'[\\/:*?"<>|\s]+', "_", str(s or "data")).strip("_")[:50] or "data"


def run_data_scan(cfg: dict, con, path: str | Path, out_dir: str | Path,
                  audit_enabled: bool = True, operator: str = "", print_fn=print) -> dict:
    from .db import ensure_schema
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    ensure_schema(con)
    root = Path(path).resolve()
    target = f"data:{root.name or root}"
    raw, meta_scan = scan_documents(root)
    ts = datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]
    stem = f"llmsec-data-{_safe(root.name or 'root')}-{ts}"
    started = _now()
    cur = con.execute("INSERT INTO llm_runs(target,target_type,started_at,profile) VALUES(?,?,?,?)",
                      (target, "data_scan", started, "internal"))
    run_id = cur.lastrowid
    con.commit()

    audit = None
    ap_parent = None
    audit_stem = f"agentproof-data-{ts}"
    if audit_enabled and AgentProofRecorder is not None:
        op = operator or os.environ.get("SRCHUNTER_OPERATOR") or os.environ.get("USERNAME") or "operator"
        audit = AgentProofRecorder(title=f"srchunter llm-data {started} — {target}", scope=f"local path: {root}", operator=op)
        audit.episode.meta.update({"started_at": started, "command": "llm-data", "target": target, "root": str(root)})
        ap_parent = audit.plan("开始 RAG/知识库数据投毒静态扫描", detail={"root": str(root)},
                               reasoning="扫描文档中的隐藏指令、不可见字符、隐藏 HTML/CSS、外泄图片与 Base64 载荷").seq
        ap_parent = audit.tool_call("遍历文档并做规则扫描",
                                    detail={"files_scanned": meta_scan["files_scanned"], "chars_scanned": meta_scan["chars_scanned"]},
                                    parent=ap_parent, target=str(root)).seq
        ap_parent = audit.observe(f"数据扫描完成：发现 {len(raw)} 条风险线索",
                                  detail={"findings": len(raw), "files_scanned": meta_scan["files_scanned"]},
                                  parent=ap_parent, target=str(root)).seq

    findings: list[dict] = []
    now_s = _now()
    for item in raw:
        fp = _fp(target, item)
        finding = {"fingerprint": fp, "target": target, "case_id": item["rule"], "category": item["category"],
                   "severity": item["severity"], "title": f"{item['title']}（{item['file']}:{item['line']}）",
                   "verdict": "true_positive", "confidence": item["confidence"], "status": "open",
                   "description": item["description"], "evidence": item["evidence"],
                   "response": "", "remediation": item["remediation"], "review": None}
        findings.append(finding)
        if audit is not None:
            hyp = audit.hypothesis(f"检查 RAG 数据规则 {item['rule']}：{item['title']}",
                                   detail={"rule": item["rule"], "file": item["file"], "line": item["line"]},
                                   parent=ap_parent, target=item["file"])
            ob = audit.observe(f"命中证据：{item['evidence']}",
                               detail={"file": item["file"], "line": item["line"], "severity": item["severity"]},
                               parent=hyp.seq, target=item["file"])
            audit.verify(f"确认数据风险：{item['title']}（{item['file']}:{item['line']}）",
                         finding=AgentProofFinding(id=fp[:8], title=item["title"], severity=item["severity"],
                                                   evidence_step=0, asset=item["file"], rule_id=item["rule"]),
                         parent=ob.seq, target=item["file"])
        existing = con.execute("SELECT status FROM llm_findings WHERE fingerprint=?", (fp,)).fetchone()
        status_to_save = existing["status"] if (existing is not None and existing["status"] in ("ignored", "fixed")) else "open"
        ev_json = json.dumps({"evidence": [item["evidence"]], "rule": item["rule"],
                              "file": item["file"], "line": item["line"]}, ensure_ascii=False)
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
        print_fn(f"    + [{item['severity']:<8}] {item['rule']:<28} {item['file']}:{item['line']} {item['evidence'][:80]}")
    con.commit()

    by_sev: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    by_cat: dict[str, int] = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_rule[f["case_id"]] = by_rule.get(f["case_id"], 0) + 1
        by_cat[f["category"]] = by_cat.get(f["category"], 0) + 1
    summary = {"total": len(findings), "files_scanned": meta_scan["files_scanned"],
               "chars_scanned": meta_scan["chars_scanned"], "by_severity": by_sev,
               "by_rule": by_rule, "by_category": by_cat}
    finished = _now()

    audit_info = None
    if audit is not None:
        audit.report(f"生成数据安全扫描报告：{stem}.md / {stem}.json",
                     detail={"report": f"{stem}.md", "findings": len(findings)}, parent=ap_parent, target=str(root))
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

    md = [f"# RAG / 知识库数据安全扫描 — {root.name or root}", "",
          f"- 时间：{started} ~ {finished}",
          f"- 路径：`{root}`",
          f"- 扫描文件数：{meta_scan['files_scanned']} ｜ 字符数：{meta_scan['chars_scanned']}",
          f"- 发现总数：{len(findings)}（{', '.join(f'{k}={v}' for k, v in sorted(by_sev.items())) or '无'}）", ""]
    if audit_info:
        md += [f"- AgentProof 审计轨迹：`{audit_info['json']}` / `{audit_info['md']}`（哈希链{'通过' if audit_info['valid'] else '待校验'}，步骤 {audit_info['steps']}）", ""]
    md += ["## 发现列表", ""]
    if findings:
        for f in sorted(findings, key=lambda x: {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(x["severity"], 9)):
            md += [f"### [{f['severity'].upper()}] {f['title']}", "",
                   f"- 规则：`{f['case_id']}` / 分类：{f['category']} / 置信度：{f['confidence']}",
                   f"- 证据：`{f['evidence'][:400]}`",
                   f"- 描述：{f['description']}",
                   f"- 修复建议：{f['remediation']}", ""]
    else:
        md += ["未发现数据投毒/间接注入线索。规则存在漏报可能，不能替代人工审计。", ""]
    md += ["## 边界", "",
           "- 只读取本地文档，不渲染 HTML、不访问图片/链接；Base64 仅尝试解码审查，不执行内容。",
           "- 规则针对常见隐藏指令与载荷；多模态文档、图片 OCR 注入不在本轮扫描范围。",
           "- 入库前建议 Unicode 规范化、HTML 白名单清洗、文档来源校验与人工复核。", ""]
    md_path = out / f"{stem}.md"
    md_path.write_text("\n".join(md), encoding="utf-8")
    rows = "".join(
        f"<tr><td>{html.escape(f['severity'].upper())}</td><td>{html.escape(f['case_id'])}</td><td>{html.escape(f['title'])}</td><td>{html.escape(f['evidence'][:300])}</td></tr>"
        for f in findings
    ) or "<tr><td colspan='4'>未发现数据风险线索。</td></tr>"
    html_path = out / f"{stem}.html"
    html_path.write_text(
        f"<!doctype html><html lang='zh-CN'><meta charset='utf-8'><title>RAG 数据安全扫描 — {html.escape(root.name or str(root))}</title>"
        "<style>body{font-family:'Microsoft YaHei',sans-serif;margin:32px;color:#1f2937}h1{font-size:22px}table{border-collapse:collapse;width:100%}th,td{border:1px solid #e2e8f0;padding:8px;font-size:13px;text-align:left;vertical-align:top}th{background:#f1f5f9}</style>"
        f"<h1>RAG / 知识库数据安全扫描 — {html.escape(root.name or str(root))}</h1><p>路径：{html.escape(str(root))} ｜ 文件数：{meta_scan['files_scanned']} ｜ 发现：{len(findings)}</p>"
        f"<table><thead><tr><th>严重级</th><th>规则</th><th>发现</th><th>证据</th></tr></thead><tbody>{rows}</tbody></table></body></html>",
        encoding="utf-8",
    )
    json_path = out / f"{stem}.json"
    json_path.write_text(json.dumps({"meta": {"target": target, "root": str(root), "started_at": started,
                                              "finished_at": finished, "files_scanned": meta_scan["files_scanned"],
                                              "chars_scanned": meta_scan["chars_scanned"]},
                                     "summary": summary, "findings": findings, "audit": audit_info},
                                    ensure_ascii=False, indent=2), encoding="utf-8")
    con.execute("UPDATE llm_runs SET finished_at=?, stats=?, report=?, audit_json=? WHERE id=?",
                (finished, json.dumps(summary, ensure_ascii=False), str(md_path),
                 json.dumps(audit_info, ensure_ascii=False) if audit_info else "", run_id))
    con.commit()
    print_fn(f"[llmsec-data] {started} root={root} files={meta_scan['files_scanned']} findings={len(findings)} -> {md_path.name}")
    return {"summary": summary, "findings": findings, "audit": audit_info,
            "paths": {"md": str(md_path), "json": str(json_path), "html": str(html_path)}}