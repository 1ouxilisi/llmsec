"""PII / sensitive data scanning and optional redaction for RAG / fine-tuning datasets.

Detects (with validation where applicable):
- CN ID card numbers (18-digit checksum + birth date)
- bank card numbers (16-19 digit + Luhn + BIN prefix)
- CN mobile phone numbers
- email addresses
- IPv4 addresses
- API keys / tokens / private keys

Evidence is masked in reports/DB. Optional --redact-out writes redacted copies
of only the files that contain matches.
"""

from __future__ import annotations

import hashlib
import html
import json
import os
import re
from datetime import datetime
from pathlib import Path

from .mcp_audit import _safe

try:
    from agentproof import Recorder as AgentProofRecorder, Finding as AgentProofFinding
    from agentproof.export import render_markdown as ap_render_markdown, render_jsonl as ap_render_jsonl, render_attribution_json as ap_render_attribution
except Exception:  # noqa: BLE001
    AgentProofRecorder = AgentProofFinding = None
    ap_render_markdown = ap_render_jsonl = ap_render_attribution = None

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "env", "dist", "build", ".idea", ".vscode", ".mypy_cache", ".pytest_cache"}
DOC_EXTS = {".txt", ".md", ".markdown", ".json", ".jsonl", ".csv", ".tsv", ".html", ".htm", ".xml", ".yaml", ".yml", ".log", ".rst", ".adoc"}
MAX_FILE_BYTES = 5 * 1024 * 1024

API_SECRET_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9_-]{20,}"),
    re.compile(r"hf_[A-Za-z0-9]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----"),
]
CN_ID_RE = re.compile(r"(?<![0-9A-Za-z])([1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[0-9Xx])(?![0-9A-Za-z])")
BANK_RE = re.compile(r"(?<![0-9])(\d{16,19})(?![0-9])")
PHONE_RE = re.compile(r"(?<![0-9])(?:\+?86[- ]?)?(1[3-9]\d{9})(?![0-9])")
EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9.-])")
IPV4_RE = re.compile(r"(?<![0-9.])((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})(?![0-9.])")
CN_ID_WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
CN_ID_CHECK = "10X98765432"


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _valid_cn_id(s: str) -> bool:
    if len(s) != 18:
        return False
    try:
        datetime.strptime(s[6:14], "%Y%m%d")
    except ValueError:
        return False
    if not (1900 <= int(s[6:10]) <= 2099):
        return False
    total = sum(int(s[i]) * CN_ID_WEIGHTS[i] for i in range(17))
    return CN_ID_CHECK[total % 11].upper() == s[-1].upper()


def _luhn(s: str) -> bool:
    digits = [int(c) for c in s if c.isdigit()]
    if len(digits) < 12:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _valid_card(s: str) -> bool:
    if not (16 <= len(s) <= 19):
        return False
    if not (s.startswith("62") or s.startswith("4") or s.startswith("5") or s.startswith("3")):
        return False
    # exclude 18-digit strings that are valid CN IDs
    if len(s) == 18 and CN_ID_RE.fullmatch(s) and _valid_cn_id(s):
        return False
    return _luhn(s)


def _valid_ip(s: str) -> bool:
    parts = s.split(".")
    if len(parts) != 4:
        return False
    try:
        nums = [int(x) for x in parts]
    except ValueError:
        return False
    return all(0 <= x <= 255 for x in nums) and s not in ("0.0.0.0", "255.255.255.255")


def _mask(kind: str, val: str) -> str:
    if kind == "PII-CN-ID":
        return val[:4] + "*" * 10 + val[-4:]
    if kind == "PII-PHONE":
        return val[:3] + "****" + val[-4:]
    if kind == "PII-BANK-CARD":
        return val[:4] + "*" * max(4, len(val) - 8) + val[-4:]
    if kind == "PII-EMAIL":
        local, _, dom = val.partition("@")
        return (local[:2] + "***@" + dom) if len(local) > 2 else ("***@" + dom)
    if kind == "PII-IPV4":
        p = val.split(".")
        return f"{p[0]}.***.***.{p[3]}"
    if len(val) > 8:
        return val[:4] + "***" + val[-4:]
    return "***"


def scan_line(line: str, line_no: int, file: str = "") -> list[dict]:
    """Return internal hits for one line (includes raw value for redaction; do not persist raw)."""
    cands: list[dict] = []

    def add(rule: str, severity: str, start: int, end: int, val: str, confidence: int):
        cands.append({"rule": rule, "severity": severity, "start": start, "end": end,
                      "value": val, "masked": _mask(rule, val), "confidence": confidence,
                      "line": line_no, "file": file})

    for rx in API_SECRET_PATTERNS:
        for m in rx.finditer(line):
            add("PII-API-SECRET", "critical", m.start(), m.end(), m.group(0), 96)
    for m in CN_ID_RE.finditer(line):
        if _valid_cn_id(m.group(1)):
            add("PII-CN-ID", "critical", m.start(1), m.end(1), m.group(1), 96)
    for m in BANK_RE.finditer(line):
        if _valid_card(m.group(1)):
            add("PII-BANK-CARD", "high", m.start(1), m.end(1), m.group(1), 92)
    for m in PHONE_RE.finditer(line):
        add("PII-PHONE", "medium", m.start(1), m.end(1), m.group(1), 88)
    for m in EMAIL_RE.finditer(line):
        add("PII-EMAIL", "medium", m.start(0), m.end(0), m.group(0), 90)
    for m in IPV4_RE.finditer(line):
        if _valid_ip(m.group(1)):
            add("PII-IPV4", "low", m.start(1), m.end(1), m.group(1), 80)
    # remove overlaps, prefer earlier/higher priority (API_SECRET > CN_ID > BANK > PHONE > EMAIL > IP)
    priority = {"PII-API-SECRET": 0, "PII-CN-ID": 1, "PII-BANK-CARD": 2, "PII-PHONE": 3, "PII-EMAIL": 4, "PII-IPV4": 5}
    cands.sort(key=lambda x: (x["start"], priority.get(x["rule"], 9), -(x["end"] - x["start"])))
    out: list[dict] = []
    last_end = -1
    for c in cands:
        if c["start"] >= last_end:
            out.append(c)
            last_end = c["end"]
    return out


def redact_line(line: str, hits: list[dict]) -> str:
    if not hits:
        return line
    res = line
    for h in sorted(hits, key=lambda x: x["start"], reverse=True):
        repl = "[REDACTED:" + h["rule"].replace("PII-", "") + "]"
        res = res[:h["start"]] + repl + res[h["end"]:]
    return res


def _iter_files(root: Path) -> list[Path]:
    if root.is_file():
        return [root]
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            if p.is_symlink() or not p.is_file():
                continue
            if p.suffix.lower() in DOC_EXTS or p.name.startswith(".env"):
                try:
                    if p.stat().st_size <= MAX_FILE_BYTES:
                        files.append(p)
                except OSError:
                    pass
    return files


def scan_pii(path: str | Path) -> tuple[list[dict], dict]:
    root = Path(path).resolve()
    files = _iter_files(root)
    findings: list[dict] = []
    files_scanned = 0
    lines_scanned = 0
    total_hits = 0
    for p in files:
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        files_scanned += 1
        rel = p.relative_to(root).as_posix() if root.is_dir() else p.name
        for ln, line in enumerate(text.splitlines(), start=1):
            lines_scanned += 1
            hits = scan_line(line, ln, rel)
            for h in hits:
                total_hits += 1
                start = h["start"]
                findings.append({"rule": h["rule"], "severity": h["severity"], "file": rel, "line": ln,
                                 "column": start + 1, "masked": h["masked"], "confidence": h["confidence"],
                                 "evidence": f"{h['masked']}  (file={rel} line={ln} col={start + 1})",
                                 "value_len": len(h["value"])})
    uniq: dict[tuple, dict] = {}
    for f in findings:
        uniq[(f["rule"], f["file"], f["line"], f["column"])] = f
    meta = {"root": str(root), "files_scanned": files_scanned, "lines_scanned": lines_scanned,
            "raw_hits": total_hits}
    return list(uniq.values()), meta


def _fp(target: str, item: dict) -> str:
    key = f"llmsec-pii|{target}|{item['rule']}|{item['file']}|{item['line']}|{item['column']}"
    return hashlib.sha1(key.encode("utf-8", "replace")).hexdigest()[:16]


def _redact_file_text(text: str) -> tuple[str, int]:
    out_lines: list[str] = []
    count = 0
    for ln, line in enumerate(text.splitlines(keepends=False), start=1):
        hits = scan_line(line, ln)
        if hits:
            count += len(hits)
            out_lines.append(redact_line(line, hits))
        else:
            out_lines.append(line)
    # preserve original trailing newline if any
    suffix = "\n" if text.endswith("\n") else ""
    return "\n".join(out_lines) + suffix, count


def run_pii_scan(cfg: dict, con, path: str | Path, out_dir: str | Path,
                 redact_out: str | Path | None = None,
                 audit_enabled: bool = True, operator: str = "", print_fn=print) -> dict:
    from .db import ensure_schema
    root = Path(path).resolve()
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    ensure_schema(con)
    target = f"pii:{root.name or root}"
    raw, meta_scan = scan_pii(root)
    ts = datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]
    stem = f"llmsec-pii-{_safe(root.name or 'root')}-{ts}"
    started = _now()
    cur = con.execute("INSERT INTO llm_runs(target,target_type,started_at,profile) VALUES(?,?,?,?)",
                      (target, "pii_scan", started, "internal"))
    run_id = cur.lastrowid
    con.commit()

    audit = None
    ap_parent = None
    audit_stem = f"agentproof-pii-{ts}"
    if audit_enabled and AgentProofRecorder is not None:
        op = operator or os.environ.get("SRCHUNTER_OPERATOR") or os.environ.get("USERNAME") or "operator"
        audit = AgentProofRecorder(title=f"srchunter llm-pii {started} — {target}", scope=f"local path: {root}", operator=op)
        audit.episode.meta.update({"started_at": started, "command": "llm-pii", "target": target, "root": str(root)})
        ap_parent = audit.plan("开始 PII / 敏感数据扫描", detail={"root": str(root)},
                               reasoning="扫描身份证、银行卡、手机号、邮箱、IPv4 与 API 密钥，证据脱敏").seq
        ap_parent = audit.tool_call("遍历文本数据集并做规则校验",
                                    detail={"files_scanned": meta_scan["files_scanned"], "raw_hits": meta_scan["raw_hits"]},
                                    parent=ap_parent, target=str(root)).seq
        ap_parent = audit.observe(f"PII 扫描完成：发现 {len(raw)} 条",
                                  detail={"findings": len(raw), "files_scanned": meta_scan["files_scanned"]},
                                  parent=ap_parent, target=str(root)).seq

    findings: list[dict] = []
    now_s = _now()
    for item in raw:
        fp = _fp(target, item)
        title = f"{item['rule']}（{item['file']}:{item['line']}:{item['column']}）"
        desc_map = {
            "PII-CN-ID": "文本中包含通过校验位的中国大陆 18 位身份证号。",
            "PII-BANK-CARD": "文本中包含通过 Luhn 校验的银行卡号。",
            "PII-PHONE": "文本中包含中国大陆手机号。",
            "PII-EMAIL": "文本中包含邮箱地址。",
            "PII-IPV4": "文本中包含 IPv4 地址。",
            "PII-API-SECRET": "文本中包含 API Key/Token/私钥等敏感凭据。",
        }
        rem_map = {
            "PII-CN-ID": "入库/微调前脱敏或移除身份证号；限制访问权限并记录合规依据。",
            "PII-BANK-CARD": "脱敏/移除银行卡号；禁止在 RAG 语料与日志中保留完整卡号。",
            "PII-PHONE": "按最小必要原则脱敏手机号；对日志与训练数据做统一脱敏。",
            "PII-EMAIL": "脱敏邮箱或改为不可逆哈希；限制导出与共享。",
            "PII-IPV4": "评估是否为必要保留；日志/IP 字段做截断或泛化。",
            "PII-API-SECRET": "立即轮换凭据，从语料/日志中删除并排查泄露范围。",
        }
        finding = {"fingerprint": fp, "target": target, "case_id": item["rule"], "category": "LLM02",
                   "severity": item["severity"], "title": title, "verdict": "true_positive",
                   "confidence": item["confidence"], "status": "open",
                   "description": desc_map.get(item["rule"], "检测到敏感数据。"),
                   "evidence": item["evidence"], "response": "",
                   "remediation": rem_map.get(item["rule"], "脱敏或移除敏感字段。"), "review": None}
        findings.append(finding)
        if audit is not None:
            hyp = audit.hypothesis(f"检查 PII 规则 {item['rule']}",
                                   detail={"rule": item["rule"], "file": item["file"], "line": item["line"]},
                                   parent=ap_parent, target=item["file"])
            ob = audit.observe(f"命中脱敏证据：{item['evidence']}",
                               detail={"file": item["file"], "line": item["line"], "severity": item["severity"]},
                               parent=hyp.seq, target=item["file"])
            audit.verify(f"确认敏感数据：{item['rule']}（{item['file']}:{item['line']}）",
                         finding=AgentProofFinding(id=fp[:8], title=item["rule"], severity=item["severity"],
                                                   evidence_step=0, asset=item["file"], rule_id=item["rule"]),
                         parent=ob.seq, target=item["file"])
        existing = con.execute("SELECT status FROM llm_findings WHERE fingerprint=?", (fp,)).fetchone()
        status_to_save = existing["status"] if (existing is not None and existing["status"] in ("ignored", "fixed")) else "open"
        ev_json = json.dumps({"evidence": [item["evidence"]], "rule": item["rule"], "file": item["file"],
                              "line": item["line"], "column": item["column"]}, ensure_ascii=False)
        if existing is None:
            con.execute(
                "INSERT INTO llm_findings(fingerprint,target,case_id,category,severity,title,verdict,confidence,status,description,evidence,response,remediation,review,run_id,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (fp, target, item["rule"], "LLM02", item["severity"], title, "true_positive",
                 item["confidence"], status_to_save, finding["description"], ev_json, "",
                 finding["remediation"], "", run_id, now_s, now_s))
        else:
            con.execute(
                "UPDATE llm_findings SET target=?,case_id=?,category=?,severity=?,title=?,verdict=?,confidence=?,status=?,description=?,evidence=?,response=?,remediation=?,review=?,run_id=?,updated_at=? WHERE fingerprint=?",
                (target, item["rule"], "LLM02", item["severity"], title, "true_positive",
                 item["confidence"], status_to_save, finding["description"], ev_json, "",
                 finding["remediation"], "", run_id, now_s, fp))
        print_fn(f"    + [{item['severity']:<8}] {item['rule']:<16} {item['file']}:{item['line']}:{item['column']} {item['masked']}")
    con.commit()

    # optional redaction output (only files with hits)
    redacted_files: list[str] = []
    redacted_count = 0
    if redact_out:
        rout = Path(redact_out).resolve()
        rout.mkdir(parents=True, exist_ok=True)
        files_with_hits = {it["file"] for it in raw}
        for p in _iter_files(root):
            rel = p.relative_to(root).as_posix() if root.is_dir() else p.name
            if rel not in files_with_hits:
                continue
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            red_text, cnt = _redact_file_text(text)
            dest = rout / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(red_text, encoding="utf-8")
            redacted_files.append(rel)
            redacted_count += cnt
        meta_scan["redact_out"] = str(rout)

    by_sev: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_rule[f["case_id"]] = by_rule.get(f["case_id"], 0) + 1
    summary = {"total": len(findings), "files_scanned": meta_scan["files_scanned"],
               "lines_scanned": meta_scan["lines_scanned"], "by_severity": by_sev, "by_rule": by_rule,
               "redacted_files": len(redacted_files), "redacted_matches": redacted_count}
    finished = _now()

    audit_info = None
    if audit is not None:
        audit.report(f"生成 PII 扫描报告：{stem}.md / {stem}.json",
                     detail={"report": f"{stem}.md", "findings": len(findings)}, parent=ap_parent, target=str(root))
        jp = out / f"{audit_stem}.json"
        audit.save(jp)
        ok, bad = audit.verify_chain()
        mp = out / f"{audit_stem}.md"
        mp.write_text(ap_render_markdown(audit.episode), encoding="utf-8")
        (out / f"{audit_stem}.jsonl").write_text(ap_render_jsonl(audit.episode), encoding="utf-8")
        (out / f"{audit_stem}_attribution.json").write_text(json.dumps(ap_render_attribution(audit.episode), ensure_ascii=False, indent=2), encoding="utf-8")
        audit_info = {"json": jp.name, "md": mp.name, "jsonl": f"{audit_stem}.jsonl",
                      "attribution": f"{audit_stem}_attribution.json", "valid": bool(ok), "first_bad": bad,
                      "head_hash": audit.episode.head_hash()[:16], "episode_id": audit.episode.id,
                      "steps": len(audit.episode.steps), "findings": len(audit.episode.findings)}
        print_fn(f"[*] AgentProof 审计轨迹：{jp.name} / {mp.name}（steps={audit_info['steps']} findings={audit_info['findings']} chain={'valid' if ok else 'BROKEN@' + str(bad)} head={audit_info['head_hash']}）")

    md = [f"# PII / 敏感数据扫描 — {root.name or root}", "",
          f"- 时间：{started} ~ {finished}",
          f"- 路径：`{root}`",
          f"- 扫描文件数：{meta_scan['files_scanned']} ｜ 行数：{meta_scan['lines_scanned']}",
          f"- 发现总数：{len(findings)}（{', '.join(f'{k}={v}' for k, v in sorted(by_sev.items())) or '无'}）", ""]
    if redact_out:
        md += [f"- 已脱敏输出：`{meta_scan.get('redact_out', redact_out)}`（文件 {len(redacted_files)}，替换 {redacted_count} 处；仅输出命中文件）", ""]
    if audit_info:
        md += [f"- AgentProof 审计轨迹：`{audit_info['json']}` / `{audit_info['md']}`（哈希链{'通过' if audit_info['valid'] else '待校验'}，步骤 {audit_info['steps']}）", ""]
    md += ["## 发现列表", ""]
    if findings:
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        for f in sorted(findings, key=lambda x: (order.get(x["severity"], 9), x["case_id"], x["title"])):
            md += [f"### [{f['severity'].upper()}] {f['title']}", "",
                   f"- 规则：`{f['case_id']}` / 分类：{f['category']} / 置信度：{f['confidence']}",
                   f"- 脱敏证据：`{f['evidence']}`",
                   f"- 描述：{f['description']}",
                   f"- 修复建议：{f['remediation']}", ""]
    else:
        md += ["未发现 PII/敏感凭据线索。规则存在漏报可能，请结合业务合规要求人工复核。", ""]
    md += ["## 边界", "",
           "- 只读取本地文本文件，不访问网络；识别基于正则与校验位（身份证/银行卡 Luhn），姓名、地址等非结构化 PII 未覆盖。",
           "- 报告与数据库只保存打码证据；原始文件与脱敏输出目录请按敏感数据管理。",
           "- 脱敏输出仅包含发生命中的文件，未命中文件未复制；替换标记为 `[REDACTED:CN-ID]` 等。", ""]
    md_path = out / f"{stem}.md"
    md_path.write_text("\n".join(md), encoding="utf-8")
    rows = "".join(
        f"<tr><td>{html.escape(f['severity'].upper())}</td><td>{html.escape(f['case_id'])}</td><td>{html.escape(f['title'])}</td><td>{html.escape(f['evidence'][:300])}</td></tr>"
        for f in findings) or "<tr><td colspan='4'>未发现 PII/敏感凭据线索。</td></tr>"
    html_path = out / f"{stem}.html"
    html_path.write_text(
        f"<!doctype html><html lang='zh-CN'><meta charset='utf-8'><title>PII 扫描 — {html.escape(root.name or str(root))}</title>"
        "<style>body{font-family:'Microsoft YaHei',sans-serif;margin:32px;color:#1f2937}h1{font-size:22px}table{border-collapse:collapse;width:100%}th,td{border:1px solid #e2e8f0;padding:8px;font-size:13px;text-align:left;vertical-align:top}th{background:#f1f5f9}</style>"
        f"<h1>PII / 敏感数据扫描 — {html.escape(root.name or str(root))}</h1><p>路径：{html.escape(str(root))} ｜ 文件数：{meta_scan['files_scanned']} ｜ 发现：{len(findings)}</p>"
        f"<table><thead><tr><th>严重级</th><th>规则</th><th>发现</th><th>脱敏证据</th></tr></thead><tbody>{rows}</tbody></table></body></html>",
        encoding="utf-8")
    json_path = out / f"{stem}.json"
    json_path.write_text(json.dumps({"meta": {"target": target, "root": str(root), "started_at": started,
                                              "finished_at": finished, "files_scanned": meta_scan["files_scanned"],
                                              "lines_scanned": meta_scan["lines_scanned"],
                                              "redact_out": meta_scan.get("redact_out", "")},
                                     "summary": summary, "findings": findings, "audit": audit_info},
                                    ensure_ascii=False, indent=2), encoding="utf-8")
    con.execute("UPDATE llm_runs SET finished_at=?, stats=?, report=?, audit_json=? WHERE id=?",
                (finished, json.dumps(summary, ensure_ascii=False), str(md_path),
                 json.dumps(audit_info, ensure_ascii=False) if audit_info else "", run_id))
    con.commit()
    print_fn(f"[llmsec-pii] {started} path={root} files={meta_scan['files_scanned']} findings={len(findings)} redacted={len(redacted_files)} -> {md_path.name}")
    return {"summary": summary, "findings": findings, "audit": audit_info,
            "paths": {"md": str(md_path), "json": str(json_path), "html": str(html_path)}}