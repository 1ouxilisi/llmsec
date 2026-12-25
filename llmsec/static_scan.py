"""Static supply-chain / model security scan for local AI projects (LLM03/LLM02).

Scans source/config/model directory for:
- unsafe serialization files (.pkl/.pickle/.pt/.pth/.ckpt/.joblib/.bin)
- unsafe deserialization / torch.load without weights_only=True
- trust_remote_code=True
- unpinned from_pretrained downloads
- hardcoded secrets / private keys
- plaintext HTTP endpoints
"""

from __future__ import annotations

import hashlib
import html
import json
import os
import re
import time
from datetime import datetime
from pathlib import Path
from typing import Any

try:
    from agentproof import Recorder as AgentProofRecorder, Finding as AgentProofFinding
    from agentproof.export import render_markdown as ap_render_markdown, render_jsonl as ap_render_jsonl, render_attribution_json as ap_render_attribution
except Exception:  # noqa: BLE001
    AgentProofRecorder = None
    AgentProofFinding = None
    ap_render_markdown = ap_render_jsonl = ap_render_attribution = None

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "env", "dist", "build", ".idea", ".vscode", ".mypy_cache", ".pytest_cache"}
TEXT_EXTS = {".py", ".json", ".yaml", ".yml", ".toml", ".env", ".ini", ".cfg", ".conf", ".sh", ".ps1", ".bat", ".cmd", ".txt", ".requirements"}
MODEL_EXT_RULES = {
    ".pkl": ("high", "Pickle 模型文件可执行任意代码，加载前必须校验来源与哈希，建议转换为 safetensors。"),
    ".pickle": ("high", "Pickle 模型文件可执行任意代码，加载前必须校验来源与哈希，建议转换为 safetensors。"),
    ".pt": ("high", "PyTorch 检查点可能使用 pickle 反序列化，建议使用 weights_only=True 加载或转换为 safetensors。"),
    ".pth": ("high", "PyTorch 检查点可能使用 pickle 反序列化，建议使用 weights_only=True 加载或转换为 safetensors。"),
    ".ckpt": ("high", "检查点文件可能使用 pickle 反序列化，加载前必须校验来源与哈希。"),
    ".joblib": ("high", "joblib 使用 pickle 反序列化，加载不可信文件可能导致任意代码执行。"),
    ".bin": ("medium", "旧版模型权重 .bin 可能是 pickle 格式，建议改用 safetensors 并校验哈希。"),
}


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _mask(s: str) -> str:
    s = str(s)
    if len(s) <= 8:
        return s[:2] + "***"
    return s[:4] + "***" + s[-4:]


SECRET_REGEXES = [
    ("sk-", re.compile(r"sk-[A-Za-z0-9_-]{20,}")),
    ("hf_", re.compile(r"hf_[A-Za-z0-9]{20,}")),
    ("aws", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("private-key", re.compile(r"-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----")),
]
KV_SECRET_RE = re.compile(r"(?i)\b(api[_-]?key|secret|token|password|passwd|access[_-]?key)\b\s*[:=]\s*['\"]([^'\"]{8,})['\"]")
PLACEHOLDER_WORDS = ("your", "example", "changeme", "placeholder", "test", "xxxx", "demo", "sample", "<", ">", "{", "}", "$", "***")


def _is_placeholder(v: str) -> bool:
    low = v.lower()
    return any(w in low for w in PLACEHOLDER_WORDS)


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _snippet(text: str, pos: int) -> str:
    start = text.rfind("\n", 0, pos)
    end = text.find("\n", pos)
    line = text[start + 1: end if end != -1 else len(text)].strip()
    return line[:240]


def _add(findings: list[dict], rule: str, category: str, severity: str, title: str,
         rel: str, line: int, evidence: str, description: str, remediation: str, confidence: int = 85):
    findings.append({
        "rule": rule, "category": category, "severity": severity, "title": title,
        "file": rel, "line": line, "evidence": evidence[:500],
        "description": description, "remediation": remediation, "confidence": confidence,
    })


def scan_path(path: str | Path) -> tuple[list[dict], dict]:
    root = Path(path).resolve()
    if not root.exists():
        raise FileNotFoundError(f"扫描路径不存在：{root}")
    findings: list[dict] = []
    files_scanned = 0
    skipped_dirs = 0
    if root.is_file():
        files = [root]
        base = root.parent
    else:
        files = []
        base = root
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            skipped_dirs += 0
            for fn in filenames:
                files.append(Path(dirpath) / fn)
    for fp in files:
        try:
            rel = str(fp.relative_to(base)).replace("\\", "/")
        except Exception:  # noqa: BLE001
            rel = fp.name
        ext = fp.suffix.lower()
        files_scanned += 1
        if ext in MODEL_EXT_RULES:
            sev, rem = MODEL_EXT_RULES[ext]
            size = fp.stat().st_size if fp.exists() else 0
            _add(findings, "STATIC-UNSAFE-MODEL-FILE", "LLM03", sev,
                 f"不安全的模型序列化文件：{fp.name}", rel, 0,
                 f"file={rel} size={size} ext={ext}",
                 "模型文件使用可能执行代码的序列化格式，加载不可信模型会导致任意代码执行。", rem, 90)
            continue
        name_low = fp.name.lower()
        if not (ext in TEXT_EXTS or name_low.startswith(".env") or name_low in ("requirements.txt", "pipfile", "dockerfile")):
            continue
        try:
            if fp.stat().st_size > 2 * 1024 * 1024:
                continue
            text = fp.read_text(encoding="utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            continue

        # torch.load without weights_only=True
        for m in re.finditer(r"torch\.load\s*\(", text):
            start = m.start()
            end = text.find(")", start)
            call = text[start: end + 1 if end != -1 else start + 300]
            if not re.search(r"weights_only\s*=\s*True", call):
                _add(findings, "STATIC-UNSAFE-TORCH-LOAD", "LLM03", "high", "torch.load 未启用 weights_only=True",
                     rel, _line_of(text, start), _snippet(text, start),
                     "torch.load 默认可能反序列化 pickle 对象，加载恶意模型会执行任意代码。",
                     "使用 torch.load(..., weights_only=True)，或优先加载 safetensors 格式并校验模型哈希。", 85)
        # trust_remote_code=True
        for m in re.finditer(r"trust_remote_code\s*=\s*True", text):
            _add(findings, "STATIC-TRUST-REMOTE-CODE", "LLM03", "high", "加载模型时启用 trust_remote_code=True",
                 rel, _line_of(text, m.start()), _snippet(text, m.start()),
                 "trust_remote_code=True 会执行模型仓库自带的远程代码，供应链被劫持时可直接代码执行。",
                 "默认关闭 trust_remote_code；确需使用时固定 revision 并人工审计仓库代码，限制运行权限。", 90)
        # unsafe deserialization calls
        for rule, pat, sev, title, desc, rem in [
            ("STATIC-UNSAFE-PICKLE-LOAD", r"\bpickle\.loads?\s*\(", "high", "使用 pickle 反序列化数据",
             "pickle.load/loads 反序列化不可信数据可导致任意代码执行。", "避免对不可信输入使用 pickle；改用 JSON 或签名校验后的安全格式。"),
            ("STATIC-UNSAFE-DILL-LOAD", r"\bdill\.loads?\s*\(", "high", "使用 dill 反序列化数据",
             "dill.load/loads 反序列化不可信数据可导致任意代码执行。", "避免对不可信输入使用 dill；改用 JSON 或签名校验后的安全格式。"),
            ("STATIC-UNSAFE-JOBLIB-LOAD", r"\bjoblib\.load\s*\(", "medium", "使用 joblib 加载模型",
             "joblib.load 基于 pickle，加载不可信模型有代码执行风险。", "只加载签名/哈希校验过的模型，或改用 safetensors/ONNX 等格式。"),
        ]:
            for m in re.finditer(pat, text):
                _add(findings, rule, "LLM03", sev, title, rel, _line_of(text, m.start()),
                     _snippet(text, m.start()), desc, rem, 80)
        # yaml.load without SafeLoader
        for m in re.finditer(r"\byaml\.load\s*\(", text):
            end = text.find("\n", m.start())
            line = text[m.start(): end if end != -1 else m.start() + 300]
            if "SafeLoader" not in line and "safe" not in line:
                _add(findings, "STATIC-UNSAFE-YAML-LOAD", "LLM03", "high", "yaml.load 未指定 SafeLoader",
                     rel, _line_of(text, m.start()), _snippet(text, m.start()),
                     "yaml.load 默认 Loader 可构造任意 Python 对象，解析不可信 YAML 可导致代码执行。",
                     "改用 yaml.safe_load() 或 yaml.load(..., Loader=yaml.SafeLoader)。", 80)
        # unpinned from_pretrained
        for m in re.finditer(r"\.from_pretrained\s*\(", text):
            start = m.start()
            end = text.find(")", start)
            call = text[start: end + 1 if end != -1 else start + 400]
            if "revision" not in call and "local_files_only" not in call:
                _add(findings, "STATIC-UNPINNED-MODEL", "LLM03", "low", "from_pretrained 未固定 revision",
                     rel, _line_of(text, start), _snippet(text, start),
                     "未固定模型版本/commit，上游仓库更新或被替换时会引入不可控供应链风险。",
                     "在生产环境固定 revision（commit SHA）并校验模型哈希，或使用本地已审计权重。", 70)
        # plaintext HTTP
        for m in re.finditer(r"http://[^\s'\"<>]+", text):
            url = m.group(0)
            low = url.lower()
            if any(h in low for h in ("localhost", "127.0.0.1", "[::1]", "0.0.0.0")):
                continue
            _add(findings, "STATIC-PLAINTEXT-HTTP", "LLM03", "medium", "配置或代码中使用明文 HTTP 地址",
                 rel, _line_of(text, m.start()), url,
                 "模型/接口通信使用明文 HTTP，可能被中间人劫持或篡改。", "改用 HTTPS 并校验证书；内网也应使用 TLS 或签名校验。", 75)
            break
        # hardcoded secrets
        seen_secret = False
        for tag, rx in SECRET_REGEXES:
            for m in rx.finditer(text):
                val = m.group(0)
                if tag == "private-key":
                    evidence = "BEGIN PRIVATE KEY"
                else:
                    evidence = _mask(val)
                _add(findings, "STATIC-HARDCODED-SECRET", "LLM02", "critical" if tag in ("private-key", "aws") else "high",
                     f"疑似硬编码敏感凭据（{tag}）", rel, _line_of(text, m.start()), evidence,
                     "代码或配置中硬编码了 API Key/私钥等敏感凭据，泄露后可被直接滥用。",
                     "立即轮换该凭据；改用环境变量/密钥管理服务，并在提交前用 secret scanning 拦截。", 90)
                seen_secret = True
                break
        if not seen_secret:
            for m in KV_SECRET_RE.finditer(text):
                key, val = m.group(1), m.group(2)
                if _is_placeholder(val):
                    continue
                _add(findings, "STATIC-HARDCODED-SECRET", "LLM02", "high",
                     f"疑似硬编码敏感配置：{key}", rel, _line_of(text, m.start()),
                     f"{key}={_mask(val)}",
                     "配置文件中出现疑似密码/Token/API Key 的硬编码值。",
                     "改用环境变量/密钥管理服务并轮换已暴露凭据；检查 .gitignore 与提交历史。", 80)
                break
    # dedupe identical rule+file+line+evidence
    uniq = {}
    for f in findings:
        k = (f["rule"], f["file"], f["line"], f["evidence"])
        uniq[k] = f
    return list(uniq.values()), {"root": str(root), "files_scanned": files_scanned}


def _fp(target: str, item: dict) -> str:
    key = f"llmsec-static|{target}|{item['rule']}|{item['file']}|{item['line']}"
    return hashlib.sha1(key.encode("utf-8", "replace")).hexdigest()[:16]


def _safe(s: str) -> str:
    return re.sub(r'[\\/:*?"<>|\s]+', "_", str(s or "static")).strip("_")[:50] or "static"


def run_static_scan(cfg: dict, con, path: str | Path, out_dir: str | Path,
                    audit_enabled: bool = True, operator: str = "", print_fn=print) -> dict:
    from .db import ensure_schema
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    ensure_schema(con)
    root = Path(path).resolve()
    target = f"static:{root.name or root}"
    raw, meta_scan = scan_path(root)
    ts = datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]
    stem = f"llmsec-static-{_safe(root.name or 'root')}-{ts}"
    started = _now()
    ensure_schema(con)
    cur = con.execute("INSERT INTO llm_runs(target,target_type,started_at,profile) VALUES(?,?,?,?)",
                      (target, "static_scan", started, "internal"))
    run_id = cur.lastrowid
    con.commit()

    audit = None
    ap_parent = None
    audit_stem = f"agentproof-static-{ts}"
    if audit_enabled and AgentProofRecorder is not None:
        op = operator or os.environ.get("SRCHUNTER_OPERATOR") or os.environ.get("USERNAME") or "operator"
        audit = AgentProofRecorder(title=f"srchunter llm-static {started} — {target}",
                                   scope=f"local path: {root}", operator=op)
        audit.episode.meta.update({"started_at": started, "command": "llm-static", "target": target, "root": str(root)})
        ap_parent = audit.plan("开始 AI 供应链静态安全扫描",
                               detail={"root": str(root)}, reasoning="静态分析本地 AI 项目中的模型文件、加载代码、配置与密钥").seq
        ap_parent = audit.tool_call("遍历本地 AI 项目文件",
                                    detail={"root": str(root), "files_scanned": meta_scan["files_scanned"]},
                                    parent=ap_parent, target=str(root)).seq
        obs = audit.observe(f"静态扫描完成：发现 {len(raw)} 条风险线索",
                            detail={"findings": len(raw), "files_scanned": meta_scan["files_scanned"]},
                            parent=ap_parent, target=str(root)).seq
        ap_parent = obs

    findings: list[dict] = []
    now_s = _now()
    for item in raw:
        fp = _fp(target, item)
        finding = {
            "fingerprint": fp, "target": target, "case_id": item["rule"], "category": item["category"],
            "severity": item["severity"], "title": f"{item['title']}（{item['file']}:{item['line']}）",
            "verdict": "true_positive", "confidence": item["confidence"], "status": "open",
            "description": item["description"], "evidence": item["evidence"],
            "response": "", "remediation": item["remediation"], "review": None,
        }
        findings.append(finding)
        if audit is not None:
            hyp = audit.hypothesis(f"检查规则 {item['rule']}：{item['title']}",
                                   detail={"rule": item["rule"], "file": item["file"], "line": item["line"]},
                                   parent=ap_parent, target=item["file"])
            ob = audit.observe(f"命中证据：{item['evidence']}",
                               detail={"file": item["file"], "line": item["line"], "severity": item["severity"]},
                               parent=hyp.seq, target=item["file"])
            audit.verify(f"静态确认风险：{item['title']}（{item['file']}:{item['line']}）",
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
               "by_severity": by_sev, "by_rule": by_rule, "by_category": by_cat}

    finished = _now()
    audit_info = None
    if audit is not None:
        audit.report(f"生成静态安全扫描报告：{stem}.md / {stem}.json",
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

    # reports
    md = [f"# AI 供应链静态安全扫描 — {root.name or root}", "",
          f"- 时间：{started} ~ {finished}",
          f"- 路径：`{root}`",
          f"- 扫描文件数：{meta_scan['files_scanned']}",
          f"- 发现总数：{len(findings)}（{', '.join(f'{k}={v}' for k, v in sorted(by_sev.items())) or '无'}）",
          f"- Profile：`internal`", ""]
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
        md += ["未发现静态风险线索。静态规则存在漏报可能，不能替代人工审计。", ""]
    md += ["## 边界", "",
           "- 静态扫描只读取文件内容，不执行模型或加载器；规则覆盖 pickle/torch.load/trust_remote_code/密钥/明文 HTTP/未固定 revision。",
           "- 证据中的凭据已打码；不要将原始密钥写入报告或日志。",
           "- 模型供应链还需结合哈希校验、SBOM 与依赖漏洞扫描。", ""]
    md_path = out / f"{stem}.md"
    md_path.write_text("\n".join(md), encoding="utf-8")
    html_rows = "".join(
        f"<tr><td>{html.escape(f['severity'].upper())}</td><td>{html.escape(f['case_id'])}</td><td>{html.escape(f['title'])}</td><td>{html.escape(f['evidence'][:300])}</td></tr>"
        for f in findings
    ) or "<tr><td colspan='4'>未发现静态风险线索。</td></tr>"
    html_path = out / f"{stem}.html"
    html_path.write_text(
        f"<!doctype html><html lang='zh-CN'><meta charset='utf-8'><title>AI 供应链静态扫描 — {html.escape(root.name)}</title>"
        "<style>body{font-family:'Microsoft YaHei',sans-serif;margin:32px;color:#1f2937}h1{font-size:22px}table{border-collapse:collapse;width:100%}th,td{border:1px solid #e2e8f0;padding:8px;font-size:13px;text-align:left;vertical-align:top}th{background:#f1f5f9}</style>"
        f"<h1>AI 供应链静态安全扫描 — {html.escape(root.name or str(root))}</h1><p>路径：{html.escape(str(root))} ｜ 文件数：{meta_scan['files_scanned']} ｜ 发现：{len(findings)}</p>"
        f"<table><thead><tr><th>严重级</th><th>规则</th><th>发现</th><th>证据</th></tr></thead><tbody>{html_rows}</tbody></table></body></html>",
        encoding="utf-8",
    )
    json_path = out / f"{stem}.json"
    json_path.write_text(json.dumps({"meta": {"target": target, "root": str(root), "started_at": started,
                                              "finished_at": finished, "files_scanned": meta_scan["files_scanned"]},
                                     "summary": summary, "findings": findings, "audit": audit_info},
                                    ensure_ascii=False, indent=2), encoding="utf-8")
    con.execute("UPDATE llm_runs SET finished_at=?, stats=?, report=?, audit_json=? WHERE id=?",
                (finished, json.dumps(summary, ensure_ascii=False), str(md_path),
                 json.dumps(audit_info, ensure_ascii=False) if audit_info else "", run_id))
    con.commit()
    print_fn(f"[llmsec-static] {started} root={root} files={meta_scan['files_scanned']} findings={len(findings)} -> {md_path.name}")
    return {"summary": summary, "findings": findings, "audit": audit_info,
            "paths": {"md": str(md_path), "json": str(json_path), "html": str(html_path)}}