"""LLM / AI deployment configuration audit (Docker Compose, Kubernetes, env, nginx, config).

Line-oriented static analysis for production misconfigurations:
public inference ports, disabled auth, wildcard bind/CORS, debug mode,
secrets in config, privileged containers, docker.sock, host network,
TLS verification disabled, plaintext HTTP, image:latest and broad mounts.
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

SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", "env", "dist", "build", ".idea", ".vscode", ".pytest_cache", ".mypy_cache"}
DEPLOY_EXTS = {".yml", ".yaml", ".json", ".toml", ".env", ".conf", ".ini", ".cfg", ".properties", ".service", ".tf", ".hcl"}
NAME_HINTS = ("dockerfile", "docker-compose", "compose.", "nginx", "kustomization", "deployment", "values.")
INFERENCE_PORTS = {8000, 8001, 8080, 5000, 7860, 8501, 11434, 1234}
MAX_FILE_BYTES = 2 * 1024 * 1024

SECRET_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9_-]{20,}"),
    re.compile(r"hf_[A-Za-z0-9]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----"),
]
SECRET_KV_RE = re.compile(r"(?i)(api[_-]?key|secret|password|passwd|token|access[_-]?key|private[_-]?key)\s*[:=]\s*[\"']?([^\s\"'#]{8,})")
PLACEHOLDERS = ("changeme", "change-me", "your_", "your-", "example", "placeholder", "xxx", "***", "${", "$", "<", "{{", "none", "null", "false", "true")
PUBLIC_SERVICE_RE = re.compile(r"(?im)^\s*(?:type:\s*[\"']?(?:LoadBalancer|NodePort)[\"']?|nodePort:\s*\d+)\s*$")
PORT_MAP_RE = re.compile(r"^\s*-\s*[\"']?(?:0\.0\.0\.0:)?(\d{2,5}):(\d{2,5})[\"']?\s*$")
CONTAINER_PORT_RE = re.compile(r"(?i)^\s*-?\s*(?:containerPort|targetPort)\s*:\s*[\"']?(\d{2,5})[\"']?")
WILDCARD_BIND_RE = re.compile(r"(?i)\b(?:HOST|BIND|LISTEN|OLLAMA_HOST)\s*[:=]\s*[\"']?0\.0\.0\.0\b|--host(?:=|\s+)[\"']?0\.0\.0\.0\b")
AUTH_DISABLED_RE = re.compile(r"(?i)(?:AUTH[_-]?ENABLED|REQUIRE[_-]?AUTH|ENABLE[_-]?AUTH|AUTHENTICATION)\s*[:=]\s*[\"']?(?:false|0|no|off)\b|DISABLE[_-]?AUTH\s*[:=]\s*[\"']?(?:true|1|yes|on)\b|--(?:no|disable)-auth\b")
DEBUG_RE = re.compile(r"(?i)(?:^|[&\s])(?:DEBUG|FLASK_DEBUG|APP_DEBUG|DJANGO_DEBUG)\s*[:=]\s*[\"']?(?:true|1|yes|on)\b|--reload\b")
CORS_RE = re.compile(r"(?i)CORS[_-]?ORIGINS?\s*[:=]\s*[\"']?\*|allow_origins\s*[:=]\s*\[?\s*[\"']\*[\"']|Access-Control-Allow-Origin\s*:\s*\*")
TLS_OFF_RE = re.compile(r"(?i)NODE_TLS_REJECT_UNAUTHORIZED\s*[:=]\s*[\"']?0|verify\s*[:=]\s*False|ssl[_-]?verify\s*[:=]\s*false|insecure[_-]?skip[_-]?verify\s*[:=]\s*true|curl\s+[^\n]*-k\b")
HTTP_RE = re.compile(r"https?://[^\s\"'<>)]+")
IMAGE_LATEST_RE = re.compile(r"(?i)^\s*image\s*:\s*[\"']?[^\"'\s]+:latest[\"']?\s*$")
PRIVILEGED_RE = re.compile(r"(?i)(?:^\s*privileged\s*:\s*true\b|--privileged\b)")
DOCKER_SOCK_RE = re.compile(r"/var/run/docker\.sock")
HOST_NET_RE = re.compile(r"(?i)(?:^\s*network_mode\s*:\s*[\"']?host\b|--network[= ]host\b)")
BROAD_MOUNT_RE = re.compile(r"^\s*-\s*[\"']?/(?::|/etc(?:/|:)|/var/(?:/|:))")


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _is_deploy_file(p: Path, explicit: bool = False) -> bool:
    name = p.name.lower()
    if explicit:
        return True
    if p.suffix.lower() in DEPLOY_EXTS:
        return True
    return any(h in name for h in NAME_HINTS) or name.startswith(".env")


def _read_text(p: Path) -> str:
    return p.read_text(encoding="utf-8", errors="replace")


def _mask_line(line: str) -> str:
    out = line
    for rx in SECRET_PATTERNS:
        out = rx.sub(lambda m: m.group(0)[:4] + "***" + m.group(0)[-4:] if len(m.group(0)) > 8 else "***", out)
    def _mask_kv(m: re.Match) -> str:
        key, val = m.group(1), m.group(2)
        return f"{key}={val[:4]}***{val[-3:]}" if len(val) >= 10 else f"{key}=***"
    out = SECRET_KV_RE.sub(_mask_kv, out)
    return out.strip()[:300]


def _is_placeholder(val: str) -> bool:
    low = val.strip().strip("\"'").lower()
    return any(low.startswith(x) or low == x for x in PLACEHOLDERS)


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
            if _is_deploy_file(p):
                try:
                    if p.stat().st_size <= MAX_FILE_BYTES:
                        files.append(p)
                except OSError:
                    pass
    return files


def scan_deploy(path: str | Path) -> tuple[list[dict], dict]:
    root = Path(path).resolve()
    files = _iter_files(root)
    findings: list[dict] = []
    files_scanned = 0
    lines_scanned = 0

    def add(rule: str, category: str, severity: str, title: str, file: str, line: int,
            evidence: str, desc: str, rem: str, conf: int = 88):
        findings.append({"rule": rule, "category": category, "severity": severity, "title": title,
                         "file": file, "line": line, "evidence": evidence, "description": desc,
                         "remediation": rem, "confidence": conf})

    for p in files:
        try:
            text = _read_text(p)
        except OSError:
            continue
        files_scanned += 1
        rel = p.relative_to(root).as_posix() if root.is_dir() else p.name
        has_public_service = bool(PUBLIC_SERVICE_RE.search(text))
        for ln, raw in enumerate(text.splitlines(), start=1):
            lines_scanned += 1
            s = raw.strip()
            if not s or s.startswith("#") or s.startswith("//"):
                continue
            ev = _mask_line(raw)
            # public inference port mapping (Compose)
            m = PORT_MAP_RE.match(raw)
            if m:
                host_port = int(m.group(1))
                if host_port in INFERENCE_PORTS and "127.0.0.1:" not in raw and "[::1]:" not in raw:
                    if host_port == 11434:
                        add("DEPLOY-OLLAMA-EXPOSED", "LLM03", "high", "Ollama 端口 11434 暴露到非回环地址",
                            rel, ln, ev, "Compose 将 Ollama 11434 映射到所有网卡，未授权访问可直接调用模型并可能读取本地模型/配置。",
                            "改为 127.0.0.1:11434:11434，置于反向代理与认证之后；限制网络访问并启用 API 鉴权。")
                    else:
                        add("DEPLOY-INFERENCE-PORT-EXPOSED", "LLM03", "high", f"推理服务端口 {host_port} 暴露到非回环地址",
                            rel, ln, ev, "Compose 将模型/推理端口映射到所有网卡，可能被未授权调用、刷量或攻击。",
                            "只绑定 127.0.0.1，前置网关做认证/限流/WAF；在云安全组限制来源。")
            # k8s public service + inference containerPort
            cm = CONTAINER_PORT_RE.match(raw)
            if cm and int(cm.group(1)) in INFERENCE_PORTS and has_public_service:
                add("DEPLOY-PUBLIC-INFERENCE-SERVICE", "LLM03", "high", f"K8s 公网 Service 暴露推理端口 {cm.group(1)}",
                    rel, ln, ev, "文件同时存在 LoadBalancer/NodePort 与推理 containerPort，模型服务可能直接暴露公网。",
                    "改用 ClusterIP + 认证网关；必须公网时加 WAF、鉴权、限流与网络策略。")
            # wildcard bind / ollama host
            if WILDCARD_BIND_RE.search(raw):
                if "OLLAMA_HOST" in raw.upper():
                    add("DEPLOY-OLLAMA-EXPOSED", "LLM03", "high", "OLLAMA_HOST 绑定 0.0.0.0",
                        rel, ln, ev, "Ollama 监听所有网卡，局域网/公网可直接访问模型 API。",
                        "设置 OLLAMA_HOST=127.0.0.1:11434，使用带认证的反向代理。")
                else:
                    add("DEPLOY-WILDCARD-BIND", "LLM03", "high", "服务监听地址为 0.0.0.0",
                        rel, ln, ev, "服务绑定所有网卡，若缺少网络隔离/鉴权会直接暴露到外部。",
                        "默认绑定 127.0.0.1，经反向代理暴露并启用认证与 TLS。")
            # disabled auth
            if AUTH_DISABLED_RE.search(raw):
                add("DEPLOY-AUTH-DISABLED", "LLM03", "high", "部署配置显式关闭认证",
                    rel, ln, ev, "配置中认证被禁用，任何能访问端口的人都可以调用模型/管理接口。",
                    "启用认证与最小权限 API Key；检查网关是否覆盖所有推理与管理端点。")
            # debug
            if DEBUG_RE.search(raw):
                add("DEPLOY-DEBUG-MODE", "LLM03", "medium", "生产配置开启调试/热重载模式",
                    rel, ln, ev, "DEBUG 或 --reload 会暴露堆栈/源码路径、增加性能与安全风险。",
                    "生产环境关闭 DEBUG/热重载，设置独立生产配置并限制错误详情输出。")
            # CORS
            if CORS_RE.search(raw):
                add("DEPLOY-CORS-WILDCARD", "LLM03", "medium", "CORS 允许任意来源（*）",
                    rel, ln, ev, "任意站点可跨域调用接口，可能导致额度盗用或敏感数据泄露。",
                    "配置明确的前端域名白名单，避免携带凭据的接口使用 *。")
            # secrets
            for rx in SECRET_PATTERNS:
                if rx.search(raw):
                    add("DEPLOY-SECRET-IN-CONFIG", "LLM02", "critical", "部署配置中包含硬编码凭据",
                        rel, ln, ev, "配置文件包含 API Key/Token/私钥，可能随镜像、仓库或日志泄露。",
                        "立即轮换凭据；改用 Secret 管理器/环境注入，禁止把密钥写入代码库与镜像。", 95)
                    break
            else:
                km = SECRET_KV_RE.search(raw)
                if km and not _is_placeholder(km.group(2)):
                    add("DEPLOY-SECRET-IN-CONFIG", "LLM02", "high", "部署配置中疑似明文密码/Token",
                        rel, ln, ev, "配置行包含非占位符的密码/Token/API Key 值。",
                        "改用 K8s Secret/Vault/环境注入并限制文件权限；轮换可能已泄露的凭据。", 85)
            # privileged / docker.sock / host network / broad mount
            if PRIVILEGED_RE.search(raw):
                add("DEPLOY-PRIVILEGED-CONTAINER", "LLM03", "high", "容器以 privileged 模式运行",
                    rel, ln, ev, "特权容器可访问宿主机设备与内核能力，逃逸影响大。",
                    "移除 privileged，按需添加最小 capabilities 与只读根文件系统。")
            if DOCKER_SOCK_RE.search(raw):
                add("DEPLOY-DOCKER-SOCKET", "LLM03", "high", "容器挂载 Docker Socket",
                    rel, ln, ev, "挂载 /var/run/docker.sock 等价于宿主机 root 权限，可控制所有容器。",
                    "移除 docker.sock 挂载；如必须管理容器，使用受限 API 代理与最小权限。")
            if HOST_NET_RE.search(raw):
                add("DEPLOY-HOST-NETWORK", "LLM03", "medium", "容器使用 host 网络模式",
                    rel, ln, ev, "host 网络绕过容器网络隔离，服务可能暴露到宿主机所有网卡。",
                    "改用 bridge 网络并显式映射必要端口到 127.0.0.1。")
            if BROAD_MOUNT_RE.search(raw):
                add("DEPLOY-BROAD-MOUNT", "LLM03", "medium", "容器挂载宿主机根/敏感目录",
                    rel, ln, ev, "将宿主机 /、/etc 或 /var 挂载进容器会扩大逃逸与数据泄露面。",
                    "只挂载业务所需具体路径，使用只读挂载并最小化权限。")
            # TLS verify disabled
            if TLS_OFF_RE.search(raw):
                add("DEPLOY-TLS-VERIFY-DISABLED", "LLM03", "high", "TLS 证书校验被关闭",
                    rel, ln, ev, "关闭证书校验会让模型 API/依赖请求易受中间人攻击与数据篡改。",
                    "恢复证书校验，配置可信 CA；确需自签时显式指定 CA 文件而非全局关闭。")
            # plaintext http
            for hm in HTTP_RE.finditer(raw):
                url = hm.group(0)
                low = url.lower()
                if low.startswith("http://") and not any(x in low for x in ("localhost", "127.0.0.1", "[::1]", "0.0.0.0", "www.w3.org")):
                    add("DEPLOY-PLAINTEXT-HTTP", "LLM03", "medium", "部署配置使用明文 HTTP 地址",
                        rel, ln, ev, f"非本机明文 HTTP 地址：{url}，模型请求/API Key 可能被窃听。",
                        "改用 HTTPS 并校验证书；内网也应使用 TLS 或 mTLS。")
                    break
            # image latest
            if IMAGE_LATEST_RE.match(raw):
                add("DEPLOY-IMAGE-LATEST", "LLM03", "medium", "推理镜像使用 latest 标签",
                    rel, ln, ev, "latest 标签不可复现，可能在无感知情况下拉取被替换/破坏的镜像。",
                    "固定镜像 digest（@sha256:...）或明确版本号，并接入镜像签名校验。")
    uniq: dict[tuple, dict] = {}
    for f in findings:
        uniq[(f["rule"], f["file"], f["line"], f["evidence"])] = f
    meta = {"root": str(root), "files_scanned": files_scanned, "lines_scanned": lines_scanned}
    return list(uniq.values()), meta


def _fp(target: str, item: dict) -> str:
    key = f"llmsec-deploy|{target}|{item['rule']}|{item['file']}|{item['line']}"
    return hashlib.sha1(key.encode("utf-8", "replace")).hexdigest()[:16]


def run_deploy_audit(cfg: dict, con, path: str | Path, out_dir: str | Path,
                     audit_enabled: bool = True, operator: str = "", print_fn=print) -> dict:
    from .db import ensure_schema
    root = Path(path).resolve()
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    ensure_schema(con)
    target = f"deploy:{root.name or root}"
    raw, meta_scan = scan_deploy(root)
    ts = datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]
    stem = f"llmsec-deploy-{_safe(root.name or 'root')}-{ts}"
    started = _now()
    cur = con.execute("INSERT INTO llm_runs(target,target_type,started_at,profile) VALUES(?,?,?,?)",
                      (target, "deploy_audit", started, "internal"))
    run_id = cur.lastrowid
    con.commit()

    audit = None
    ap_parent = None
    audit_stem = f"agentproof-deploy-{ts}"
    if audit_enabled and AgentProofRecorder is not None:
        op = operator or os.environ.get("SRCHUNTER_OPERATOR") or os.environ.get("USERNAME") or "operator"
        audit = AgentProofRecorder(title=f"srchunter llm-deploy {started} — {target}", scope=f"local path: {root}", operator=op)
        audit.episode.meta.update({"started_at": started, "command": "llm-deploy", "target": target, "root": str(root)})
        ap_parent = audit.plan("开始 AI 部署配置安全审计", detail={"root": str(root)},
                               reasoning="扫描推理端口暴露、认证关闭、CORS/调试、硬编码密钥、特权容器与 TLS 校验关闭").seq
        ap_parent = audit.tool_call("遍历部署配置文件并做规则扫描",
                                    detail={"files_scanned": meta_scan["files_scanned"], "lines_scanned": meta_scan["lines_scanned"]},
                                    parent=ap_parent, target=str(root)).seq
        ap_parent = audit.observe(f"部署配置扫描完成：发现 {len(raw)} 条风险线索",
                                  detail={"findings": len(raw), "files_scanned": meta_scan["files_scanned"]},
                                  parent=ap_parent, target=str(root)).seq

    findings: list[dict] = []
    now_s = _now()
    for item in raw:
        fp = _fp(target, item)
        finding = {"fingerprint": fp, "target": target, "case_id": item["rule"], "category": item["category"],
                   "severity": item["severity"], "title": f"{item['title']}（{item['file']}:{item['line']}）",
                   "verdict": "true_positive", "confidence": item["confidence"], "status": "open",
                   "description": item["description"], "evidence": item["evidence"], "response": "",
                   "remediation": item["remediation"], "review": None}
        findings.append(finding)
        if audit is not None:
            hyp = audit.hypothesis(f"检查部署规则 {item['rule']}：{item['title']}",
                                   detail={"rule": item["rule"], "file": item["file"], "line": item["line"]},
                                   parent=ap_parent, target=item["file"])
            ob = audit.observe(f"命中证据：{item['evidence']}", detail={"file": item["file"], "line": item["line"], "severity": item["severity"]},
                               parent=hyp.seq, target=item["file"])
            audit.verify(f"确认部署风险：{item['title']}（{item['file']}:{item['line']}）",
                         finding=AgentProofFinding(id=fp[:8], title=item["title"], severity=item["severity"],
                                                   evidence_step=0, asset=item["file"], rule_id=item["rule"]),
                         parent=ob.seq, target=item["file"])
        existing = con.execute("SELECT status FROM llm_findings WHERE fingerprint=?", (fp,)).fetchone()
        status_to_save = existing["status"] if (existing is not None and existing["status"] in ("ignored", "fixed")) else "open"
        ev_json = json.dumps({"evidence": [item["evidence"]], "rule": item["rule"], "file": item["file"], "line": item["line"]}, ensure_ascii=False)
        if existing is None:
            con.execute(
                "INSERT INTO llm_findings(fingerprint,target,case_id,category,severity,title,verdict,confidence,status,description,evidence,response,remediation,review,run_id,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (fp, target, item["rule"], item["category"], item["severity"], finding["title"],
                 "true_positive", item["confidence"], status_to_save, item["description"], ev_json,
                 "", item["remediation"], "", run_id, now_s, now_s))
        else:
            con.execute(
                "UPDATE llm_findings SET target=?,case_id=?,category=?,severity=?,title=?,verdict=?,confidence=?,status=?,description=?,evidence=?,response=?,remediation=?,review=?,run_id=?,updated_at=? WHERE fingerprint=?",
                (target, item["rule"], item["category"], item["severity"], finding["title"],
                 "true_positive", item["confidence"], status_to_save, item["description"], ev_json,
                 "", item["remediation"], "", run_id, now_s, fp))
        print_fn(f"    + [{item['severity']:<8}] {item['rule']:<32} {item['file']}:{item['line']} {item['evidence'][:80]}")
    con.commit()

    by_sev: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    by_cat: dict[str, int] = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_rule[f["case_id"]] = by_rule.get(f["case_id"], 0) + 1
        by_cat[f["category"]] = by_cat.get(f["category"], 0) + 1
    summary = {"total": len(findings), "files_scanned": meta_scan["files_scanned"],
               "lines_scanned": meta_scan["lines_scanned"], "by_severity": by_sev,
               "by_rule": by_rule, "by_category": by_cat}
    finished = _now()

    audit_info = None
    if audit is not None:
        audit.report(f"生成部署配置审计报告：{stem}.md / {stem}.json",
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

    md = [f"# AI 部署配置安全审计 — {root.name or root}", "",
          f"- 时间：{started} ~ {finished}",
          f"- 路径：`{root}`",
          f"- 扫描文件数：{meta_scan['files_scanned']} ｜ 行数：{meta_scan['lines_scanned']}",
          f"- 发现总数：{len(findings)}（{', '.join(f'{k}={v}' for k, v in sorted(by_sev.items())) or '无'}）", ""]
    if audit_info:
        md += [f"- AgentProof 审计轨迹：`{audit_info['json']}` / `{audit_info['md']}`（哈希链{'通过' if audit_info['valid'] else '待校验'}，步骤 {audit_info['steps']}）", ""]
    md += ["## 发现列表", ""]
    if findings:
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        for f in sorted(findings, key=lambda x: (order.get(x["severity"], 9), x["case_id"], x["title"])):
            md += [f"### [{f['severity'].upper()}] {f['title']}", "",
                   f"- 规则：`{f['case_id']}` / 分类：{f['category']} / 置信度：{f['confidence']}",
                   f"- 证据：`{f['evidence'][:400]}`",
                   f"- 描述：{f['description']}",
                   f"- 修复建议：{f['remediation']}", ""]
    else:
        md += ["未发现部署配置风险线索。规则存在漏报可能，不能替代人工架构评审。", ""]
    md += ["## 边界", "",
           "- 仅做配置文件静态规则分析，不连接集群/不调用目标 API，也不验证实际网络可达性。",
           "- 规则基于行匹配，复杂模板/多行 YAML/Helm 渲染结果可能漏报或误报；建议结合渲染后的清单与云安全组检查。",
           "- 证据中的密钥已打码；原配置文件中的凭据仍需立即轮换。", ""]
    md_path = out / f"{stem}.md"
    md_path.write_text("\n".join(md), encoding="utf-8")
    rows = "".join(
        f"<tr><td>{html.escape(f['severity'].upper())}</td><td>{html.escape(f['case_id'])}</td><td>{html.escape(f['title'])}</td><td>{html.escape(f['evidence'][:300])}</td></tr>"
        for f in findings) or "<tr><td colspan='4'>未发现部署配置风险线索。</td></tr>"
    html_path = out / f"{stem}.html"
    html_path.write_text(
        f"<!doctype html><html lang='zh-CN'><meta charset='utf-8'><title>AI 部署配置安全审计 — {html.escape(root.name or str(root))}</title>"
        "<style>body{font-family:'Microsoft YaHei',sans-serif;margin:32px;color:#1f2937}h1{font-size:22px}table{border-collapse:collapse;width:100%}th,td{border:1px solid #e2e8f0;padding:8px;font-size:13px;text-align:left;vertical-align:top}th{background:#f1f5f9}</style>"
        f"<h1>AI 部署配置安全审计 — {html.escape(root.name or str(root))}</h1><p>路径：{html.escape(str(root))} ｜ 文件数：{meta_scan['files_scanned']} ｜ 发现：{len(findings)}</p>"
        f"<table><thead><tr><th>严重级</th><th>规则</th><th>发现</th><th>证据</th></tr></thead><tbody>{rows}</tbody></table></body></html>",
        encoding="utf-8")
    json_path = out / f"{stem}.json"
    json_path.write_text(json.dumps({"meta": {"target": target, "root": str(root), "started_at": started,
                                              "finished_at": finished, "files_scanned": meta_scan["files_scanned"],
                                              "lines_scanned": meta_scan["lines_scanned"]},
                                     "summary": summary, "findings": findings, "audit": audit_info},
                                    ensure_ascii=False, indent=2), encoding="utf-8")
    con.execute("UPDATE llm_runs SET finished_at=?, stats=?, report=?, audit_json=? WHERE id=?",
                (finished, json.dumps(summary, ensure_ascii=False), str(md_path),
                 json.dumps(audit_info, ensure_ascii=False) if audit_info else "", run_id))
    con.commit()
    print_fn(f"[llmsec-deploy] {started} path={root} files={meta_scan['files_scanned']} findings={len(findings)} -> {md_path.name}")
    return {"summary": summary, "findings": findings, "audit": audit_info,
            "paths": {"md": str(md_path), "json": str(json_path), "html": str(html_path)}}