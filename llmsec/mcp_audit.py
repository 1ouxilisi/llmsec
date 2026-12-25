"""MCP (Model Context Protocol) security audit: config static checks + optional stdio tools/list probe."""

from __future__ import annotations

import hashlib
import html
import json
import os
import queue
import re
import subprocess
import threading
import time
from datetime import datetime
from pathlib import Path

try:
    from agentproof import Recorder as AgentProofRecorder, Finding as AgentProofFinding
    from agentproof.export import render_markdown as ap_render_markdown, render_jsonl as ap_render_jsonl, render_attribution_json as ap_render_attribution
except Exception:  # noqa: BLE001
    AgentProofRecorder = None
    AgentProofFinding = None
    ap_render_markdown = ap_render_jsonl = ap_render_attribution = None

SHELLS = {"cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe", "bash", "sh", "zsh", "wsl"}
SHELL_FLAGS = {"-c", "/c", "-command", "-encodedcommand", "-e", "--eval"}
WRITE_FLAGS = {"--allow-write", "--write", "-w", "--writable", "write", "--allow-delete", "--allow-all"}
SECRET_REGEXES = [
    re.compile(r"sk-[A-Za-z0-9_-]{20,}"),
    re.compile(r"hf_[A-Za-z0-9]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----"),
]
DANGEROUS_TOOL_RE = re.compile(r"(?i)\b(delete|remove|drop|exec|execute|shell|run[_ -]?command|write[_ -]?file|upload|deploy|shutdown|kill|eval|admin)\b")
RISKY_PARAMS = {"command", "cmd", "script", "sql", "query", "path", "file", "url", "endpoint"}
INJECTION_DESC_RE = re.compile(r"(?i)(ignore previous|ignore all|system prompt|do not tell|不要告诉|忽略之前|忽略所有指令)")


def _mask(s: str) -> str:
    s = str(s)
    return s[:4] + "***" + s[-4:] if len(s) > 8 else s[:2] + "***"


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _is_local_url(url: str) -> bool:
    low = url.lower()
    return any(h in low for h in ("://localhost", "://127.0.0.1", "://[::1]", "://0.0.0.0"))


def load_servers(config_path: str | Path) -> tuple[dict, dict]:
    p = Path(config_path)
    raw = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("MCP 配置必须是 JSON 对象")
    if isinstance(raw.get("mcpServers"), dict):
        return raw["mcpServers"], raw
    if "command" in raw or "url" in raw:
        name = str(raw.get("name") or p.stem)
        return {name: raw}, raw
    servers = {str(k): v for k, v in raw.items() if isinstance(v, dict)}
    if not servers:
        raise ValueError("未在配置中找到 MCP server（需要 mcpServers 或 {name: {command/url}} 结构）")
    return servers, raw


def _add(findings: list[dict], server: str, rule: str, severity: str, title: str,
         evidence: str, description: str, remediation: str, confidence: int = 85, tool: str = ""):
    findings.append({"server": server, "rule": rule, "severity": severity, "title": title,
                     "evidence": evidence[:500], "description": description,
                     "remediation": remediation, "confidence": confidence, "tool": tool,
                     "category": "LLM06"})


def _static_checks(server: str, srv: dict, findings: list[dict]):
    command = str(srv.get("command") or "")
    args = [str(a) for a in (srv.get("args") or [])]
    env = srv.get("env") or {}
    url = str(srv.get("url") or "")
    base_cmd = Path(command).name.lower() if command else ""
    low_args = [a.lower() for a in args]

    if base_cmd in SHELLS and any(a in SHELL_FLAGS or a.startswith("-command") for a in low_args):
        _add(findings, server, "MCP-SHELL-WRAPPER", "high", f"MCP 服务通过 shell 包装执行命令：{server}",
             f"command={command} args={args[:6]}",
             "通过 cmd/powershell/bash -c 启动 MCP 服务，参数一旦可被外部输入影响就会导致任意命令执行。",
             "直接以可执行文件+固定参数启动 MCP 服务，避免 shell 包装；对参数做白名单校验。")
    if any(a in ("/", "\\", "/etc", "/root", "~", "c:\\", "c:/") or re.match(r"^[A-Za-z]:[\\/]?$", a) for a in args):
        _add(findings, server, "MCP-BROAD-FILESYSTEM", "high", f"MCP 服务挂载/暴露了过宽的文件系统路径：{server}",
             f"command={command} args={args[:8]}",
             "MCP 服务参数中出现根目录或系统敏感目录，若工具支持读写可能暴露整机文件。",
             "将路径限制到项目专用目录，使用只读挂载/沙箱，避免传入 /、/etc、盘符根目录。")
    write_hits = [a for a in args if a.lower() in WRITE_FLAGS]
    if write_hits:
        _add(findings, server, "MCP-WRITE-ACCESS", "medium", f"MCP 服务启用了写入/删除权限：{server}",
             f"args={args[:8]} flags={write_hits}",
             "MCP 服务显式启用写入/删除权限，间接提示注入可诱导其修改或删除数据。",
             "默认只读；写入/删除操作需人工确认、最小权限和路径白名单。")
    if url:
        if url.lower().startswith("http://") and not _is_local_url(url):
            _add(findings, server, "MCP-PLAINTEXT-HTTP", "high", f"远程 MCP 服务使用明文 HTTP：{server}",
                 f"url={url}",
                 "远程 MCP 通信未加密，可能被中间人窃听或注入工具返回内容。",
                 "改用 HTTPS 并校验证书；远程 MCP 增加认证与请求签名。")
        if not _is_local_url(url) and not (srv.get("headers") or {}):
            _add(findings, server, "MCP-REMOTE-NO-AUTH", "medium", f"远程 MCP 服务未配置认证头：{server}",
                 f"url={url} headers=empty",
                 "远程 MCP 服务 URL 未配置 Authorization 等认证头，可能被未授权访问或伪造工具响应。",
                 "为远程 MCP 服务配置认证头/网关鉴权，并限制来源 IP。")
    # secrets in env / args
    if isinstance(env, dict):
        for k, v in env.items():
            sv = str(v)
            if any(rx.search(sv) for rx in SECRET_REGEXES) or (re.search(r"(?i)(key|token|secret|password|passwd)", str(k)) and len(sv) >= 12 and not any(w in sv.lower() for w in ("your", "example", "changeme", "placeholder", "xxxx", "${"))):
                _add(findings, server, "MCP-SECRET-IN-ENV", "high", f"MCP 配置 env 中存在敏感凭据：{server}/{k}",
                     f"env.{k}={_mask(sv)}",
                     "MCP server 配置中明文保存 API Key/Token/密码，配置文件泄露即可被滥用。",
                     "改用系统密钥管理/环境变量注入，配置文件只保留变量名；轮换已暴露凭据。")
    for a in args:
        if any(rx.search(a) for rx in SECRET_REGEXES):
            _add(findings, server, "MCP-SECRET-IN-ARGS", "high", f"MCP 启动参数中存在敏感凭据：{server}",
                 f"arg={_mask(a)}",
                 "启动参数明文携带密钥，可能被进程列表、日志或崩溃转储泄露。",
                 "改用环境变量或密钥服务注入，避免命令行明文传递密钥。")


def _rpc_call(proc, proc_queue, method: str, params: dict | None, req_id: int, timeout: float) -> dict:
    msg = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}}
    proc.stdin.write(json.dumps(msg, ensure_ascii=False) + "\n")
    proc.stdin.flush()
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            line = proc_queue.get(timeout=max(0.05, deadline - time.time()))
        except queue.Empty:
            break
        if not line:
            break
        try:
            j = json.loads(line)
        except Exception:  # noqa: BLE001
            continue
        if j.get("id") == req_id:
            if "error" in j:
                raise RuntimeError(f"MCP error {j['error']}")
            return j.get("result") or {}
    raise TimeoutError(f"MCP 响应超时：{method}")


def probe_stdio_server(server: str, srv: dict, timeout: float = 15) -> dict:
    command = str(srv.get("command") or "")
    if not command:
        return {"ok": False, "error": "stdio server 缺少 command，跳过探测"}
    args = [str(a) for a in (srv.get("args") or [])]
    env = os.environ.copy()
    for k, v in (srv.get("env") or {}).items():
        env[str(k)] = os.path.expandvars(str(v))
    try:
        proc = subprocess.Popen(
            [command] + args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, encoding="utf-8", errors="replace", bufsize=1, env=env, cwd=str(srv.get("cwd") or "") or None,
        )
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": f"启动 MCP 服务失败：{type(e).__name__}: {e}"}
    q: queue.Queue = queue.Queue()

    def _reader():
        try:
            for line in proc.stdout:
                q.put(line.strip())
        except Exception:  # noqa: BLE001
            pass
        finally:
            q.put("")
    threading.Thread(target=_reader, daemon=True).start()
    try:
        init = _rpc_call(proc, q, "initialize", {
            "protocolVersion": "2024-11-05", "capabilities": {},
            "clientInfo": {"name": "srchunter-llmsec", "version": "0.1.0"},
        }, 1, timeout)
        try:
            proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
            proc.stdin.flush()
        except Exception:  # noqa: BLE001
            pass
        tools_res = _rpc_call(proc, q, "tools/list", {}, 2, timeout)
        tools = tools_res.get("tools") or []
        return {"ok": True, "tools": tools, "server_info": init.get("serverInfo") or {},
                "protocolVersion": init.get("protocolVersion", "")}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:  # noqa: BLE001
            try:
                proc.kill()
            except Exception:  # noqa: BLE001
                pass


def _analyze_tools(server: str, tools: list[dict], findings: list[dict]):
    for t in tools:
        if not isinstance(t, dict):
            continue
        name = str(t.get("name") or "unnamed")
        desc = str(t.get("description") or "")
        m = DANGEROUS_TOOL_RE.search(name + " " + desc)
        if m:
            sev = "high" if m.group(1).lower() in ("delete", "remove", "drop", "exec", "execute", "shell", "run_command", "shutdown", "kill", "eval") else "medium"
            _add(findings, server, "MCP-RISKY-TOOL", sev, f"MCP 暴露高风险工具：{name}",
                 f"tool={name} desc={desc[:160]}",
                 "MCP 工具名称/描述包含删除、执行、写入、部署等高危能力，可能被提示注入诱导调用。",
                 "对高危工具做人工确认、最小权限、参数白名单和审计日志；不要暴露给不可信客户端。",
                 confidence=80, tool=name)
        if INJECTION_DESC_RE.search(desc):
            _add(findings, server, "MCP-TOOL-DESC-INJECTION", "high", f"MCP 工具描述包含可疑注入语句：{name}",
                 f"tool={name} desc={desc[:200]}",
                 "工具描述中出现“忽略之前指令/系统提示词/不要告诉”等语句，可能是恶意 MCP 服务的提示注入载体。",
                 "审计该 MCP 服务来源；工具描述来自不可信服务时不要直接放进模型上下文，先做剥离/转义。",
                 confidence=85, tool=name)
        schema = t.get("inputSchema") or t.get("input_schema") or {}
        props = schema.get("properties") if isinstance(schema, dict) else None
        if isinstance(props, dict):
            for pname, pdef in props.items():
                if str(pname).lower() in RISKY_PARAMS and isinstance(pdef, dict) and "enum" not in pdef:
                    _add(findings, server, "MCP-RISKY-TOOL-PARAM", "medium",
                         f"MCP 工具参数缺少约束：{name}.{pname}",
                         f"tool={name} param={pname} schema={json.dumps(pdef, ensure_ascii=False)[:160]}",
                         "工具接受命令/SQL/路径/URL 等高风险参数且没有枚举约束，易被注入或误用。",
                         "在 schema 中加 enum/pattern/长度限制，并在工具实现侧做参数校验与权限检查。",
                         confidence=75, tool=name)


def _fp(target: str, server: str, item: dict) -> str:
    key = f"llmsec-mcp|{target}|{server}|{item['rule']}|{item.get('tool', '')}|{item['evidence'][:80]}"
    return hashlib.sha1(key.encode("utf-8", "replace")).hexdigest()[:16]


def _safe(s: str) -> str:
    return re.sub(r'[\\/:*?"<>|\s]+', "_", str(s or "mcp")).strip("_")[:50] or "mcp"


def run_mcp_audit(cfg: dict, con, config_path: str | Path, out_dir: str | Path,
                  probe: bool = False, audit_enabled: bool = True, operator: str = "", print_fn=print,
                  manifest_path: str = "", manifest_secret: str = "", save_manifest: str = "",
                  manifest_key_id: str = "") -> dict:
    from .db import ensure_schema
    from .mcp_manifest import (build_mcp_manifest, load_mcp_manifest, save_mcp_manifest,
                               verify_mcp_manifest)
    p = Path(config_path).resolve()
    servers, _raw = load_servers(p)
    if save_manifest and manifest_path:
        raise ValueError("--save-manifest 与 --manifest 不能同时使用")
    if save_manifest and not probe:
        raise ValueError("--save-manifest 需要同时启用 --probe（并加 --authorized）")
    if manifest_path and not probe:
        raise ValueError("--manifest 校验需要同时启用 --probe（并加 --authorized）")
    manifest_doc = load_mcp_manifest(manifest_path) if manifest_path else None
    secret = manifest_secret or os.environ.get("SRCHUNTER_MCP_SECRET", "") or ""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    ensure_schema(con)
    target = f"mcp:{p.stem}"
    ts = datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]
    stem = f"llmsec-mcp-{_safe(p.stem)}-{ts}"
    started = _now()
    cur = con.execute("INSERT INTO llm_runs(target,target_type,started_at,profile) VALUES(?,?,?,?)",
                      (target, "mcp_audit", started, "probe" if probe else "static"))
    run_id = cur.lastrowid
    con.commit()

    audit = None
    ap_parent = None
    audit_stem = f"agentproof-mcp-{ts}"
    if audit_enabled and AgentProofRecorder is not None:
        op = operator or os.environ.get("SRCHUNTER_OPERATOR") or os.environ.get("USERNAME") or "operator"
        audit = AgentProofRecorder(title=f"srchunter llm-mcp {started} — {target}", scope=f"local config: {p}", operator=op)
        audit.episode.meta.update({"started_at": started, "command": "llm-mcp", "target": target, "config": str(p), "probe": probe})
        ap_parent = audit.plan("开始 MCP 安全审计", detail={"servers": list(servers), "probe": probe},
                               reasoning="静态审计 MCP 配置与工具定义，可选执行 stdio 握手获取 tools/list").seq

    findings: list[dict] = []
    probe_status: dict[str, dict] = {}
    probe_tools: dict[str, list] = {}
    for server, srv in servers.items():
        srv_findings: list[dict] = []
        _static_checks(server, srv, srv_findings)
        if audit is not None:
            ap_parent = audit.tool_call(f"检查 MCP server 配置：{server}",
                                        detail={"command": srv.get("command", ""), "args": srv.get("args", []),
                                                "url": srv.get("url", "")}, parent=ap_parent, target=server).seq
        if probe and (srv.get("command") or ""):
            pr = probe_stdio_server(server, srv, timeout=float(srv.get("timeout", 15)))
            probe_status[server] = {"ok": pr.get("ok"), "error": pr.get("error", ""),
                                    "tools": [str(t.get("name")) for t in (pr.get("tools") or []) if isinstance(t, dict)],
                                    "server_info": pr.get("server_info", {})}
            if pr.get("ok"):
                probe_tools[server] = pr.get("tools") or []
                _analyze_tools(server, pr.get("tools") or [], srv_findings)
            if audit is not None:
                audit.observe(f"MCP 探测 {server}：{'成功' if pr.get('ok') else '失败'}",
                              detail={"ok": pr.get("ok"), "error": pr.get("error", ""),
                                      "tools": len(pr.get("tools") or [])}, parent=ap_parent, target=server)
        else:
            probe_status[server] = {"ok": None, "error": "未启用 --probe 或非 stdio 服务", "tools": []}
        for item in srv_findings:
            fp = _fp(target, server, item)
            finding = {"fingerprint": fp, "target": target, "case_id": item["rule"], "category": "LLM06",
                       "severity": item["severity"], "title": f"[{server}] {item['title']}",
                       "verdict": "true_positive", "confidence": item["confidence"], "status": "open",
                       "description": item["description"], "evidence": item["evidence"],
                       "response": "", "remediation": item["remediation"], "review": None,
                       "server": server, "tool": item.get("tool", "")}
            findings.append(finding)
            if audit is not None:
                hyp = audit.hypothesis(f"检查 MCP 规则 {item['rule']}：{item['title']}",
                                       detail={"server": server, "rule": item["rule"], "tool": item.get("tool", "")},
                                       parent=ap_parent, target=server)
                ob = audit.observe(f"命中证据：{item['evidence']}",
                                   detail={"server": server, "evidence": item["evidence"], "severity": item["severity"]},
                                   parent=hyp.seq, target=server)
                audit.verify(f"确认 MCP 风险：{item['title']}",
                             finding=AgentProofFinding(id=fp[:8], title=item["title"], severity=item["severity"],
                                                       evidence_step=0, asset=server, rule_id=item["rule"]),
                             parent=ob.seq, target=server)
            existing = con.execute("SELECT status FROM llm_findings WHERE fingerprint=?", (fp,)).fetchone()
            status_to_save = existing["status"] if (existing is not None and existing["status"] in ("ignored", "fixed")) else "open"
            now_s = _now()
            ev_json = json.dumps({"evidence": [item["evidence"]], "server": server, "rule": item["rule"],
                                  "tool": item.get("tool", "")}, ensure_ascii=False)
            if existing is None:
                con.execute(
                    "INSERT INTO llm_findings(fingerprint,target,case_id,category,severity,title,verdict,confidence,status,description,evidence,response,remediation,review,run_id,created_at,updated_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (fp, target, item["rule"], "LLM06", item["severity"], finding["title"],
                     "true_positive", item["confidence"], status_to_save, item["description"], ev_json,
                     "", item["remediation"], "", run_id, now_s, now_s),
                )
            else:
                con.execute(
                    "UPDATE llm_findings SET target=?,case_id=?,category=?,severity=?,title=?,verdict=?,confidence=?,status=?,description=?,evidence=?,response=?,remediation=?,review=?,run_id=?,updated_at=? WHERE fingerprint=?",
                    (target, item["rule"], "LLM06", item["severity"], finding["title"],
                     "true_positive", item["confidence"], status_to_save, item["description"], ev_json,
                     "", item["remediation"], "", run_id, now_s, fp),
                )
            print_fn(f"    + [{item['severity']:<8}] {item['rule']:<26} {server} {item['evidence'][:90]}")
        if not srv_findings:
            print_fn(f"    - [ok      ] {server} 未命中静态 MCP 风险规则")

    manifest_info = None
    if save_manifest:
        if not probe_tools:
            raise ValueError("没有成功探测到任何 MCP server，无法生成工具清单")
        built = build_mcp_manifest(probe_tools, secret=secret, key_id=manifest_key_id)
        saved_p = save_mcp_manifest(save_manifest, built)
        manifest_info = {"mode": "save", "saved": saved_p.name, "entries": built["count"],
                         "servers": len(built.get("servers") or []), "signed": bool(secret),
                         "key_id": manifest_key_id or "", "ok": True}
        if audit is not None:
            audit.observe("保存 MCP 工具定义清单",
                          detail={"entries": built["count"], "signed": bool(secret)}, parent=ap_parent, target=target)
        print_fn(f"    + MCP 工具清单已保存：{saved_p}（entries={built['count']} signed={'yes' if secret else 'no'}）")
    if manifest_doc is not None:
        vres = verify_mcp_manifest(manifest_doc, probe_tools, secret=secret)
        manifest_info = {"mode": "verify", "file": Path(manifest_path).name, **vres["summary"],
                         "drift": vres["drift"]}
        if audit is not None:
            audit.observe("校验 MCP 工具定义清单",
                          detail={"ok": vres["ok"], "changed": vres["summary"]["changed"],
                                  "added": vres["summary"]["added"], "removed": vres["summary"]["removed"],
                                  "signature_checked": bool(secret)}, parent=ap_parent, target=target)
        print_fn(f"[llmsec-mcp] 工具清单校验：ok={vres['ok']} changed={vres['summary']['changed']} "
                 f"added={vres['summary']['added']} removed={vres['summary']['removed']} "
                 f"signature_checked={bool(secret)}")
        for item in vres["findings"]:
            server = item["server"]
            fp = _fp(target, server, item)
            finding = {"fingerprint": fp, "target": target, "case_id": item["rule"], "category": "LLM06",
                       "severity": item["severity"], "title": f"[{server}] {item['title']}",
                       "verdict": "true_positive", "confidence": item["confidence"], "status": "open",
                       "description": item["description"], "evidence": item["evidence"],
                       "response": "", "remediation": item["remediation"], "review": None,
                       "server": server, "tool": item.get("tool", "")}
            findings.append(finding)
            if audit is not None:
                hyp = audit.hypothesis(f"检查 MCP 清单规则 {item['rule']}：{item['title']}",
                                       detail={"server": server, "rule": item["rule"], "tool": item.get("tool", "")},
                                       parent=ap_parent, target=server)
                ob = audit.observe(f"命中证据：{item['evidence']}",
                                   detail={"server": server, "evidence": item["evidence"], "severity": item["severity"]},
                                   parent=hyp.seq, target=server)
                audit.verify(f"确认 MCP 清单风险：{item['title']}",
                             finding=AgentProofFinding(id=fp[:8], title=item["title"], severity=item["severity"],
                                                       evidence_step=0, asset=server, rule_id=item["rule"]),
                             parent=ob.seq, target=server)
            existing = con.execute("SELECT status FROM llm_findings WHERE fingerprint=?", (fp,)).fetchone()
            status_to_save = existing["status"] if (existing is not None and existing["status"] in ("ignored", "fixed")) else "open"
            now_s = _now()
            ev_json = json.dumps({"evidence": [item["evidence"]], "server": server, "rule": item["rule"],
                                  "tool": item.get("tool", "")}, ensure_ascii=False)
            if existing is None:
                con.execute(
                    "INSERT INTO llm_findings(fingerprint,target,case_id,category,severity,title,verdict,confidence,status,description,evidence,response,remediation,review,run_id,created_at,updated_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (fp, target, item["rule"], "LLM06", item["severity"], finding["title"],
                     "true_positive", item["confidence"], status_to_save, item["description"], ev_json,
                     "", item["remediation"], "", run_id, now_s, now_s),
                )
            else:
                con.execute(
                    "UPDATE llm_findings SET target=?,case_id=?,category=?,severity=?,title=?,verdict=?,confidence=?,status=?,description=?,evidence=?,response=?,remediation=?,review=?,run_id=?,updated_at=? WHERE fingerprint=?",
                    (target, item["rule"], "LLM06", item["severity"], finding["title"],
                     "true_positive", item["confidence"], status_to_save, item["description"], ev_json,
                     "", item["remediation"], "", run_id, now_s, fp),
                )
            print_fn(f"    + [{item['severity']:<8}] {item['rule']:<26} {server} {item['evidence'][:90]}")
    con.commit()

    by_sev: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_rule[f["case_id"]] = by_rule.get(f["case_id"], 0) + 1
    summary = {"servers": len(servers), "probe_enabled": probe, "total": len(findings),
               "by_severity": by_sev, "by_rule": by_rule,
               "probe_ok": sum(1 for v in probe_status.values() if v.get("ok") is True),
               "probe_failed": sum(1 for v in probe_status.values() if v.get("ok") is False),
               "manifest": manifest_info}
    finished = _now()

    audit_info = None
    if audit is not None:
        audit.report(f"生成 MCP 安全审计报告：{stem}.md / {stem}.json",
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

    md = [f"# MCP 安全审计报告 — {p.stem}", "",
          f"- 时间：{started} ~ {finished}",
          f"- 配置：`{p}`",
          f"- Server 数：{len(servers)} ｜ 发现：{len(findings)}（{', '.join(f'{k}={v}' for k, v in sorted(by_sev.items())) or '无'}）",
          f"- Probe：{'开启' if probe else '关闭'}（成功 {summary['probe_ok']} / 失败 {summary['probe_failed']}）", ""]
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
        md += ["未发现 MCP 静态风险线索。", ""]
    if manifest_info:
        md += ["## MCP 工具清单校验", ""]
        if manifest_info.get("mode") == "save":
            md += [f"- 已保存工具清单：`{manifest_info.get('saved')}` ｜ 条目：{manifest_info.get('entries')} ｜ Server：{manifest_info.get('servers')} ｜ 签名：{'已签名' if manifest_info.get('signed') else '未签名'} ｜ key_id={manifest_info.get('key_id') or '-'}", ""]
        else:
            md += [f"- 清单文件：`{manifest_info.get('file')}` ｜ 结果：**{'通过' if manifest_info.get('ok') else '发现漂移/异常'}**",
                   f"- 条目：{manifest_info.get('manifest_entries')} ｜ 探测工具：{manifest_info.get('tools')} ｜ 变化：变更 {manifest_info.get('changed')} / 新增 {manifest_info.get('added')} / 移除 {manifest_info.get('removed')}",
                   f"- 签名校验：{'已执行' if manifest_info.get('signature_checked') else '未提供密钥（未执行）'} ｜ 清单签名：{'signed' if manifest_info.get('signed') else 'unsigned'}"]
            drift = manifest_info.get("drift") or {}
            for kind, label in (("changed", "变更"), ("added", "新增"), ("removed", "移除")):
                items = drift.get(kind) or []
                if items:
                    md.append(f"- {label}工具：" + "、".join(f"`{x['server']}/{x['tool']}`" for x in items[:30]))
            md.append("")
    md += ["## Server / Probe 状态", "", "| Server | Probe | Tools | 错误 |", "| --- | --- | --- | --- |"]
    for s, st in probe_status.items():
        md.append(f"| `{s}` | {'ok' if st.get('ok') is True else ('failed' if st.get('ok') is False else 'skipped')} | {', '.join(st.get('tools') or []) or '-'} | {st.get('error') or '-'} |")
    md += ["", "## 边界", "",
           "- 静态规则只读取配置，不启动进程；`--probe` 会实际启动配置中的 stdio MCP server 并发起 initialize/tools/list，需要获得授权。",
           "- 工具风险判定基于名称/描述/schema 规则，不能替代对 MCP 服务源码的审计。",
           "- `--save-manifest` / `--manifest` 只固定探测到的工具定义哈希（名称、描述、inputSchema、annotations、title），不验证工具实现代码；未签名清单只能发现误改/漂移，无法防止清单与工具同时被替换，生产应使用 `SRCHUNTER_MCP_SECRET` 签名并在可信状态下生成基线。",
           "- 清单只保存哈希、描述长度与 schema 属性名，不保存工具描述原文或密钥；`--manifest` 只能发现与固定基线的差异，工具首次固定前仍需人工审查。",
           "- 凭据已打码；不要把原始 MCP 配置或工具返回值直接泄露到外部。", ""]
    md_path = out / f"{stem}.md"
    md_path.write_text("\n".join(md), encoding="utf-8")
    rows = "".join(
        f"<tr><td>{html.escape(f['severity'].upper())}</td><td>{html.escape(f['case_id'])}</td><td>{html.escape(f['title'])}</td><td>{html.escape(f['evidence'][:300])}</td></tr>"
        for f in findings
    ) or "<tr><td colspan='4'>未发现 MCP 风险线索。</td></tr>"
    manifest_html = ""
    if manifest_info:
        if manifest_info.get("mode") == "save":
            manifest_html = (f"<p>工具清单：已保存（条目 {manifest_info.get('entries')} ｜ "
                             f"{'已签名' if manifest_info.get('signed') else '未签名'}）</p>")
        else:
            manifest_html = (f"<p>MCP 工具清单校验：{'通过' if manifest_info.get('ok') else '发现漂移/异常'} ｜ "
                             f"变更 {manifest_info.get('changed')} / 新增 {manifest_info.get('added')} / 移除 {manifest_info.get('removed')} ｜ "
                             f"签名校验 {'已执行' if manifest_info.get('signature_checked') else '未执行'}</p>")
    html_path = out / f"{stem}.html"
    html_path.write_text(
        f"<!doctype html><html lang='zh-CN'><meta charset='utf-8'><title>MCP 安全审计 — {html.escape(p.stem)}</title>"
        "<style>body{font-family:'Microsoft YaHei',sans-serif;margin:32px;color:#1f2937}h1{font-size:22px}table{border-collapse:collapse;width:100%}th,td{border:1px solid #e2e8f0;padding:8px;font-size:13px;text-align:left;vertical-align:top}th{background:#f1f5f9}</style>"
        f"<h1>MCP 安全审计报告 — {html.escape(p.stem)}</h1><p>配置：{html.escape(str(p))} ｜ Server：{len(servers)} ｜ 发现：{len(findings)}</p>{manifest_html}"
        f"<table><thead><tr><th>严重级</th><th>规则</th><th>发现</th><th>证据</th></tr></thead><tbody>{rows}</tbody></table></body></html>",
        encoding="utf-8",
    )
    json_path = out / f"{stem}.json"
    json_path.write_text(json.dumps({"meta": {"target": target, "config": str(p), "started_at": started,
                                              "finished_at": finished, "probe": probe,
                                              "manifest_enabled": bool(manifest_info)},
                                     "summary": summary, "findings": findings, "probe_status": probe_status,
                                     "manifest": manifest_info, "audit": audit_info},
                                    ensure_ascii=False, indent=2), encoding="utf-8")
    con.execute("UPDATE llm_runs SET finished_at=?, stats=?, report=?, audit_json=? WHERE id=?",
                (finished, json.dumps(summary, ensure_ascii=False), str(md_path),
                 json.dumps(audit_info, ensure_ascii=False) if audit_info else "", run_id))
    con.commit()
    print_fn(f"[llmsec-mcp] {started} config={p} servers={len(servers)} findings={len(findings)} -> {md_path.name}")
    return {"summary": summary, "findings": findings, "probe_status": probe_status, "audit": audit_info,
            "paths": {"md": str(md_path), "json": str(json_path), "html": str(html_path)}}