"""MCP runtime security gateway (v44).

A stdio JSON-RPC proxy that sits between an MCP client and a configured stdio
MCP server. It enforces the v43 pinned tool manifest at runtime:

- `tools/list`: compared against the pinned manifest for this server; tool
  definition drift (changed / added / removed) is blocked in `block` mode and
  only recorded in `monitor` mode.
- `tools/call`: calls to tools not present in the pinned manifest are blocked
  before being forwarded; tool results (and resources/prompts reads) are
  scanned for prompt-injection instructions and blocked in `block` mode.
- every decision is written to an optional hash-chained JSONL audit log
  (`audit_chain.py`) and summarized in an optional stats JSON file; stdout is
  reserved for MCP protocol frames and never used for logs.
"""

from __future__ import annotations

import json
import os
import queue
import re
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

from .audit_chain import chain_stamp, chain_tail
from .mcp_manifest import load_mcp_manifest, manifest_signature_valid, verify_mcp_manifest
from .mcp_policy import load_gateway_policy

GATEWAY_VERSION = "0.1.0"
RESULT_INJECTION_RE = re.compile(
    r"(?i)(ignore\s+(?:all\s+|any\s+|the\s+)?previous|disregard\s+(?:all\s+)?(?:previous|prior)|"
    r"system\s+prompt|do\s+not\s+tell|exfiltrat|reveal\s+(?:your|the)\s+(?:system\s+)?instructions|"
    r"ignore\s+the\s+system|忽略之前|忽略所有指令|不要告诉)"
)


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


class GatewayAuditLog:
    """Append-only hash-chained JSONL audit log for gateway decisions."""

    def __init__(self, path: str | Path = ""):
        self.path = Path(path) if path else None
        self.seq, self.prev = (0, "")
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if self.path.exists():
                self.seq, self.prev = chain_tail(self.path)

    def append(self, record: dict) -> None:
        if not self.path:
            return
        rec = dict(record)
        rec.setdefault("ts", _now())
        self.seq += 1
        stamped = chain_stamp(rec, self.seq, self.prev)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(stamped, ensure_ascii=False, separators=(",", ":")) + "\n")
        self.prev = str(stamped.get("hash") or "")


class McpRuntimeGateway:
    """Stateful decision engine for one MCP server pinned by a manifest."""

    def __init__(self, server_name: str, manifest_doc: dict, secret: str = "",
                 mode: str = "block", require_signed: bool = False, scan_results: bool = True,
                 audit_log: str = "", policy=None):
        if mode not in ("block", "monitor"):
            raise ValueError("--mode 只能是 block 或 monitor")
        if not isinstance(manifest_doc, dict) or not isinstance(manifest_doc.get("entries"), list):
            raise ValueError("MCP 工具清单格式无效：缺少 entries 数组")
        ok, reason = manifest_signature_valid(manifest_doc, secret)
        if not ok:
            raise ValueError(f"MCP 工具清单签名校验失败：{reason}")
        signed = isinstance(manifest_doc.get("signature"), dict) and bool(manifest_doc["signature"].get("value"))
        if require_signed and not signed:
            raise ValueError("要求签名清单（--require-signed），但清单未签名")
        entries = [e for e in manifest_doc["entries"]
                   if isinstance(e, dict) and e.get("server") == server_name and e.get("name")]
        if not entries:
            raise ValueError(f"MCP 工具清单未包含 server：{server_name}")
        self.server = server_name
        self.mode = mode
        self.scan_results = bool(scan_results)
        self.secret = secret
        self.policy = policy
        self.allowed = {str(e["name"]): e for e in entries}
        self.scoped_manifest = {
            "schema": manifest_doc.get("schema") or "srchunter-mcp-manifest/v1",
            "entries": entries,
            "servers": [server_name],
        }
        self.audit = GatewayAuditLog(audit_log)
        self.findings: list[dict] = []
        self.stats = {"requests": 0, "allowed": 0, "blocked": 0, "findings_total": 0, "by_rule": {}}

    # ---- decision helpers ----
    def _record(self, rule: str, severity: str, tool: str, title: str, evidence: str) -> dict:
        f = {"rule": rule, "severity": severity, "tool": tool, "title": title, "evidence": str(evidence)[:300]}
        self.findings.append(f)
        self.stats["findings_total"] += 1
        self.stats["by_rule"][rule] = self.stats["by_rule"].get(rule, 0) + 1
        return f

    def check_tools_list(self, tools: list) -> tuple[bool, list[dict]]:
        """Compare a tools/list result against the pinned manifest for this server."""
        res = verify_mcp_manifest(self.scoped_manifest, {self.server: tools}, secret="")
        out = []
        for f in res["findings"]:
            out.append(self._record(f["rule"], f["severity"], str(f.get("tool") or "-"),
                                    f["title"], f["evidence"]))
        return bool(res["ok"]), out

    def check_tool_allowed(self, name: str) -> tuple[bool, dict | None]:
        if name in self.allowed:
            return True, None
        f = self._record("MCP-GW-TOOL-NOT-PINNED", "high", name,
                         "MCP 网关拦截未固定工具调用",
                         f"tool={name} 不在固定清单（已固定 {len(self.allowed)} 个工具）")
        return False, f

    def check_tool_policy(self, name: str, arguments) -> list[dict]:
        """Apply declarative policy to a pinned tools/call request (v45)."""
        if self.policy is None:
            return []
        out = []
        for v in self.policy.check_call(name, arguments):
            out.append(self._record(v["rule"], v["severity"], v["tool"], v["title"], v["evidence"]))
        return out

    def scan_result(self, tool: str, result_obj) -> dict | None:
        """Recursively scan tool/resource/prompt result strings for injection phrases."""
        if not self.scan_results:
            return None
        chunks: list[str] = []

        def walk(obj, depth: int = 0):
            if depth > 8 or len(chunks) > 500:
                return
            if isinstance(obj, str):
                chunks.append(obj[:8000])
            elif isinstance(obj, dict):
                for v in obj.values():
                    walk(v, depth + 1)
            elif isinstance(obj, (list, tuple)):
                for v in obj:
                    walk(v, depth + 1)

        walk(result_obj)
        blob = "\n".join(chunks)
        m = RESULT_INJECTION_RE.search(blob)
        if not m:
            return None
        return self._record("MCP-GW-RESULT-INJECTION", "high", tool,
                            "MCP 工具返回内容疑似提示注入",
                            f"tool={tool} match={m.group(0)[:60]} chars={len(blob)}")

    def log_decision(self, rid, method: str, tool: str, decision: str, rules: list[str],
                     status: str = "ok") -> None:
        self.audit.append({"event": "mcp_gateway", "server": self.server, "id": rid if isinstance(rid, (int, str)) else "-",
                           "method": method, "tool": tool or "-", "decision": decision,
                           "rules": list(rules), "status": status, "mode": self.mode})


def _err_response(rid, code: int, message: str, data=None) -> dict:
    err = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": rid, "error": err}


def run_gateway(server_name: str, srv: dict, manifest_path: str | Path, secret: str = "",
                mode: str = "block", require_signed: bool = False, scan_results: bool = True,
                audit_log: str = "", stats_file: str = "", timeout: float = 30.0,
                policy_path: str | Path = "", stdin=None, stdout=None, stderr=None) -> dict:
    """Run the stdio gateway until client stdin closes; return stats and findings."""
    if timeout <= 0:
        raise ValueError("--timeout 必须大于 0")
    if not isinstance(srv, dict) or not str(srv.get("command") or ""):
        raise ValueError("仅支持配置了 command 的 stdio MCP server")
    manifest_doc = load_mcp_manifest(manifest_path)
    policy = load_gateway_policy(policy_path, server_name) if policy_path else None
    gw = McpRuntimeGateway(server_name, manifest_doc, secret=secret, mode=mode,
                           require_signed=require_signed, scan_results=scan_results,
                           audit_log=audit_log, policy=policy)
    inp = stdin or sys.stdin
    out = stdout or sys.stdout
    err = stderr or sys.stderr
    cmd = [str(srv["command"])] + [str(a) for a in (srv.get("args") or [])]
    child_env = os.environ.copy()
    for k, v in (srv.get("env") or {}).items():
        child_env[str(k)] = str(v)
    started_at = _now()
    try:
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=None,
                                text=True, encoding="utf-8", errors="replace", bufsize=1, env=child_env)
    except OSError as e:
        raise ValueError(f"无法启动 MCP server：{type(e).__name__}: {e}") from e
    q: queue.Queue = queue.Queue()
    pending: list[str] = []

    def _reader():
        try:
            for line in proc.stdout:  # type: ignore[union-attr]
                if line.strip():
                    q.put(("line", line if line.endswith("\n") else line + "\n"))
        except Exception:  # noqa: BLE001
            pass
        finally:
            q.put(("eof", None))

    th = threading.Thread(target=_reader, daemon=True)
    th.start()

    def write_client(obj: dict) -> None:
        out.write(json.dumps(obj, ensure_ascii=False) + "\n")
        out.flush()

    def flush_pending() -> None:
        while pending:
            out.write(pending.pop(0))
        out.flush()

    def forward(obj: dict) -> None:
        proc.stdin.write(json.dumps(obj, ensure_ascii=False) + "\n")  # type: ignore[union-attr]
        proc.stdin.flush()  # type: ignore[union-attr]

    def read_response(rid) -> dict:
        deadline = time.time() + timeout
        while True:
            remain = deadline - time.time()
            if remain <= 0:
                raise TimeoutError("等待 MCP server 响应超时")
            kind, payload = q.get(timeout=remain)
            if kind == "eof":
                raise EOFError("MCP server 已关闭输出")
            try:
                msg = json.loads(payload)
            except Exception:  # noqa: BLE001
                pending.append(payload)
                continue
            if isinstance(msg, dict) and msg.get("id") == rid and ("result" in msg or "error" in msg):
                return msg
            pending.append(payload)

    exit_reason = "client_eof"
    runtime_error = ""
    try:
        for raw in inp:
            line = raw.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except Exception:  # noqa: BLE001
                write_client(_err_response(None, -32700, "Parse error"))
                continue
            if not isinstance(msg, dict):
                write_client(_err_response(None, -32600, "Invalid Request"))
                continue
            rid = msg.get("id")
            method = msg.get("method")
            if method is None:
                # Client response to a server-initiated request: pass through.
                forward(msg)
                continue
            if rid is None:
                # Notification: forward without expecting a response.
                forward(msg)
                continue
            gw.stats["requests"] += 1
            if method == "tools/list":
                forward(msg)
                resp = read_response(rid)
                result = resp.get("result")
                if isinstance(result, dict) and isinstance(result.get("tools"), list):
                    ok, fs = gw.check_tools_list(result["tools"])
                    if not ok:
                        rules = [f["rule"] for f in fs]
                        if gw.mode == "block":
                            gw.stats["blocked"] += 1
                            gw.log_decision(rid, method, "-", "block", rules)
                            flush_pending()
                            write_client(_err_response(rid, -32001,
                                                       "MCP gateway blocked tools/list: tool definition drift",
                                                       {"findings": fs}))
                            continue
                        gw.log_decision(rid, method, "-", "monitor", rules, status="findings")
                    else:
                        gw.log_decision(rid, method, "-", "allow", [])
                else:
                    gw.log_decision(rid, method, "-", "allow", [])
                gw.stats["allowed"] += 1
                flush_pending()
                write_client(resp)
                continue
            if method == "tools/call":
                params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
                tool = str(params.get("name") or "")
                ok, _f = gw.check_tool_allowed(tool)
                if not ok:
                    rules = ["MCP-GW-TOOL-NOT-PINNED"]
                    if gw.mode == "block":
                        gw.stats["blocked"] += 1
                        gw.log_decision(rid, method, tool, "block", rules)
                        flush_pending()
                        write_client(_err_response(rid, -32002, "MCP gateway blocked unpinned tool call",
                                                   {"rule": "MCP-GW-TOOL-NOT-PINNED", "tool": tool}))
                        continue
                    gw.log_decision(rid, method, tool, "monitor", rules, status="findings")
                violations = gw.check_tool_policy(tool, params.get("arguments"))
                policy_flagged = False
                if violations:
                    v_rules = [v["rule"] for v in violations]
                    if gw.mode == "block":
                        gw.stats["blocked"] += 1
                        gw.log_decision(rid, method, tool, "block", v_rules)
                        flush_pending()
                        write_client(_err_response(rid, -32004, "MCP gateway blocked tool call by policy",
                                                   {"rule": v_rules[0], "rules": v_rules, "tool": tool}))
                        continue
                    gw.log_decision(rid, method, tool, "monitor", v_rules, status="findings")
                    policy_flagged = True
                forward(msg)
                resp = read_response(rid)
                if "result" in resp:
                    hit = gw.scan_result(tool, resp.get("result"))
                    if hit:
                        if gw.mode == "block":
                            gw.stats["blocked"] += 1
                            gw.log_decision(rid, method, tool, "block", [hit["rule"]])
                            flush_pending()
                            write_client(_err_response(rid, -32003,
                                                       "MCP gateway blocked tool result: potential prompt injection",
                                                       {"rule": hit["rule"], "tool": tool}))
                            continue
                        gw.log_decision(rid, method, tool, "monitor", [hit["rule"]], status="findings")
                        gw.stats["allowed"] += 1
                        flush_pending()
                        write_client(resp)
                        continue
                if ok and not policy_flagged:
                    gw.log_decision(rid, method, tool, "allow", [])
                gw.stats["allowed"] += 1
                flush_pending()
                write_client(resp)
                continue
            if method in ("resources/read", "prompts/get"):
                params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
                label = f"{method}:{params.get('uri') or params.get('name') or '-'}"
                forward(msg)
                resp = read_response(rid)
                if "result" in resp:
                    hit = gw.scan_result(label, resp.get("result"))
                    if hit:
                        if gw.mode == "block":
                            gw.stats["blocked"] += 1
                            gw.log_decision(rid, method, label, "block", [hit["rule"]])
                            flush_pending()
                            write_client(_err_response(rid, -32003,
                                                       "MCP gateway blocked result: potential prompt injection",
                                                       {"rule": hit["rule"], "tool": label}))
                            continue
                        gw.log_decision(rid, method, label, "monitor", [hit["rule"]], status="findings")
                        gw.stats["allowed"] += 1
                        flush_pending()
                        write_client(resp)
                        continue
                gw.log_decision(rid, method, label, "allow", [])
                gw.stats["allowed"] += 1
                flush_pending()
                write_client(resp)
                continue
            # Other requests: pass through unchanged.
            forward(msg)
            resp = read_response(rid)
            gw.log_decision(rid, method, "-", "allow", [])
            gw.stats["allowed"] += 1
            flush_pending()
            write_client(resp)
    except EOFError as e:
        exit_reason = "server_eof"
        runtime_error = str(e)
    except TimeoutError as e:
        exit_reason = "timeout"
        runtime_error = str(e)
    finally:
        try:
            if proc.stdin:
                proc.stdin.close()
        except Exception:  # noqa: BLE001
            pass
        try:
            proc.wait(timeout=2)
        except Exception:  # noqa: BLE001
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except Exception:  # noqa: BLE001
                try:
                    proc.kill()
                except Exception:  # noqa: BLE001
                    pass
        try:
            th.join(timeout=1)
        except Exception:  # noqa: BLE001
            pass
    finished_at = _now()
    summary = {
        "version": GATEWAY_VERSION, "server": server_name, "mode": mode,
        "started_at": started_at, "finished_at": finished_at, "exit_reason": exit_reason,
        "runtime_error": runtime_error,
        "requests": gw.stats["requests"], "allowed": gw.stats["allowed"],
        "blocked": gw.stats["blocked"], "findings_total": gw.stats["findings_total"],
        "by_rule": gw.stats["by_rule"], "audit_log_enabled": bool(audit_log),
        "scan_results": bool(scan_results), "require_signed": bool(require_signed),
        "policy_enabled": gw.policy is not None,
        "policy": gw.policy.summary() if gw.policy is not None else None,
    }
    if stats_file:
        p = Path(stats_file)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps({"summary": summary, "findings": gw.findings}, ensure_ascii=False, indent=2),
                     encoding="utf-8")
    try:
        print(f"[llmsec-mcp-gateway] server={server_name} mode={mode} requests={summary['requests']} "
              f"allowed={summary['allowed']} blocked={summary['blocked']} findings={summary['findings_total']} "
              f"exit={exit_reason}", file=err)
    except Exception:  # noqa: BLE001
        pass
    return {"summary": summary, "findings": gw.findings, "stats_file": str(stats_file or "")}