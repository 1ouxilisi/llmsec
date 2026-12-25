"""Declarative policy for the MCP runtime gateway (v45).

Policy JSON (`srchunter-mcp-gateway-policy/v1`) lets operators restrict what a
pinned MCP server may execute at runtime, beyond tool-definition pinning:

- `deny_tools`: tool names that are always refused;
- `deny_arg_keys`: argument key names (at any nesting depth) that are refused;
- `deny_arg_patterns`: regex rules over string argument values, optionally
  scoped by tool name and leaf argument name.

Policy only stores rules/metadata in findings/audit (argument values are never
written to evidence or audit logs).
"""

from __future__ import annotations

import json
import re
from pathlib import Path

POLICY_VERSION = "srchunter-mcp-gateway-policy/v1"


def _violation(rule: str, severity: str, tool: str, title: str, evidence: str) -> dict:
    return {"rule": rule, "severity": severity, "tool": tool, "title": title, "evidence": str(evidence)[:300]}


class GatewayPolicy:
    """Validated policy for one MCP server."""

    def __init__(self, doc: dict, server_name: str = ""):
        if not isinstance(doc, dict):
            raise ValueError("MCP 网关策略必须是 JSON 对象")
        if doc.get("schema") and doc.get("schema") != POLICY_VERSION:
            raise ValueError(f"MCP 网关策略 schema 不受支持：{doc.get('schema')}")
        srv = doc.get("server")
        if srv is not None and not isinstance(srv, str):
            raise ValueError("MCP 网关策略 server 必须是字符串")
        if srv and server_name and srv != server_name:
            raise ValueError(f"MCP 网关策略限定 server={srv}，与当前代理 server={server_name} 不一致")
        self.server = srv or ""
        self.deny_tools = self._str_list(doc.get("deny_tools"), "deny_tools")
        self.deny_arg_keys = set(self._str_list(doc.get("deny_arg_keys"), "deny_arg_keys"))
        self.patterns: list[dict] = []
        raw_patterns = doc.get("deny_arg_patterns", [])
        if raw_patterns is None:
            raw_patterns = []
        if not isinstance(raw_patterns, list):
            raise ValueError("deny_arg_patterns 必须是数组")
        for i, item in enumerate(raw_patterns):
            if not isinstance(item, dict) or not isinstance(item.get("pattern"), str) or not item.get("pattern"):
                raise ValueError(f"deny_arg_patterns[{i}] 需要非空 pattern 字符串")
            try:
                rx = re.compile(item["pattern"], re.IGNORECASE)
            except re.error as e:
                raise ValueError(f"deny_arg_patterns[{i}] 正则无效：{e}") from e
            tools = item.get("tools", ["*"])
            if isinstance(tools, str):
                tools = [tools]
            if not isinstance(tools, list) or not tools or not all(isinstance(t, str) and t for t in tools):
                raise ValueError(f"deny_arg_patterns[{i}].tools 必须是非空字符串数组或字符串")
            name = item.get("name", "*")
            if not isinstance(name, str) or not name:
                raise ValueError(f"deny_arg_patterns[{i}].name 必须是非空字符串")
            self.patterns.append({"index": i, "regex": rx, "raw": item["pattern"],
                                  "tools": set(tools), "name": name})

    @staticmethod
    def _str_list(value, field: str) -> list[str]:
        if value is None:
            return []
        if not isinstance(value, list) or not all(isinstance(x, str) and x for x in value):
            raise ValueError(f"{field} 必须是非空字符串数组")
        return list(value)

    def summary(self) -> dict:
        return {"schema": POLICY_VERSION, "server": self.server, "deny_tools": len(self.deny_tools),
                "deny_arg_keys": len(self.deny_arg_keys), "deny_arg_patterns": len(self.patterns)}

    def check_call(self, tool: str, arguments) -> list[dict]:
        """Return policy violations for a tools/call request (no raw arg values in evidence)."""
        out: list[dict] = []
        seen: set[tuple[str, str]] = set()

        def add(rule: str, evidence: str):
            key = (rule, evidence)
            if key in seen:
                return
            seen.add(key)
            title = "MCP 网关策略拒绝工具调用" if rule == "MCP-GW-TOOL-DENIED" else "MCP 网关策略拒绝危险参数"
            out.append(_violation(rule, "high", tool, title, evidence))

        if tool in self.deny_tools:
            add("MCP-GW-TOOL-DENIED", f"tool={tool} denied by policy deny_tools")
        active_patterns = [p for p in self.patterns if tool in p["tools"] or "*" in p["tools"]]
        if not self.deny_arg_keys and not active_patterns:
            return out

        def walk(obj, path: str):
            if isinstance(obj, dict):
                for k, v in obj.items():
                    key = str(k)
                    child = f"{path}.{key}" if path else key
                    if key in self.deny_arg_keys:
                        add("MCP-GW-ARG-BLOCKED", f"tool={tool} arg={child} key denied by policy deny_arg_keys")
                    walk(v, child)
            elif isinstance(obj, (list, tuple)):
                for idx, v in enumerate(obj):
                    walk(v, f"{path}[{idx}]")
            elif isinstance(obj, str):
                leaf = path.split(".")[-1].split("[")[0] if path else ""
                for p in active_patterns:
                    if p["name"] != "*" and p["name"] != leaf:
                        continue
                    if p["regex"].search(obj):
                        add("MCP-GW-ARG-BLOCKED",
                            f"tool={tool} arg={path or '-'} matched policy pattern#{p['index']}")

        walk(arguments if arguments is not None else {}, "")
        return out


def load_gateway_policy(path: str | Path, server_name: str = "") -> GatewayPolicy:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"MCP 网关策略不存在：{p}")
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except Exception as e:  # noqa: BLE001
        raise ValueError(f"MCP 网关策略解析失败：{type(e).__name__}: {e}") from e
    return GatewayPolicy(doc, server_name=server_name)