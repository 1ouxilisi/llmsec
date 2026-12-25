"""MCP tool definition manifest / pinning + drift detection (v43).

Defends against "tool poisoning" and rug-pull attacks where an MCP server
changes tool descriptions / input schemas (or adds/removes tools) after the
tools were reviewed and approved:

- `build_mcp_manifest(probe_tools)` fingerprints each probed tool definition
  (name + description + input schema + annotations + title) with SHA-256 and
  optional HMAC-SHA256 manifest signature;
- `verify_mcp_manifest(manifest, probe_tools, secret)` compares live probed
  tools with the pinned manifest and reports changed / added / removed tools
  and unpinned / unverified servers;
- only hashes, lengths and schema property names are stored (no tool
  description text or secrets).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from datetime import datetime
from pathlib import Path

MANIFEST_VERSION = "srchunter-mcp-manifest/v1"

RULES = {
    "MCP-MANIFEST-SIGNATURE-INVALID": (
        "critical", 95, "MCP 工具清单签名校验失败",
        "MCP 工具清单未签名/签名不匹配/算法不支持，或清单带签名但未提供验签密钥，无法确认清单来源可信。",
        "使用独立密钥对清单签名并通过环境变量 SRCHUNTER_MCP_SECRET 注入验签；签名不匹配时拒绝该清单并排查篡改/密钥轮换。"),
    "MCP-MANIFEST-TOOL-CHANGED": (
        "high", 93, "MCP 工具定义已变更（疑似 rug pull）",
        "已固定（pin）的 MCP 工具描述、inputSchema、annotations 或 title 与清单不一致，可能在审批后被替换为恶意定义。",
        "立即隔离该 MCP 服务并人工比对变更；确认来源可信后再重新生成并签名清单，未确认前阻断其工具进入模型上下文。"),
    "MCP-MANIFEST-TOOL-ADDED": (
        "high", 88, "MCP 出现未登记的新工具",
        "MCP 服务暴露了不在固定清单中的新工具，可能通过工具投毒/动态注册绕过审批。",
        "核查新增工具来源与权限；确认可信后重新固定清单，未审批的新工具不应暴露给 Agent。"),
    "MCP-MANIFEST-TOOL-REMOVED": (
        "medium", 78, "MCP 已固定工具消失",
        "清单中的工具在本次探测中不存在（可能被移除、改名或服务被替换）。",
        "确认是否为正常升级/改名；异常消失时排查服务是否被替换或降级，并重新生成清单。"),
    "MCP-MANIFEST-SERVER-UNPINNED": (
        "medium", 72, "MCP server 未纳入工具固定清单",
        "本次探测到的 MCP server 不在清单中，其工具定义未经过审批/固定，存在绕过基线的风险。",
        "为该 server 生成并签名工具清单，或从配置中移除未授权 server 后重新核验。"),
    "MCP-MANIFEST-SERVER-UNVERIFIED": (
        "medium", 76, "清单中的 MCP server 未成功核验",
        "清单固定的 server 本次未探测成功或未启用 probe，无法确认其工具定义是否发生变化。",
        "启用 --probe --authorized 并确保该 server 可正常启动；探测失败期间不要将其视为已通过完整性校验。"),
}


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _sha_obj(obj) -> str:
    raw = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()


def _schema_of(tool: dict):
    schema = tool.get("inputSchema")
    if schema is None:
        schema = tool.get("input_schema")
    if not isinstance(schema, (dict, list)):
        schema = {}
    return schema


def normalize_tool(tool: dict) -> dict:
    """Return the pinned fields + hashes for one MCP tool definition."""
    if not isinstance(tool, dict):
        tool = {}
    name = str(tool.get("name") or "unnamed")
    desc = str(tool.get("description") or "")
    schema = _schema_of(tool)
    annotations = tool.get("annotations") if isinstance(tool.get("annotations"), dict) else {}
    title = str(tool.get("title") or "")
    payload = {"name": name, "description": desc, "input_schema": schema,
               "annotations": annotations, "title": title}
    props = []
    if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
        props = sorted(str(k) for k in schema["properties"].keys())
    return {
        "name": name,
        "sha256": _sha_obj(payload),
        "description_sha256": _sha_obj(desc),
        "schema_sha256": _sha_obj(schema),
        "annotations_sha256": _sha_obj(annotations),
        "description_chars": len(desc),
        "schema_props": props,
    }


def _canonical_entries(entries: list[dict]) -> bytes:
    return json.dumps(entries, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _sign(entries: list[dict], secret: str) -> str:
    return hmac.new(secret.encode("utf-8"), _canonical_entries(entries), hashlib.sha256).hexdigest()


def build_mcp_manifest(probe_tools: dict, secret: str = "", key_id: str = "") -> dict:
    """Build a deterministic tool-definition manifest from {server: [tools]}."""
    entries: list[dict] = []
    for server in sorted((probe_tools or {}).keys()):
        tools = probe_tools.get(server) or []
        seen: set[str] = set()
        for t in tools:
            if not isinstance(t, dict):
                continue
            norm = normalize_tool(t)
            if norm["name"] in seen:
                continue
            seen.add(norm["name"])
            entry = {"server": str(server), **norm}
            entries.append(entry)
    entries.sort(key=lambda e: (e["server"], e["name"]))
    manifest = {
        "schema": MANIFEST_VERSION,
        "algorithm": "sha256",
        "generated_at": _now(),
        "count": len(entries),
        "servers": sorted((probe_tools or {}).keys()),
        "entries": entries,
    }
    if secret:
        manifest["signature"] = {"alg": "hmac-sha256", "key_id": key_id or "",
                                 "value": _sign(entries, secret)}
    return manifest


def save_mcp_manifest(path: str | Path, manifest: dict) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, p)
    return p


def load_mcp_manifest(path: str | Path) -> dict:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"MCP 工具清单不存在：{p}")
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception as e:  # noqa: BLE001
        raise ValueError(f"MCP 工具清单解析失败：{type(e).__name__}: {e}") from e
    if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
        raise ValueError("MCP 工具清单格式无效：缺少 entries 数组")
    if data.get("schema") and data.get("schema") != MANIFEST_VERSION:
        raise ValueError(f"MCP 工具清单 schema 不受支持：{data.get('schema')}")
    return data


def manifest_signature_valid(manifest: dict, secret: str = "") -> tuple[bool, str]:
    """Validate optional HMAC signature on a manifest (unsigned + no secret => ok)."""
    if not isinstance(manifest, dict):
        return False, "manifest 不是 JSON 对象"
    sig = manifest.get("signature")
    signed = isinstance(sig, dict) and bool(sig.get("value"))
    if not signed:
        return True, ""
    if not secret:
        return False, "清单带签名但未提供验签密钥"
    if sig.get("alg") not in (None, "hmac-sha256"):
        return False, f"不支持的签名算法：{sig.get('alg')}"
    entries = manifest.get("entries") if isinstance(manifest.get("entries"), list) else []
    expected = _sign(entries, secret)
    if not hmac.compare_digest(str(sig.get("value") or ""), expected):
        return False, "hmac-sha256 签名不匹配"
    return True, ""


def _finding(rule: str, server: str, tool: str, evidence: str) -> dict:
    sev, score, title, desc, rem = RULES[rule]
    return {"server": server, "rule": rule, "severity": sev, "title": title,
            "evidence": str(evidence)[:300], "description": desc, "remediation": rem,
            "confidence": min(98, max(70, score)), "tool": tool, "category": "LLM06"}


def verify_mcp_manifest(manifest: dict, probe_tools: dict, secret: str = "") -> dict:
    """Compare live probed tools with the pinned manifest and return drift findings."""
    if not isinstance(manifest, dict) or not isinstance(manifest.get("entries"), list):
        raise ValueError("MCP 工具清单必须是含 entries 数组的 JSON 对象")
    entries = manifest["entries"]
    manifest_map: dict[tuple[str, str], dict] = {}
    manifest_servers: set[str] = set()
    for e in entries:
        if not isinstance(e, dict) or not e.get("server") or not e.get("name"):
            raise ValueError("MCP 工具清单 entries 每项必须包含 server 与 name")
        srv, name = str(e["server"]), str(e["name"])
        manifest_servers.add(srv)
        manifest_map[(srv, name)] = e

    findings: list[dict] = []
    sig = manifest.get("signature")
    signed = isinstance(sig, dict) and bool(sig.get("value"))
    if secret:
        if not signed:
            findings.append(_finding("MCP-MANIFEST-SIGNATURE-INVALID", "manifest", "-",
                                     "manifest signature missing"))
        elif sig.get("alg") not in (None, "hmac-sha256"):
            findings.append(_finding("MCP-MANIFEST-SIGNATURE-INVALID", "manifest", "-",
                                     f"unsupported alg={sig.get('alg')}"))
        elif not hmac.compare_digest(str(sig.get("value") or ""), _sign(entries, secret)):
            findings.append(_finding("MCP-MANIFEST-SIGNATURE-INVALID", "manifest", "-",
                                     "hmac-sha256 mismatch"))
    elif signed:
        findings.append(_finding("MCP-MANIFEST-SIGNATURE-INVALID", "manifest", "-",
                                 "manifest is signed but no verification secret provided"))

    current: dict[str, dict[str, dict]] = {}
    for server in sorted((probe_tools or {}).keys()):
        cmap: dict[str, dict] = {}
        for t in (probe_tools.get(server) or []):
            if not isinstance(t, dict):
                continue
            norm = normalize_tool(t)
            cmap.setdefault(norm["name"], norm)
        current[str(server)] = cmap

    probed_servers = set(current.keys())
    for srv in sorted(manifest_servers - probed_servers):
        n = sum(1 for (s, _name) in manifest_map if s == srv)
        findings.append(_finding("MCP-MANIFEST-SERVER-UNVERIFIED", srv, "-",
                                 f"server not probed successfully (pinned tools={n})"))
    for srv in sorted(probed_servers - manifest_servers):
        names = sorted(current[srv].keys())
        findings.append(_finding("MCP-MANIFEST-SERVER-UNPINNED", srv, "-",
                                 f"tools={len(names)} names={','.join(names)[:160] or '-'}"))

    changed: list[dict] = []
    added: list[dict] = []
    removed: list[dict] = []
    for srv in sorted(manifest_servers & probed_servers):
        m_tools = {name: e for (s, name), e in manifest_map.items() if s == srv}
        c_tools = current[srv]
        for name in sorted(set(m_tools) & set(c_tools)):
            ent, cur = m_tools[name], c_tools[name]
            if hmac.compare_digest(str(ent.get("sha256") or ""), cur["sha256"]):
                continue
            flags = []
            if not hmac.compare_digest(str(ent.get("description_sha256") or ""), cur["description_sha256"]):
                flags.append("description_changed")
            if not hmac.compare_digest(str(ent.get("schema_sha256") or ""), cur["schema_sha256"]):
                flags.append("schema_changed")
            if ent.get("annotations_sha256") and not hmac.compare_digest(str(ent.get("annotations_sha256") or ""),
                                                                          cur["annotations_sha256"]):
                flags.append("annotations_changed")
            if not flags:
                flags.append("metadata_changed")
            added_props = sorted(set(cur["schema_props"]) - set(ent.get("schema_props") or []))
            ev = (f"tool={name} expected={str(ent.get('sha256') or '')[:12]} "
                  f"actual={cur['sha256'][:12]} flags={','.join(flags)}")
            if added_props:
                ev += f" new_props={','.join(added_props)[:80]}"
            findings.append(_finding("MCP-MANIFEST-TOOL-CHANGED", srv, name, ev))
            changed.append({"server": srv, "tool": name, "flags": flags})
        for name in sorted(set(c_tools) - set(m_tools)):
            cur = c_tools[name]
            findings.append(_finding("MCP-MANIFEST-TOOL-ADDED", srv, name,
                                     f"tool={name} desc_chars={cur['description_chars']} "
                                     f"props={','.join(cur['schema_props'])[:120] or '-'}"))
            added.append({"server": srv, "tool": name})
        for name in sorted(set(m_tools) - set(c_tools)):
            ent = m_tools[name]
            findings.append(_finding("MCP-MANIFEST-TOOL-REMOVED", srv, name,
                                     f"tool={name} expected={str(ent.get('sha256') or '')[:12]}"))
            removed.append({"server": srv, "tool": name})

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["rule"], f["server"], f["tool"]))
    by_sev: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_rule[f["rule"]] = by_rule.get(f["rule"], 0) + 1
    summary = {
        "ok": not findings, "manifest_entries": len(entries),
        "manifest_servers": len(manifest_servers), "probed_servers": len(probed_servers),
        "tools": sum(len(v) for v in current.values()),
        "changed": len(changed), "added": len(added), "removed": len(removed),
        "signed": signed, "signature_checked": bool(secret),
        "total": len(findings), "by_severity": by_sev, "by_rule": by_rule,
    }
    return {"ok": not findings, "findings": findings, "summary": summary,
            "drift": {"changed": changed, "added": added, "removed": removed}}