"""MCP gateway audit-log analyzer and report (v46).

Reads the hash-chained JSONL decision logs written by `llm-mcp-gateway`
(`GatewayAuditLog`), verifies each file's hash chain (via `audit_chain.py`),
aggregates runtime decisions (allowed / blocked / monitor, by rule / method /
tool / server), groups blocked/monitor detections into findings, and renders
Markdown + JSON reports with an optional gate (`--fail-on`, `--ignore-monitor`).

The analyzer is read-only: it never connects to services or writes the
production database.
"""

from __future__ import annotations

import glob
import hashlib
import json
import re
from datetime import datetime
from pathlib import Path

from .audit_chain import (append_anchor_history, check_anchor_history, make_anchor,
                          verify_anchor, verify_file)

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
RULE_META = {
    "MCP-GW-RESULT-INJECTION": ("high", 92, "工具返回内容疑似提示注入", "检查对应工具/资源返回内容来源，确认被投毒后隔离该 MCP 服务并重新审查上游数据。"),
    "MCP-GW-TOOL-DENIED": ("high", 88, "策略拒绝已固定工具调用", "确认调用来源是否为被提示注入诱导；如为正常业务，评估是否调整 deny_tools 策略。"),
    "MCP-GW-ARG-BLOCKED": ("high", 86, "策略拒绝危险参数", "检查调用参数是否含命令/路径/敏感键；必要时收紧策略或改用只读/白名单工具。"),
    "MCP-GW-TOOL-NOT-PINNED": ("high", 84, "调用未固定工具被拦截", "确认客户端为何调用清单外工具；排查客户端缓存/被劫持或重新固定清单流程。"),
    "MCP-MANIFEST-TOOL-CHANGED": ("high", 90, "MCP 工具定义运行时变更（rug pull 迹象）", "立即隔离该 MCP 服务并人工比对变更；确认可信前保持阻断并重新签名固定清单。"),
    "MCP-MANIFEST-TOOL-ADDED": ("high", 85, "MCP 运行时出现未登记新工具", "核查新增工具来源与权限；未审批的新工具不应暴露给 Agent。"),
    "MCP-MANIFEST-TOOL-REMOVED": ("medium", 72, "MCP 已固定工具运行时消失", "确认是否正常升级/改名；检查服务是否被替换或降级。"),
    "MCP-GW-AUDIT-ANCHOR-SIGNATURE-INVALID": ("critical", 96, "MCP 网关审计外部锚点签名校验失败", "立即核查锚点文件与日志是否被替换；确认 SRCHUNTER_GATEWAY_ANCHOR_SECRET 密钥一致，从可信/WORM 备份恢复锚点并重新生成签名锚点。"),
    "MCP-GW-AUDIT-ANCHOR-UNSIGNED": ("high", 90, "MCP 网关审计外部锚点未签名", "为锚点写入配置密钥（--anchor-secret-env）生成 HMAC-SHA256 签名锚点，并在校验端启用 --require-signed-anchor。"),
    "MCP-GW-AUDIT-ANCHOR-ROLLBACK": ("critical", 97, "MCP 网关审计外部锚点疑似回滚到旧版本", "锚点 last_seq 落后于锚点历史最新记录；立即冻结网关与日志，核对锚点历史账本是否被截断/替换，从 WORM/远端备份恢复最新锚点与日志。"),
    "MCP-GW-AUDIT-ANCHOR-HISTORY-INVALID": ("high", 93, "MCP 网关审计锚点历史账本异常", "校验并恢复锚点历史账本，确认是否有人删改历史记录；将账本存放于 WORM/只增远端存储，并重新核对最新锚点。"),
}


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _ts() -> str:
    return datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]


def _fp(*parts: str) -> str:
    return hashlib.sha1("|".join(parts).encode("utf-8")).hexdigest()[:16]


def collect_log_paths(paths: list[str | Path]) -> list[Path]:
    """Expand directories / wildcard patterns into a de-duplicated sorted file list."""
    out: list[Path] = []
    seen: set[str] = set()
    missing: list[str] = []
    for raw in paths or []:
        s = str(raw)
        candidates: list[Path] = []
        if any(ch in s for ch in "*?["):
            candidates = [Path(x) for x in glob.glob(s, recursive=True)]
            if not candidates:
                missing.append(s)
        else:
            p = Path(s)
            if p.is_dir():
                candidates = sorted(p.glob("*.jsonl"))
            elif p.exists():
                candidates = [p]
            else:
                missing.append(s)
        for c in candidates:
            if c.is_file():
                key = str(c.resolve())
                if key not in seen:
                    seen.add(key)
                    out.append(c)
    if missing:
        raise FileNotFoundError(f"日志路径不存在或未匹配到文件：{', '.join(missing)}")
    if not out:
        raise FileNotFoundError("未找到可分析的网关审计日志（*.jsonl）")
    return out


def load_and_verify(paths: list[Path], require_chain: bool = False) -> dict:
    events: list[dict] = []
    parse_errors: list[dict] = []
    file_infos: list[dict] = []
    for p in paths:
        vf = verify_file(p)
        info = {"file": p.name, "path": str(p), "present": vf.get("present", False),
                "valid": vf.get("valid", False), "chained": vf.get("chained", 0),
                "legacy": vf.get("legacy", 0), "issue_count": vf.get("issue_count", 0),
                "issues": (vf.get("issues") or [])[:10], "last_seq": vf.get("last_seq", 0)}
        file_infos.append(info)
        try:
            lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as e:
            parse_errors.append({"file": p.name, "line": 0, "error": f"READ_ERROR: {type(e).__name__}"})
            continue
        for no, line in enumerate(lines, start=1):
            s = line.strip()
            if not s:
                continue
            try:
                obj = json.loads(s)
            except Exception as e:  # noqa: BLE001
                parse_errors.append({"file": p.name, "line": no, "error": f"JSONDecodeError: {e}"})
                continue
            if not isinstance(obj, dict):
                parse_errors.append({"file": p.name, "line": no, "error": "record is not a JSON object"})
                continue
            obj["_file"] = p.name
            events.append(obj)
    return {"events": events, "parse_errors": parse_errors, "files": file_infos}


def _finding(case_id: str, severity: str, confidence: int, title: str, target: str,
             tool: str, decision: str, evidence: str, remediation: str) -> dict:
    fp = _fp("mcp-gateway-audit", case_id, target, tool, decision)
    return {"fingerprint": fp, "case_id": case_id, "severity": severity, "confidence": confidence,
            "title": title, "target": target, "tool": tool, "decision": decision,
            "evidence": evidence[:500], "remediation": remediation}


def analyze_gateway_events(events: list[dict], file_infos: list[dict], parse_errors: list[dict],
                           require_chain: bool = False, ignore_monitor: bool = False,
                           fail_on: str = "high", anchor_info: dict | None = None,
                            anchor_history_info: dict | None = None) -> dict:
    gateway_events = [e for e in events if e.get("event") == "mcp_gateway"]
    ignored_events = len(events) - len(gateway_events)
    allowed = blocked = monitor = 0
    by_rule: dict[str, int] = {}
    by_method: dict[str, int] = {}
    by_tool: dict[str, int] = {}
    by_server: dict[str, int] = {}
    by_mode: dict[str, int] = {}
    blocked_events: list[dict] = []
    monitor_events: list[dict] = []
    groups: dict[tuple, dict] = {}
    timestamps: list[str] = []

    for e in gateway_events:
        decision = str(e.get("decision") or "")
        status = str(e.get("status") or "")
        ts = str(e.get("ts") or "")
        if ts:
            timestamps.append(ts)
        if decision == "block":
            blocked += 1
            cat = "block"
        elif decision == "monitor" or (status == "findings" and decision != "block"):
            monitor += 1
            cat = "monitor"
        elif decision == "allow":
            allowed += 1
            cat = ""
        else:
            cat = ""
        method = str(e.get("method") or "-")
        tool = str(e.get("tool") or "-")
        server = str(e.get("server") or "-")
        by_method[method] = by_method.get(method, 0) + 1
        by_server[server] = by_server.get(server, 0) + 1
        mode = str(e.get("mode") or "-")
        by_mode[mode] = by_mode.get(mode, 0) + 1
        rules = [str(r) for r in (e.get("rules") or []) if str(r)] or ["-"]
        if cat:
            for r in rules:
                by_rule[r] = by_rule.get(r, 0) + 1
            if tool not in ("", "-"):
                by_tool[tool] = by_tool.get(tool, 0) + 1
            for r in rules:
                key = (cat, server, method, tool, r)
                g = groups.setdefault(key, {"count": 0, "first": ts, "last": ts, "ids": []})
                g["count"] += 1
                if ts and (not g["first"] or ts < g["first"]):
                    g["first"] = ts
                if ts and ts > g["last"]:
                    g["last"] = ts
                if len(g["ids"]) < 20 and e.get("id") is not None:
                    g["ids"].append(e.get("id"))
            ev = {"ts": ts, "server": server, "id": e.get("id"), "method": method, "tool": tool,
                  "rules": rules, "mode": mode, "status": status, "file": e.get("_file", "")}
            (blocked_events if cat == "block" else monitor_events).append(ev)

    findings: list[dict] = []
    for (cat, server, method, tool, rule), g in sorted(groups.items()):
        sev, conf, title, rem = RULE_META.get(rule, ("medium", 65, "MCP 网关运行时事件", "人工复核该网关事件的来源与策略配置。"))
        ids = ",".join(str(x) for x in g["ids"]) or "-"
        evidence = (f"decision={cat} count={g['count']} method={method} first={g['first']} last={g['last']} ids={ids}")
        findings.append(_finding(
            rule, sev, conf, f"[{cat}] {title}：{server}/{tool or '-'} x{g['count']}",
            f"mcp-gateway:{server}", tool, cat, evidence, rem))

    # chain verification findings
    for info in file_infos:
        if info.get("issue_count", 0) > 0 and info.get("valid") is False:
            codes = ",".join(sorted({str(x.get("code")) for x in info.get("issues", []) if isinstance(x, dict)})) or "-"
            first_lines = ",".join(str(x.get("line")) for x in info.get("issues", [])[:5] if isinstance(x, dict))
            findings.append(_finding(
                "MCP-GW-AUDIT-CHAIN-INVALID", "critical", 95,
                f"MCP 网关审计日志哈希链无效：{info['file']}", f"file:{info['file']}", "-", "chain",
                f"issues={info.get('issue_count')} codes={codes} lines={first_lines or '-'}",
                "立即隔离该日志文件并保全现场；按哈希链断裂位置排查是否被删除/插入/篡改，核查同时间段网关进程与磁盘访问。"))
        if require_chain and (info.get("chained", 0) == 0 or info.get("legacy", 0) > 0):
            findings.append(_finding(
                "MCP-GW-AUDIT-NO-CHAIN", "medium", 72,
                f"网关审计日志缺少完整哈希链：{info['file']}", f"file:{info['file']}", "-", "chain",
                f"chained={info.get('chained', 0)} legacy={info.get('legacy', 0)} require_chain=true",
                "确认网关是否以关闭审计/旧版本运行；开启 GatewayAuditLog 哈希链并限制日志文件写权限。"))
    if parse_errors:
        by_file: dict[str, list[int]] = {}
        for pe in parse_errors:
            by_file.setdefault(str(pe.get("file") or "-"), []).append(int(pe.get("line") or 0))
        for fname, lines in sorted(by_file.items()):
            findings.append(_finding(
                "MCP-GW-AUDIT-PARSE-ERROR", "medium", 70,
                f"MCP 网关审计日志存在无法解析的行：{fname} x{len(lines)}", f"file:{fname}", "-", "parse",
                f"lines={','.join(str(x) for x in lines[:10])} count={len(lines)}",
                "检查日志是否被非原子写入/截断/混入其他输出；结合哈希链校验判断是否为篡改痕迹。"))
    if anchor_info and not anchor_info.get("valid", True):
        for issue in (anchor_info.get("issues") or [])[:20]:
            acode = str(issue.get("code") or "ANCHOR_ISSUE")
            afile = str(issue.get("file") or "-")
            adetail = str(issue.get("detail") or "")
            if acode in ("ANCHOR_SIGNATURE_INVALID", "ANCHOR_SIGNATURE_SECRET_MISSING", "ANCHOR_KEY_ID_MISMATCH"):
                sig_rule = "MCP-GW-AUDIT-ANCHOR-SIGNATURE-INVALID"
                sig_sev = "critical" if acode != "ANCHOR_KEY_ID_MISMATCH" else "high"
                sig_conf = 96 if sig_sev == "critical" else 92
                findings.append(_finding(
                    sig_rule, sig_sev, sig_conf,
                    f"MCP 网关审计外部锚点签名校验失败：{acode}", "anchor", "-", "anchor",
                    f"code={acode} detail={adetail} key_id={anchor_info.get('key_id') or '-'}",
                    "立即核查锚点文件与日志是否被替换；确认签名密钥一致，从可信/WORM 备份恢复锚点并重新生成签名锚点。"))
            elif acode == "ANCHOR_UNSIGNED":
                findings.append(_finding(
                    "MCP-GW-AUDIT-ANCHOR-UNSIGNED", "high", 90,
                    "MCP 网关审计外部锚点未签名", "anchor", "-", "anchor",
                    f"code={acode} detail={adetail}",
                    "为锚点写入配置密钥生成 HMAC-SHA256 签名锚点，并在校验端启用 --require-signed-anchor。"))
            else:
                findings.append(_finding(
                    "MCP-GW-AUDIT-ANCHOR-MISMATCH", "high", 94,
                    f"MCP 网关审计日志与外部锚点不一致：{afile}（{acode}）", f"file:{afile}", "-", "anchor",
                    f"code={acode} detail={adetail}",
                    "按锚点问题定位被截断/重写/缺失的日志文件；从 WORM/远端备份恢复并重新生成可信锚点，同时核查网关进程与磁盘访问。"))
    if anchor_history_info and not anchor_history_info.get("valid", True):
        for issue in (anchor_history_info.get("issues") or [])[:20]:
            hcode = str(issue.get("code") or "ANCHOR_HISTORY_ISSUE")
            hfile = str(issue.get("file") or "-")
            hdetail = str(issue.get("detail") or "")
            if hcode in ("ANCHOR_ROLLBACK", "ANCHOR_HISTORY_CONFLICT"):
                findings.append(_finding(
                    "MCP-GW-AUDIT-ANCHOR-ROLLBACK", "critical", 97,
                    f"MCP 网关审计外部锚点疑似回滚：{hfile}（{hcode}）", "anchor-history", "-", "anchor",
                    f"code={hcode} detail={hdetail}",
                    "立即冻结网关与日志并核对锚点历史账本；确认是否有旧锚点/旧日志被回放，恢复最新锚点后重签并重新留痕。"))
            else:
                findings.append(_finding(
                    "MCP-GW-AUDIT-ANCHOR-HISTORY-INVALID", "high", 93,
                    f"MCP 网关审计锚点历史账本异常：{hfile}（{hcode}）", "anchor-history", "-", "anchor",
                    f"code={hcode} detail={hdetail}",
                    "核实锚点历史账本是否被截断/篡改/混入非法记录；从 WORM/远端只增备份恢复账本并重新比对最新签名锚点。"))

    def is_blocking(f: dict) -> bool:
        if fail_on == "none":
            return False
        if ignore_monitor and f.get("decision") == "monitor":
            return False
        if fail_on == "any":
            return True
        return SEVERITY_RANK.get(f.get("severity", ""), 9) <= SEVERITY_RANK.get(fail_on, 1)

    blocking = [f for f in findings if is_blocking(f)]
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["case_id"], f["target"], f["tool"]))
    summary = {
        "files": len(file_infos), "events": len(gateway_events), "allowed": allowed,
        "blocked": blocked, "monitor": monitor, "ignored_events": ignored_events,
        "findings": len(findings), "blocking": len(blocking), "fail_on": fail_on,
        "ignore_monitor": bool(ignore_monitor), "require_chain": bool(require_chain),
        "verdict": "FAIL" if blocking else "PASS",
        "by_rule": dict(sorted(by_rule.items())), "by_method": dict(sorted(by_method.items())),
        "by_tool": dict(sorted(by_tool.items())), "by_server": dict(sorted(by_server.items())),
        "by_mode": dict(sorted(by_mode.items())),
        "first_ts": min(timestamps) if timestamps else "", "last_ts": max(timestamps) if timestamps else "",
        "chain_valid": all(bool(i.get("valid")) for i in file_infos) if file_infos else False,
        "parse_errors": len(parse_errors),
        "anchor_checked": int(anchor_info.get("checked", 0)) if anchor_info else 0,
        "anchor_valid": (bool(anchor_info.get("valid")) if anchor_info else None),
        "anchor_issues": int(anchor_info.get("issue_count", 0)) if anchor_info else 0,
        "anchor_generated_at": str(anchor_info.get("anchor_generated_at") or "") if anchor_info else "",
        "anchor_signed": (bool(anchor_info.get("signed")) if anchor_info else None),
        "anchor_signature_valid": (anchor_info.get("signature_valid") if anchor_info else None),
        "anchor_key_id": str(anchor_info.get("key_id") or "") if anchor_info else "",
        "anchor_out_signed": False,
        "anchor_history_entries": int(anchor_history_info.get("entry_count", 0)) if anchor_history_info else 0,
        "anchor_history_valid": (bool(anchor_history_info.get("valid")) if anchor_history_info else None),
        "anchor_history_issues": int(anchor_history_info.get("issue_count", 0)) if anchor_history_info else 0,
        "anchor_history_matched": int(anchor_history_info.get("matched", 0)) if anchor_history_info else 0,
        "anchor_history_appended": False,
    }
    return {"summary": summary, "findings": findings, "blocked_events": blocked_events,
            "monitor_events": monitor_events, "files": file_infos, "parse_errors": parse_errors,
            "anchor": anchor_info, "anchor_history": anchor_history_info}


def _render_md(result: dict, log_paths: list[Path], generated_at: str) -> str:
    s = result["summary"]
    anchor_info = result.get("anchor")
    anchor_lines: list[str] = []
    if anchor_info:
        anchor_lines.append(
            f"- 外部锚点校验：**{'一致' if anchor_info.get('valid') else '不一致'}** ｜ 核对文件：{anchor_info.get('checked', 0)} ｜ 问题：{anchor_info.get('issue_count', 0)} ｜ 锚点时间：{anchor_info.get('anchor_generated_at') or '-'}")
        if anchor_info.get("signed"):
            sig_state = ("通过" if anchor_info.get("signature_valid") is True
                         else ("失败" if anchor_info.get("signature_valid") is False else "未校验"))
            anchor_lines.append(
                f"- 外部锚点签名：**已签名**（HMAC-SHA256 ｜ key_id={anchor_info.get('key_id') or '-'} ｜ 校验：{sig_state}）")
        else:
            anchor_lines.append("- 外部锚点签名：**未签名**（仅能防日志篡改，无法防锚点文件被同步伪造）")
    if result.get("anchor_out"):
        anchor_lines.append(f"- 已写入外部锚点：`{result['anchor_out']}`")
        if result.get("anchor_out_signed"):
            anchor_lines.append("- 外部锚点签名：**已签名**（写入时使用 HMAC-SHA256）")
    ahi = result.get("anchor_history")
    if ahi:
        anchor_lines.append(
            f"- 外部锚点历史：**{'一致' if ahi.get('valid') else '异常'}** ｜ 历史条目：{ahi.get('entry_count', 0)} ｜ 命中当前锚点：{ahi.get('matched', 0)}/{ahi.get('checked', 0)} ｜ 问题：{ahi.get('issue_count', 0)}")
    ah_app = result.get("anchor_history_append")
    if ah_app:
        anchor_lines.append(
            f"- 外部锚点历史追加：`{ah_app.get('path', '')}` ｜ {'已追加' if ah_app.get('appended') else '无变化跳过'} ｜ 条目：{ah_app.get('entries', 0)} ｜ seq={ah_app.get('seq', 0)}")
    md = [
        f"# MCP 网关审计报告 — {generated_at}", "",
        f"- 日志文件：**{s['files']}** 个 ｜ 网关事件：**{s['events']}** ｜ 放行：**{s['allowed']}** ｜ 阻断：**{s['blocked']}** ｜ 监控记录：**{s['monitor']}** ｜ 非网关事件忽略：{s['ignored_events']}",
        f"- 哈希链校验：**{'全部有效' if s['chain_valid'] else '存在异常'}** ｜ 解析错误：{s['parse_errors']} ｜ 时间范围：{s['first_ts'] or '-'} ~ {s['last_ts'] or '-'}",
        f"- 发现：**{s['findings']}** 条 ｜ 门禁阻断：**{s['blocking']}**（fail_on={s['fail_on']} ｜ ignore_monitor={s['ignore_monitor']} ｜ require_chain={s['require_chain']}） ｜ 结论：**{s['verdict']}**", "",
        *anchor_lines,
        "## 日志文件与哈希链", "",
        "| 文件 | 链记录 | 无链记录 | 链有效 | 问题数 | 最后 seq |", "| --- | --- | --- | --- | --- | --- |",
    ]
    for fi in result["files"]:
        md.append(f"| {fi['file']} | {fi['chained']} | {fi['legacy']} | {'是' if fi['valid'] else '否'} | {fi['issue_count']} | {fi['last_seq']} |")
    if anchor_info and not anchor_info.get("valid"):
        md += ["", "### 外部锚点问题", "", "| 文件 | 问题码 | 详情 |", "| --- | --- | --- |"]
        for issue in (anchor_info.get("issues") or [])[:20]:
            md.append(f"| {issue.get('file')} | `{issue.get('code')}` | {issue.get('detail')} |")
    md += ["", "## 统计", "", "### 按规则", "", "| 规则 | 次数 |", "| --- | --- |"]
    if s["by_rule"]:
        for k, v in sorted(s["by_rule"].items(), key=lambda kv: (-kv[1], kv[0])):
            md.append(f"| `{k}` | {v} |")
    else:
        md.append("| - | 0 |")
    md += ["", "### 按方法", "", "| 方法 | 次数 |", "| --- | --- |"]
    if s["by_method"]:
        for k, v in sorted(s["by_method"].items(), key=lambda kv: (-kv[1], kv[0])):
            md.append(f"| `{k}` | {v} |")
    else:
        md.append("| - | 0 |")
    md += ["", "### 按工具（阻断/监控）", "", "| 工具 | 次数 |", "| --- | --- |"]
    if s["by_tool"]:
        for k, v in sorted(s["by_tool"].items(), key=lambda kv: (-kv[1], kv[0])):
            md.append(f"| `{k}` | {v} |")
    else:
        md.append("| - | 0 |")
    md += ["", "## 发现列表", ""]
    if result["findings"]:
        md += ["| 严重级 | 规则 | 目标 | 工具 | 决策 | 标题 | 证据 |", "| --- | --- | --- | --- | --- | --- | --- |"]
        for f in result["findings"]:
            md.append(f"| {f['severity'].upper()} | `{f['case_id']}` | {f['target']} | `{f['tool']}` | {f['decision']} | {f['title']} | {f['evidence'][:220]} |")
    else:
        md.append("未发现网关阻断/监控事件或日志完整性异常。")
    md += ["", "## 阻断事件时间线", ""]
    if result["blocked_events"]:
        md += ["| 时间 | Server | 方法 | 工具 | 规则 | 模式 | ID |", "| --- | --- | --- | --- | --- | --- | --- |"]
        for ev in result["blocked_events"][-100:]:
            md.append(f"| {ev['ts']} | {ev['server']} | `{ev['method']}` | `{ev['tool']}` | {', '.join(ev['rules'])} | {ev['mode']} | {ev['id']} |")
    else:
        md.append("无阻断事件。")
    md += ["", "## 监控模式事件（未拦截）", ""]
    if result["monitor_events"]:
        md += ["| 时间 | Server | 方法 | 工具 | 规则 | 模式 | ID |", "| --- | --- | --- | --- | --- | --- | --- |"]
        for ev in result["monitor_events"][-100:]:
            md.append(f"| {ev['ts']} | {ev['server']} | `{ev['method']}` | `{ev['tool']}` | {', '.join(ev['rules'])} | {ev['mode']} | {ev['id']} |")
    else:
        md.append("无监控模式事件。")
    md += ["", "## 边界", "",
           "- 本报告只分析 `llm-mcp-gateway` 写入的 JSONL 审计日志（`event=mcp_gateway`）；其他事件计入 ignored_events，不参与统计与门禁。",
           "- 哈希链校验只能证明“日志文件内部记录未被单条改动/删除/重排”；若攻击者能整体替换日志文件并重算整条链，需结合外部锚点（`llm-logs --anchor` / 离线保存链头）发现。",
           "- 发现按（决策、server、方法、工具、规则）聚合去重，计数与首末时间来自日志；日志中的证据只含工具名/规则/模式等元数据，不含原始参数值或返回内容。",
           "- `monitor` 模式命中的事件不阻断流量，默认仍作为 high 发现参与门禁（可用 `--ignore-monitor` 仅对阻断事件与日志完整性/解析问题判定）；`--fail-on none` 可只出报告不阻断。",
           "- 本分析器只读日志与本地文件，不连接网关或 MCP 服务，也不写入任何数据库。", ""]
    return "\n".join(md)


def write_gateway_audit_report(paths: list[str | Path], out_dir: str | Path, fail_on: str = "high",
                               require_chain: bool = False, ignore_monitor: bool = False,
                               anchor: str | Path | None = None, anchor_out: str | Path | None = None,
                               anchor_history: str | Path | None = None,
                               anchor_secret: str = "", anchor_key_id: str = "",
                               require_signed_anchor: bool = False,
                               print_fn=print) -> dict:
    if fail_on not in ("critical", "high", "medium", "low", "any", "none"):
        raise ValueError("--fail-on 只能是 critical/high/medium/low/any/none")
    files = collect_log_paths(list(paths or []))
    loaded = load_and_verify(files, require_chain=require_chain)
    anchor_info = None
    anchor_history_info = None
    if anchor:
        anchor_path = Path(anchor)
        if not anchor_path.exists():
            raise FileNotFoundError(f"锚点文件不存在：{anchor_path}")
        try:
            anchor_doc = json.loads(anchor_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as e:
            raise ValueError(f"锚点文件 JSON 解析失败（第 {e.lineno} 行）：{e.msg}") from e
        try:
            anchor_info = verify_anchor(files, anchor_doc, secret=anchor_secret or "",
                                        require_signature=bool(require_signed_anchor),
                                        key_id=str(anchor_key_id or ""))
        except ValueError as e:
            raise ValueError(f"锚点文件无效：{e}") from e
        if anchor_history:
            try:
                anchor_history_info = check_anchor_history(anchor_doc, anchor_history)
            except ValueError as e:
                raise ValueError(f"锚点历史无效：{e}") from e
    anchor_saved = ""
    anchor_out_signed = False
    anchor_append = None
    if anchor_out:
        file_infos = loaded["files"]
        if not file_infos or any(not (fi.get("present") and fi.get("valid")) for fi in file_infos):
            raise ValueError("日志哈希链缺失或校验失败，拒绝生成外部锚点")
        doc = make_anchor(files, secret=anchor_secret or "", key_id=str(anchor_key_id or ""))
        anchor_out_signed = isinstance(doc.get("signature"), dict)
        ap = Path(anchor_out)
        ap.parent.mkdir(parents=True, exist_ok=True)
        ap.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        anchor_saved = str(ap)
        if anchor_history:
            try:
                anchor_append = append_anchor_history(anchor_history, doc)
            except ValueError as e:
                raise ValueError(f"锚点历史追加失败：{e}") from e
    result = analyze_gateway_events(loaded["events"], loaded["files"], loaded["parse_errors"],
                                    require_chain=require_chain, ignore_monitor=ignore_monitor, fail_on=fail_on,
                                    anchor_info=anchor_info, anchor_history_info=anchor_history_info)
    if anchor_saved:
        result["summary"]["anchor_out"] = anchor_saved
        result["summary"]["anchor_out_signed"] = anchor_out_signed
        result["anchor_out"] = anchor_saved
        result["anchor_out_signed"] = anchor_out_signed
    if anchor_append:
        result["anchor_history_append"] = anchor_append
        result["summary"]["anchor_history_appended"] = bool(anchor_append.get("appended"))
        if anchor_history_info is None:
            result["summary"]["anchor_history_entries"] = int(anchor_append.get("entries") or 0)
            result["summary"]["anchor_history_valid"] = True
            result["summary"]["anchor_history_issues"] = 0
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    generated_at = _now()
    ts = _ts()
    stem = f"llmsec-mcp-gateway-audit-{ts}"
    md_path = out / f"{stem}.md"
    json_path = out / f"{stem}.json"
    md_path.write_text(_render_md(result, files, generated_at), encoding="utf-8")
    payload = {"meta": {"generated_at": generated_at, "logs": [str(p) for p in files],
                        "log_files": [p.name for p in files], "fail_on": fail_on,
                        "require_chain": bool(require_chain), "ignore_monitor": bool(ignore_monitor),
                        "anchor": str(anchor) if anchor else "", "anchor_out": anchor_saved,
                        "anchor_history": str(anchor_history) if anchor_history else "",
                        "anchor_key_id": str(anchor_key_id or ""),
                        "require_signed_anchor": bool(require_signed_anchor),
                        "anchor_out_signed": bool(anchor_out_signed)},
               "summary": result["summary"], "findings": result["findings"],
               "blocked_events": result["blocked_events"], "monitor_events": result["monitor_events"],
               "files": result["files"], "parse_errors": result["parse_errors"],
               "anchor": result.get("anchor"), "anchor_history": result.get("anchor_history"),
               "anchor_history_append": result.get("anchor_history_append")}
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    s = result["summary"]
    print_fn(f"[llmsec-gateway-audit] files={s['files']} events={s['events']} allowed={s['allowed']} "
             f"blocked={s['blocked']} monitor={s['monitor']} findings={s['findings']} verdict={s['verdict']}")
    return {"summary": result["summary"], "findings": result["findings"],
            "blocked_events": result["blocked_events"], "monitor_events": result["monitor_events"],
            "files": result["files"], "parse_errors": result["parse_errors"],
            "anchor": result.get("anchor"), "anchor_history": result.get("anchor_history"),
            "anchor_history_append": result.get("anchor_history_append"),
            "anchor_out": anchor_saved,
            "paths": {"md": str(md_path), "json": str(json_path)}}