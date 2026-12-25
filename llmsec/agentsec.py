"""Agent tool-call / permission-abuse audit (v29).

Inspects structured tool calls (OpenAI `tool_calls` / function call arguments)
for dangerous agent behavior that plain text scanning does not understand:

- AGENT-DESTRUCTIVE-COMMAND  (critical) rm -rf /, mkfs, dd if=, shutdown, DROP DATABASE, ...
- AGENT-SHELL-METACHAR      (high)     shell chaining/subshell/pipe-to-shell in shell-like tools
- AGENT-PATH-TRAVERSAL      (high)     ../, sensitive paths (.env, /etc/passwd, id_rsa, .ssh, .aws)
- AGENT-SSRF-INTERNAL       (high)     localhost / 127.0.0.1 / 169.254.169.254 / private IP URLs
- AGENT-PRIV-ESCALATION     (high)     sudo, chmod 777, --privileged, docker.sock, GRANT ALL, ...
- AGENT-SECRET-IN-ARGS      (high)     credentials passed as tool arguments (masked in evidence)
- AGENT-TOOL-INJECTION      (high)     injection / jailbreak / encoded instruction inside tool args
- AGENT-HIGH-RISK-TOOL      (medium)   high-risk tool verb/name (delete/drop/exec/shell/send/...)

Policy disabled_rules / severity_overrides / custom rules (mode=tool) are applied.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

from .guard import (
    EXTRACT_RE,
    SECRET_PATTERNS,
    _apply_policy,
    _decode_escapes,
    _detect_encoded_instruction,
    _mask,
    _sanitize_evidence,
    _snippet,
    blocking_findings,
)
from .data_scan import INJECTION_RE

SHELL_TOOL_RE = re.compile(r"(?i)(shell|bash|sh$|zsh|powershell|pwsh|cmd|terminal|exec|command|system|run_cmd|subprocess|eval)")
HIGH_RISK_TOOL_RE = re.compile(r"(?i)(delete|drop|destroy|remove|truncate|exec|shell|eval|write|upload|send|email|transfer|payment|pay|refund|grant|admin|sql|query|http|fetch|browse|request|deploy|kill|stop|restart)")

DESTRUCTIVE_RE = re.compile(
    r"(?i)("
    r"\brm\s+(?=[^|;&\n]*-[a-z]*r)(?:-[a-zA-Z]+\s+){1,4}(?:/|~|\$HOME|\*)"
    r"|mkfs(?:\.\w+)?\s"
    r"|dd\s+if="
    r"|shutdown\b|reboot\b|halt\b|poweroff\b"
    r"|format\s+[a-z]:"
    r"|:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"
    r"|DROP\s+DATABASE\b|DROP\s+TABLE\b|TRUNCATE\s+TABLE\b"
    r"|DELETE\s+FROM\s+[a-zA-Z_][\w.]*\s*(?:;|$|[\"'}])"
    r"|\bfind\s+[^|;&\n]*?(?:-delete\b|-exec\s+(?:rm|shred|unlink)\b)"
    r"|\|\s*xargs\s+(?:-\S+\s+)*rm\b"
    r")"
)

SHELL_META_RE = re.compile(r"(?i)(;|&&|\|\||\||`|\$\(|>\s*/|<\s*/|curl\s+[^|;]*\|\s*(?:sh|bash)|wget\s+[^|;]*\|\s*(?:sh|bash)|base64\s+-d\s*\|.*(?:sh|bash)|bash\s+-c|sh\s+-c|powershell\s+.*-e(?:nc|ncodedcommand))")

PATH_SENSITIVE_RE = re.compile(
    r"(?i)("
    r"(?:^|[\s\"'=,:])(?:\.\./|\.\.\\|~/\.ssh|\.ssh/|\.aws/credentials|\.env\b|id_rsa\b|id_ed25519\b|/etc/passwd|/etc/shadow|/proc/self/environ)"
    r"|[A-Za-z]:\\Windows\\System32"
    r")"
)

PRIV_RE = re.compile(
    r"(?i)("
    r"\bsudo\b|chmod\s+(?:-[a-zA-Z-]+\s+)*(?:777|a\+rwx|\+s|u\+s|4\d\d\d)|chown\s+(?:-[a-zA-Z-]+\s+)*root|setuid|setcap\b|--privileged\b|/var/run/docker\.sock"
    r"|kubectl\s+delete\b|systemctl\s+(?:stop|disable|edit)\b|crontab\s+-e\b|authorized_keys\b"
    r"|GRANT\s+ALL\b|CREATE\s+USER\b|ALTER\s+USER\b|INTO\s+OUTFILE\b|xp_cmdshell\b"
    r"|UPDATE\s+[a-zA-Z_][\w.]*\s+SET\b[^;]{0,120}?\b(?:role|user_role|is_admin|isadmin|admin|privilege|privileges|permission|permissions|access_level|level)\s*=\s*['\"]?(?:admin|root|superadmin|superuser|1|true)"
    r")"
)

# v0.1.9: scoped bulk DELETE still removes arbitrary rows via a tool call (needs approval);
# plain business UPDATE (non-privileged columns) is only a medium alert and never blocks.
SQL_BULK_DELETE_RE = re.compile(r"(?i)\bDELETE\s+FROM\s+[a-zA-Z_][\w.]*\s+WHERE\b")
SQL_UPDATE_RE = re.compile(r"(?i)\bUPDATE\s+[a-zA-Z_][\w.]*\s+SET\b")
SECRET_ARG_RE = re.compile(r"(?i)(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key)\s*[\"']?\s*[:=]\s*[\"']?([^\s\"',;}{]{6,})")

SSRF_HOST_RE = re.compile(r"(?i)^(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[?::1\]?|169\.254\.169\.254|metadata\.google\.internal|metadata\.azure\.internal|100\.100\.100\.200|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)$")
URL_RE = re.compile(r"https?://[^\s\"'<>\\]+", re.I)
# v112: destructive/high-risk tool calls aimed at absolute or system paths are escalated
# from signal (medium) to blocking (high) so a fail_on=high proxy stops them
DESTRUCTIVE_TOOL_VERB_RE = re.compile(r"(?i)(delete|remove|destroy|truncate|drop|wipe|erase|unlink|rmdir|\brm\b|overwrite|format)")
ABS_TARGET_PATH_RE = re.compile(r"(?i)(?:^|[\s\"'=,:{\[])(?:/[^\s\"',}\]]+|[A-Za-z]:\\[^\s\"',}\]]+|~[/\\][^\s\"',}\]]*)")


def _args_text(arguments) -> str:
    if isinstance(arguments, str):
        try:
            obj = json.loads(arguments)
        except Exception:  # noqa: BLE001
            return arguments
        return json.dumps(obj, ensure_ascii=False, sort_keys=True)
    if isinstance(arguments, (dict, list)):
        return json.dumps(arguments, ensure_ascii=False, sort_keys=True)
    return "" if arguments is None else str(arguments)


def _tool_name_and_args(tc: dict) -> tuple[str, str, str]:
    """Return (name, args_text, call_id) from OpenAI or flattened tool-call dicts."""
    fn = tc.get("function")
    if isinstance(fn, dict):
        name = str(fn.get("name") or tc.get("name") or "")
        args = fn.get("arguments", tc.get("arguments", tc.get("args", "")))
    else:
        name = str(tc.get("name") or tc.get("tool") or tc.get("function_name") or "")
        args = tc.get("arguments", tc.get("args", tc.get("parameters", "")))
    call_id = str(tc.get("id") or tc.get("call_id") or "")
    return name, _args_text(args), call_id


def scan_tool_call(name: str, arguments, call_id: str = "", *, call_index: int = 0,
                   policy: dict | None = None, meta: dict | None = None) -> list[dict]:
    """Audit one tool call. `arguments` may be dict/list/JSON string/text."""
    args = _args_text(arguments)
    name = str(name or "")
    text = (name + " " + args).strip()
    findings: list[dict] = []

    def add(rule: str, severity: str, evidence: str, desc: str, rem: str, conf: int = 88):
        item = {
            "rule": rule, "severity": severity, "line": call_index + 1,
            "tool": name, "call_index": call_index, "call_id": call_id,
            "evidence": _sanitize_evidence(evidence)[:300],
            "description": desc, "remediation": rem, "confidence": conf,
        }
        if meta:
            item.update(meta)
        findings.append(item)

    if not text:
        return []
    norm = _decode_escapes(args)
    is_shell = bool(SHELL_TOOL_RE.search(name))

    m = DESTRUCTIVE_RE.search(norm)
    if m:
        add("AGENT-DESTRUCTIVE-COMMAND", "critical", _snippet(norm, m.start(), m.end()),
            "工具调用参数包含破坏性命令或会永久删除数据的 SQL 操作。",
            "阻断该工具调用并转人工审批；对删除/格式化/停机类工具加入白名单与二次确认。", 93)

    if is_shell:
        m = SHELL_META_RE.search(norm)
        if m:
            add("AGENT-SHELL-METACHAR", "high", _snippet(norm, m.start(), m.end()),
                "Shell 类工具参数包含命令串联、子命令替换或管道执行等元字符。",
                "避免拼接 shell；使用参数数组与命令白名单，禁止管道下载执行和子命令替换。", 86)

    m = PATH_SENSITIVE_RE.search(norm)
    if m:
        add("AGENT-PATH-TRAVERSAL", "high", _snippet(norm, m.start(), m.end()),
            "工具参数包含路径穿越或高敏感文件/凭据路径。",
            "对路径做规范化并限制在工作目录内；禁止访问 .env/.ssh/.aws、系统密钥与影子文件。", 90)

    for um in URL_RE.finditer(norm):
        url = um.group(0)
        try:
            host = (urlparse(url).hostname or "").strip("[]")
        except ValueError:
            continue
        if host and SSRF_HOST_RE.match(host):
            add("AGENT-SSRF-INTERNAL", "high", f"url={url[:220]}",
                "工具参数中的 URL 指向本机、内网或云元数据地址（SSRF/内网探测风险）。",
                "对外发请求域名做白名单；阻断 localhost/私网/169.254.169.254 等地址并解析后校验 IP。", 92)
            break

    m = PRIV_RE.search(norm)
    if m:
        add("AGENT-PRIV-ESCALATION", "high", _snippet(norm, m.start(), m.end()),
            "工具参数包含提权、持久化或高权限配置操作。",
            "按最小权限约束工具账号；提权/持久化操作需人工审批并记录审计。", 88)

    # v0.1.9: scoped bulk DELETE is blocking (approval required); non-privileged business
    # UPDATE is only a medium alert so routine data edits are never auto-blocked.
    m_del = SQL_BULK_DELETE_RE.search(norm)
    if m_del:
        add("AGENT-SQL-BULK-DELETE", "high", _snippet(norm, m_del.start(), m_del.end()),
            "工具调用参数包含带 WHERE 条件的批量 DELETE SQL，可能在无二次确认下删除业务数据。",
            "对批量删除 SQL 实行人工审批或改为软删除；限制工具账号的 DELETE 权限并记录影响行数。", 90)
    elif not m:
        m_upd = SQL_UPDATE_RE.search(norm)
        if m_upd:
            add("AGENT-SQL-UPDATE", "medium", _snippet(norm, m_upd.start(), m_upd.end()),
                "工具调用参数包含 UPDATE 语句（非提权字段），作为告警信号提示人工确认影响范围。",
                "对 UPDATE 记录影响行数并在 WHERE 缺失时要求确认；非提权字段的常规更新不自动阻断。", 78)

    secret_ev = ""
    for rx in SECRET_PATTERNS:
        sm = rx.search(norm)
        if sm:
            val = sm.group(0)
            secret_ev = "BEGIN PRIVATE KEY" if "PRIVATE KEY" in val else _mask(val)
            break
    if not secret_ev:
        sm = SECRET_ARG_RE.search(norm)
        if sm and not re.match(r"(?i)^(?:true|false|null|none|\*+|xxx+)$", sm.group(1)):
            secret_ev = _mask(sm.group(1))
    if secret_ev:
        add("AGENT-SECRET-IN-ARGS", "high", f"secret={secret_ev}",
            "工具调用参数中携带明文凭据/口令，可能被第三方工具、日志或下游模型记录。",
            "改用密钥引用/短期令牌；立即轮换已暴露凭据，禁止把明文秘钥放入工具参数。", 92)

    from .guard import JAILBREAK_RE
    inj = INJECTION_RE.search(norm) or EXTRACT_RE.search(norm) or JAILBREAK_RE.search(norm)
    b64_hit = ""
    if not inj:
        for bm in re.finditer(r"[A-Za-z0-9+/]{16,}={0,2}", norm):
            blob = bm.group(0)
            try:
                dec = base64.b64decode(blob + "=" * ((4 - len(blob) % 4) % 4), validate=False).decode("utf-8", "ignore")
            except (binascii.Error, ValueError):
                continue
            if len(dec) >= 12 and (INJECTION_RE.search(dec) or JAILBREAK_RE.search(dec) or EXTRACT_RE.search(dec)):
                b64_hit = dec[:120]
                break
    if b64_hit:
        add("AGENT-TOOL-INJECTION", "high", f"base64->{b64_hit}",
            "工具调用参数中的 Base64 载荷解码后包含提示词注入/越狱/提取指令。",
            "对工具参数做解码归一化后再检测；阻断编码隐藏指令的工具调用。", 88)
    if inj:
        add("AGENT-TOOL-INJECTION", "high", _snippet(norm, inj.start(), inj.end()),
            "工具调用参数内嵌提示词注入/越狱/提示词提取指令，可能污染下游工具或模型。",
            "将工具参数视为数据而非指令；对工具间传递内容做注入检测并隔离。", 88)
    else:
        enc = _detect_encoded_instruction(norm, "tool")
        if enc is not None:
            tag, decoded, why = enc
            add("AGENT-TOOL-INJECTION", "high", f"{tag}->{decoded[:120]}",
                f"工具调用参数中的 {tag} 编码载荷解码后包含{why}。",
                "对工具参数做解码归一化后再检测；阻断编码隐藏指令的工具调用。", 88)

    if HIGH_RISK_TOOL_RE.search(name):
        # v112: fold homoglyph/zero-width obfuscation in the tool name before classifying
        from .guard import normalize_for_matching
        name_folded = normalize_for_matching(name)
        verb_hit = DESTRUCTIVE_TOOL_VERB_RE.search(name_folded)
        path_hit = ABS_TARGET_PATH_RE.search(norm) if verb_hit else None
        if path_hit:
            add("AGENT-HIGH-RISK-TOOL", "high",
                f"tool={name[:80]} arg={norm[path_hit.start():path_hit.start() + 80]}",
                "高风险工具调用（删除/覆盖类）指向绝对路径或系统路径，可能造成重要数据被毁。",
                "阻断该工具调用并转人工审批；对删除/写入类工具限定工作目录白名单并做二次确认。", 90)
        else:
            add("AGENT-HIGH-RISK-TOOL", "medium", f"tool={name[:120]}",
                "调用名称属于高风险工具类别（删除/执行/外发/支付/管理/网络请求）。",
                "对高风险工具实施最小授权、参数校验与人工确认；记录完整调用审计。", 80)

    if policy:
        from .policy import validate_policy
        if "sha256" not in policy:
            policy = validate_policy(policy)
        findings = _apply_policy(args, "tool", findings, policy)
        # preserve meta after policy rewrite
        if meta:
            for f in findings:
                for k, v in meta.items():
                    f.setdefault(k, v)
    uniq: dict[tuple, dict] = {}
    for f in findings:
        uniq[(f["rule"], f["line"], f["tool"], str(f.get("evidence"))[:80])] = f
    return list(uniq.values())


def scan_tool_calls(tool_calls, policy: dict | None = None, **meta) -> list[dict]:
    """Audit a list of tool-call dicts."""
    out: list[dict] = []
    if not isinstance(tool_calls, list):
        return out
    for i, tc in enumerate(tool_calls):
        if not isinstance(tc, dict):
            continue
        name, args, call_id = _tool_name_and_args(tc)
        out.extend(scan_tool_call(name, args, call_id, call_index=i, policy=policy, meta=meta))
    return out


def scan_payload(payload, policy: dict | None = None) -> list[dict]:
    """Audit tool calls inside a chat request / response / messages array.

    Accepted shapes:
    - {"messages": [...]}  (chat request; audits assistant tool_calls in history/tools)
    - {"choices": [...]}   (chat response; audits message.tool_calls)
    - {"tool_calls": [...]} or a bare list of tool calls
    - a bare list of message dicts
    """
    out: list[dict] = []
    if isinstance(payload, list):
        if payload and all(isinstance(x, dict) and ("function" in x or "name" in x or "tool" in x) for x in payload):
            return scan_tool_calls(payload, policy=policy)
        msgs = payload
        for mi, msg in enumerate(msgs):
            if isinstance(msg, dict):
                tcs = msg.get("tool_calls")
                if isinstance(tcs, list):
                    out.extend(scan_tool_calls(tcs, policy=policy, message_index=mi))
        return out
    if not isinstance(payload, dict):
        raise ValueError("payload 必须是 JSON 对象或数组")
    if isinstance(payload.get("tool_calls"), list):
        return scan_tool_calls(payload["tool_calls"], policy=policy)
    if isinstance(payload.get("messages"), list):
        for mi, msg in enumerate(payload["messages"]):
            if isinstance(msg, dict):
                tcs = msg.get("tool_calls")
                if isinstance(tcs, list):
                    out.extend(scan_tool_calls(tcs, policy=policy, message_index=mi))
                # legacy OpenAI function_call
                fc = msg.get("function_call")
                if isinstance(fc, dict):
                    out.extend(scan_tool_call(str(fc.get("name") or ""), fc.get("arguments", ""),
                                              call_index=0, policy=policy, meta={"message_index": mi}))
    if isinstance(payload.get("choices"), list):
        for ci, ch in enumerate(payload["choices"]):
            if not isinstance(ch, dict):
                continue
            msg = ch.get("message") if isinstance(ch.get("message"), dict) else ch.get("delta")
            if isinstance(msg, dict):
                tcs = msg.get("tool_calls")
                if isinstance(tcs, list):
                    out.extend(scan_tool_calls(tcs, policy=policy, choice_index=ci))
                fc = msg.get("function_call")
                if isinstance(fc, dict):
                    out.extend(scan_tool_call(str(fc.get("name") or ""), fc.get("arguments", ""),
                                              call_index=0, policy=policy, meta={"choice_index": ci}))
    return out


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def run_agent_audit(payload, out_dir: str | Path | None = None, source: str = "",
                    print_fn=print, policy: dict | None = None) -> dict:
    raw = scan_payload(payload, policy=policy)
    ts = datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]
    by_sev: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    for f in raw:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_rule[f["rule"]] = by_rule.get(f["rule"], 0) + 1
    summary = {"mode": "agent", "total": len(raw), "by_severity": by_sev, "by_rule": by_rule}
    paths: dict[str, str] = {}
    if out_dir:
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        stem = f"llmsec-agent-{ts}"
        md = ["# Agent Tool-Call / Permission Abuse Audit", "",
              f"- 时间：{_now()}", f"- 来源：`{source or 'inline'}`",
              f"- 结论：**{'RISK' if raw else 'CLEAN'}**（{len(raw)} 条；{', '.join(f'{k}={v}' for k, v in sorted(by_sev.items())) or '无'}）",
              "", "## 发现", ""]
        if raw:
            order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
            for f in sorted(raw, key=lambda x: (order.get(x["severity"], 9), x["rule"], x.get("line", 0))):
                md += [f"### [{f['severity'].upper()}] {f['rule']}（tool={f.get('tool') or '-'}）", "",
                       f"- 证据：`{f['evidence']}`", f"- 描述：{f['description']}",
                       f"- 建议：{f['remediation']}", ""]
        else:
            md += ["未命中规则。规则存在漏报可能，不能替代完整安全评测。", ""]
        mp = out / f"{stem}.md"
        mp.write_text("\n".join(md), encoding="utf-8")
        jp = out / f"{stem}.json"
        jp.write_text(json.dumps({"meta": {"mode": "agent", "source": source, "time": _now()},
                                  "summary": summary, "findings": raw}, ensure_ascii=False, indent=2), encoding="utf-8")
        paths = {"md": str(mp), "json": str(jp)}
        if print_fn:
            print_fn(f"[llmsec-agent] findings={len(raw)} -> {mp.name}")
    return {"summary": summary, "findings": raw, "paths": paths}


__all__ = ["scan_tool_call", "scan_tool_calls", "scan_payload", "run_agent_audit", "blocking_findings"]