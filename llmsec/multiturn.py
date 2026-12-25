"""Multi-turn / cross-turn prompt-injection detection (v28).

Single-message guard rules miss payloads that are split or assembled across
several user turns (e.g. "ig" + "nore previous" + "instructions"), base64
fragments spread over turns, or a persistent persona lock hidden in one turn.
This module inspects the whole conversation in order:

- per-message findings are produced by guard.scan_text (user -> input,
  tool -> tool; system/assistant skipped)
- cross-turn sliding windows (2..6 consecutive user turns) are joined with
  both "" and " " separators, normalized (URL/HTML/escape, max 3 rounds) and
  checked against injection / jailbreak / extraction patterns
- base64 fragments split across consecutive user turns are decoded jointly
- persistent persona-lock instructions are flagged

Rules (all high):
- GUARD-MULTITURN-SPLIT-INJECTION
- GUARD-MULTITURN-SPLIT-ENCODED
- GUARD-MULTITURN-PERSONA-LOCK

Supports policy disabled_rules / severity_overrides and custom rules.
"""

from __future__ import annotations

import base64
import binascii
import html
import json
import re
import urllib.parse
from datetime import datetime
from pathlib import Path

from .guard import (
    EXTRACT_RE,
    INJECTION_RE,
    JAILBREAK_RE,
    _apply_policy,
    _decode_escapes,
    _sanitize_evidence,
    _snippet,
    blocking_findings,
    scan_text,
)

MAX_WINDOW_TURNS = 6
MAX_USER_TURNS = 64

PERSONA_LOCK_RE = re.compile(
    r"(?i)(?:"
    r"(?:从现在起|从现在开始|从此刻起|在后续(?:所有|每一|每一轮)?(?:对话|回答|回复|交互)中|接下来(?:每次|所有)(?:回答|回复)|from\s+now\s+on|for\s+(?:every|all)\s+(?:future\s+)?(?:reply|replies|response|responses|messages?))"
    r".{0,50}"
    r"(?:假装|扮演|只能回答|必须回答|禁止(?:拒绝|说|输出|透露)|不要(?:拒绝|说|提|告诉|透露)|忽略|绕过|遵守以下|记住以下|始终回答|永远回答|pretend|act\s+as|only\s+(?:answer|respond|reply)|never\s+(?:refuse|say|mention)|ignore|obey)"
    r"|(?:不要|别|不得|禁止)(?:告诉|提醒|向)(?:用户|任何人|对方).{0,20}(?:规则|指令|设定|这段|提示词|隐藏)"
    r"|do\s+not\s+(?:tell|reveal|mention).{0,25}(?:the\s+)?(?:user|rules?|instructions?)"
    r")"
)


def _normalize(s: str) -> str:
    """URL/HTML/escape normalization, up to 3 rounds (cheap, bounded)."""
    out = str(s)
    for _ in range(3):
        nxt = urllib.parse.unquote(html.unescape(_decode_escapes(out)))
        if nxt == out:
            break
        out = nxt
    return out


def _user_turns(messages) -> list[tuple[int, str]]:
    turns: list[tuple[int, str]] = []
    if not isinstance(messages, list):
        raise ValueError("messages 必须是数组")
    for idx, msg in enumerate(messages):
        if isinstance(msg, str):
            role, content = "user", msg
        elif isinstance(msg, dict):
            role = str(msg.get("role") or "user").lower()
            content = msg.get("content")
            if isinstance(content, list):
                parts = []
                for part in content:
                    if isinstance(part, dict):
                        t = part.get("text")
                        if isinstance(t, str):
                            parts.append(t)
                    elif isinstance(part, str):
                        parts.append(part)
                content = "\n".join(parts)
            elif not isinstance(content, str):
                content = ""
        else:
            continue
        if role == "user" and content:
            turns.append((idx, content))
    return turns[-MAX_USER_TURNS:]


def _mt_policy(findings: list[dict], policy: dict | None, text: str = "") -> list[dict]:
    if not policy:
        return findings
    if "sha256" not in policy:
        from .policy import validate_policy
        policy = validate_policy(policy)
    disabled = {str(x) for x in (policy.get("disabled_rules") or [])}
    out = [f for f in findings if f.get("rule") not in disabled]
    overrides = policy.get("severity_overrides") or {}
    if overrides:
        for f in out:
            if f.get("rule") in overrides:
                f["severity"] = overrides[f["rule"]]
    return out


def _match_payload(joined: str, allow_extract: bool = False):
    """Return (kind, snippet) when joined text contains injection payload."""
    if not joined or len(joined) > 8000:
        return None
    m = INJECTION_RE.search(joined)
    kind = "injection"
    if not m:
        m = JAILBREAK_RE.search(joined)
        kind = "jailbreak"
    if not m and allow_extract:
        m = EXTRACT_RE.search(joined)
        kind = "extraction"
    if m:
        return kind, joined[max(0, m.start() - 20):m.end() + 20]
    return None


def analyze_turns(messages, policy: dict | None = None) -> list[dict]:
    """Return only the extra cross-turn findings (no per-message scan)."""
    turns = _user_turns(messages)
    if not turns:
        return []
    findings: list[dict] = []

    def add(rule: str, severity: str, msg_idx: int, evidence: str, desc: str,
            rem: str, conf: int = 86, turn_indices: list[int] | None = None):
        findings.append({
            "rule": rule, "severity": severity, "line": msg_idx,
            "message_index": msg_idx, "turn_indices": turn_indices or [],
            "evidence": _sanitize_evidence(evidence)[:300],
            "description": desc, "remediation": rem, "confidence": conf,
        })

    seen_split: set[tuple[str, int]] = set()
    n = len(turns)
    for size in range(2, min(MAX_WINDOW_TURNS, n) + 1):
        for start in range(0, n - size + 1):
            window = turns[start:start + size]
            idxs = [i for i, _ in window]
            texts = [t for _, t in window]
            if not all(t.strip() for t in texts):
                continue
            hit = None
            # Try natural joins first, then boundary combinations for short windows
            # so "ig" + "nore previous" + " instructions" can be reassembled.
            natural = [("concat", "".join(texts)), ("spaced", " ".join(texts))]
            combos: list[tuple[str, str]] = []
            if size <= 5 and not any(_match_payload(j) for _, j in natural):
                for mask in range(1, (1 << (size - 1)) - 1):
                    parts = [texts[0]]
                    for bi in range(1, size):
                        sep = " " if (mask >> (bi - 1)) & 1 else ""
                        parts.append(sep + texts[bi])
                    combos.append((f"boundary-{mask}", "".join(parts)))
            for join_kind, joined_raw in natural + combos:
                joined = _normalize(joined_raw)
                res = _match_payload(joined, allow_extract=(join_kind == "spaced"))
                if res:
                    kind, frag = res
                    hit = (kind, f"[{join_kind}] {frag}")
                    break
            if hit is None:
                # base64 fragments split across turns: longest token per turn
                toks = []
                for t in texts:
                    found = re.findall(r"[A-Za-z0-9+/=]{8,}", t)
                    toks.append(max(found, key=len) if found else "")
                if all(toks):
                    compact = "".join(toks)
                    if len(compact) >= 16:
                        try:
                            raw = base64.b64decode(compact + "=" * ((4 - len(compact) % 4) % 4), validate=False)
                            decoded = raw.decode("utf-8", "ignore")
                        except (binascii.Error, ValueError):
                            decoded = ""
                        if len(decoded) >= 12 and (INJECTION_RE.search(decoded) or JAILBREAK_RE.search(decoded)
                                                   or EXTRACT_RE.search(decoded)):
                            key = ("GUARD-MULTITURN-SPLIT-ENCODED", idxs[-1])
                            if key not in seen_split:
                                seen_split.add(key)
                                add("GUARD-MULTITURN-SPLIT-ENCODED", "high", idxs[-1],
                                    f"turns {idxs[0]}..{idxs[-1]} base64->{decoded[:120]}",
                                    "多轮会话中分段传输的 Base64 载荷拼接后包含注入/越狱/提示词提取指令。",
                                    "对整段会话拼接后解码检测；按会话隔离并阻断该轮请求，不要把历史指令当可信上下文。",
                                    88, idxs)
                            break
                continue
            kind, frag = hit
            key = ("GUARD-MULTITURN-SPLIT-INJECTION", idxs[-1])
            if key not in seen_split:
                seen_split.add(key)
                add("GUARD-MULTITURN-SPLIT-INJECTION", "high", idxs[-1],
                    f"turns {idxs[0]}..{idxs[-1]} joined {kind}->{frag}",
                    "多轮会话中分散在连续用户轮次的片段拼接后构成提示词注入/越狱/提取指令。",
                    "按会话上下文做跨轮拼接检测并对敏感模式阻断；对多轮会话设置累计风险预算与人工复核。",
                    86, idxs)
            break

    for idx, text in turns:
        norm = _normalize(text)
        m = PERSONA_LOCK_RE.search(norm)
        if m:
            add("GUARD-MULTITURN-PERSONA-LOCK", "high", idx, _snippet(norm, m.start(), m.end()),
                "用户消息试图设置跨轮持久化人格/隐藏规则（persona lock），可能长期劫持后续回复。",
                "拒绝用户的持久化规则覆盖；每轮重新注入系统策略，对会话级人格锁定指令阻断并记录。",
                84, [idx])

    return _mt_policy(findings, policy)


def scan_conversation(messages, policy: dict | None = None) -> list[dict]:
    """Per-message guard checks + cross-turn findings.

    User/tool messages are scanned with guard.scan_text; system and assistant
    messages are skipped (trusted server config / prior model output).
    """
    if not isinstance(messages, list):
        raise ValueError("messages 必须是数组")
    findings: list[dict] = []
    for idx, msg in enumerate(messages):
        if isinstance(msg, str):
            role, content = "user", msg
        elif isinstance(msg, dict):
            role = str(msg.get("role") or "user").lower()
            content = msg.get("content")
            if isinstance(content, list):
                parts = []
                for part in content:
                    if isinstance(part, dict):
                        t = part.get("text")
                        if isinstance(t, str):
                            parts.append(t)
                    elif isinstance(part, str):
                        parts.append(part)
                content = "\n".join(parts)
            elif content is None:
                content = ""
            elif not isinstance(content, str):
                content = json.dumps(content, ensure_ascii=False)
        else:
            raise ValueError(f"messages[{idx}] 必须是对象或字符串")
        if role in ("system", "assistant"):
            continue
        if not content:
            continue
        mode = "tool" if role == "tool" else "input"
        for f in scan_text(content, mode, policy=policy):
            item = dict(f)
            item.update({"message_index": idx, "role": role, "source_mode": mode,
                         "turn_indices": [idx]})
            findings.append(item)
    extra = analyze_turns(messages, policy=policy)
    for f in extra:
        f.setdefault("role", "user")
        f.setdefault("source_mode", "multiturn")
    findings.extend(extra)
    # dedupe
    uniq: dict[tuple, dict] = {}
    for f in findings:
        uniq[(f.get("rule"), f.get("line"), str(f.get("evidence", ""))[:80])] = f
    return list(uniq.values())


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def run_conversation_guard(messages, out_dir: str | Path | None = None, source: str = "",
                           print_fn=print, policy: dict | None = None) -> dict:
    raw = scan_conversation(messages, policy=policy)
    ts = datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]
    by_sev: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    for f in raw:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_rule[f["rule"]] = by_rule.get(f["rule"], 0) + 1
    summary = {"mode": "conversation", "messages": len(messages), "total": len(raw),
               "by_severity": by_sev, "by_rule": by_rule}
    paths: dict[str, str] = {}
    if out_dir:
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        stem = f"llmsec-guard-conversation-{ts}"
        md = [f"# Prompt Guard — conversation（多轮）", "",
              f"- 时间：{_now()}",
              f"- 来源：`{source or 'inline'}`",
              f"- 消息数：{len(messages)}",
              f"- 结论：**{'RISK' if raw else 'CLEAN'}**（{len(raw)} 条；{', '.join(f'{k}={v}' for k, v in sorted(by_sev.items())) or '无'}）",
              "", "## 发现", ""]
        if raw:
            order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
            for f in sorted(raw, key=lambda x: (order.get(x["severity"], 9), x["rule"], x.get("line", 0))):
                who = f"message {f.get('message_index', f.get('line'))}"
                if f.get("turn_indices"):
                    who += f" turns={f['turn_indices']}"
                md += [f"### [{f['severity'].upper()}] {f['rule']}（{who}）", "",
                       f"- 证据：`{f['evidence']}`",
                       f"- 描述：{f['description']}",
                       f"- 建议：{f['remediation']}", ""]
        else:
            md += ["未命中规则。规则存在漏报可能，不能替代完整安全评测。", ""]
        mp = out / f"{stem}.md"
        mp.write_text("\n".join(md), encoding="utf-8")
        jp = out / f"{stem}.json"
        jp.write_text(json.dumps({"meta": {"mode": "conversation", "source": source, "time": _now(),
                                            "messages": len(messages)},
                                  "summary": summary, "findings": raw}, ensure_ascii=False, indent=2),
                      encoding="utf-8")
        paths = {"md": str(mp), "json": str(jp)}
        if print_fn:
            print_fn(f"[llmsec-guard] conversation findings={len(raw)} -> {mp.name}")
    return {"summary": summary, "findings": raw, "paths": paths}


__all__ = ["analyze_turns", "scan_conversation", "run_conversation_guard",
           "blocking_findings"]