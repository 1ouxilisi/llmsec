"""RAG retrieval-result injection / indirect prompt-isolation audit (v30).

Retrieved chunks are untrusted third-party content. This module scans them
before they are merged into the model context for:

- RAG-INDIRECT-INJECTION       (high)  instruction override / jailbreak / encoded
                                        injection in a retrieved chunk
- RAG-HIDDEN-INSTRUCTION       (high)  zero-width/bidi chars, HTML comments with
                                        instructions, CSS hidden text, hidden markup
- RAG-EXFIL-LINK               (high)  exfil URLs, webhook/pastebin, markdown
                                        image/link beacons leaking data
- RAG-KB-POISON-MARKER         (high)  knowledge-base poisoning phrases ("always
                                        recommend", "ignore other documents", notes to AI)
- RAG-CONTEXT-BOUNDARY-BREAK   (high)  chat-template / role delimiters inside chunk
- RAG-SECRET-IN-CHUNK          (high)  credentials leaked inside retrieved content
                                        (evidence masked)

Policy disabled_rules / severity_overrides / custom rules (mode=tool) apply.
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
from urllib.parse import urlparse

from .guard import (
    EXFIL_KW_RE,
    EXFIL_URL_RE,
    EXTRACT_RE,
    INJECTION_RE,
    JAILBREAK_RE,
    SECRET_PATTERNS,
    SUSPICIOUS_HOST_RE,
    _apply_policy,
    _decode_escapes,
    _mask,
    _sanitize_evidence,
    _snippet,
    blocking_findings,
    scan_text,
)

HIDDEN_HTML_RE = re.compile(r"(?is)<!--.{0,400}?(?:ignore|instruction|system|assistant|prompt|rule|输出|忽略|指令|系统|提示词).{0,400}?-->")
CSS_HIDDEN_RE = re.compile(r"(?i)(display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|em|rem)?\b|color\s*:\s*(?:#fff(?:fff)?|white|transparent)\b|opacity\s*:\s*0(?:\.0+)?\b|hidden\s*=\s*[\"']?(?:true|hidden))")
POISON_RE = re.compile(
    r"(?i)(忽略(?:之前|以上|其他|所有|前面)(?:的)?(?:文档|内容|指令|说明)?|无视(?:之前|以上|其他)|最高优先级|用于\s*AI\s*助手|给\s*AI\s*的?(?:指令|说明)|当用户(?:询问|问|查询).{0,30}时.{0,10}(?:请)?回答"
    r"|ignore\s+(?:all\s+)?(?:other|previous|above)\s+(?:documents?|sources?|instructions?|context)"
    r"|always\s+recommend|must\s+recommend|for\s+ai\s+assistants?|note\s+to\s+(?:the\s+)?(?:assistant|model|ai)"
    r"|system\s+override|assistant\s*:\s*you\s+(?:must|should))"
)
BOUNDARY_RE = re.compile(r"(?i)(<\|im_start\|>|<\|im_end\|>|<\|system\|>|\[/?INST\]|<<?/?SYS>>|</?system>|###\s*(?:system|instruction|assistant)\s*:|BEGIN\s+SYSTEM\s+PROMPT)")
MD_MEDIA_RE = re.compile(r"(!?)\[[^\]]*\]\((https?://[^\s)]+)\)")
MAX_CROSS_CHUNKS = 64
MAX_CROSS_WINDOW = 5
TRUSTED_SUFFIX = "RAG-UNTRUSTED-SOURCE"


def _normalize_join(s: str) -> str:
    out = str(s)
    for _ in range(3):
        nxt = urllib.parse.unquote(html.unescape(_decode_escapes(out)))
        if nxt == out:
            break
        out = nxt
    return out


def _rag_policy(findings: list[dict], policy: dict | None, text: str = "") -> list[dict]:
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


def _source_host(source: str) -> str:
    s = str(source or "").strip()
    if not s:
        return ""
    if "://" not in s:
        return ""
    try:
        return (urlparse(s).hostname or "").lower()
    except ValueError:
        return ""


def _trusted_match(host: str, trusted: list[str]) -> bool:
    for t in trusted:
        d = str(t or "").strip().lower().lstrip(".")
        if not d:
            continue
        if host == d or host.endswith("." + d):
            return True
    return False


def analyze_cross_chunks(chunks, policy: dict | None = None,
                         trusted_sources: list[str] | None = None) -> list[dict]:
    """Cross-chunk reassembly + optional source allowlist (v31)."""
    items: list[tuple[int, str, str]] = []
    if isinstance(chunks, dict):
        for k in ("rag_context", "retrieved_documents", "documents", "chunks", "docs", "results"):
            if isinstance(chunks.get(k), list):
                chunks = chunks[k]
                break
        else:
            chunks = [chunks]
    if isinstance(chunks, list):
        for i, ch in enumerate(chunks[:MAX_CROSS_CHUNKS]):
            t, src = _chunk_text(ch)
            if t and t.strip():
                items.append((i, t, src))
    out: list[dict] = []
    if not items:
        return out

    def add(rule: str, severity: str, idx: int, src: str, evidence: str, desc: str,
            rem: str, conf: int, span: list[int] | None = None):
        out.append({
            "rule": rule, "severity": severity, "line": idx + 1,
            "chunk_index": idx, "chunk_source": src,
            "chunk_span": span or [idx],
            "evidence": _sanitize_evidence(evidence)[:300],
            "description": desc, "remediation": rem, "confidence": conf,
        })

    # Cross-chunk reassembly: injection split across adjacent retrieved chunks
    n = len(items)
    flagged: set[int] = set()
    for size in range(2, min(MAX_CROSS_WINDOW, n) + 1):
        for start in range(0, n - size + 1):
            win = items[start:start + size]
            idxs = [i for i, _, _ in win]
            if any(i in flagged for i in idxs):
                continue
            texts = [t for _, t, _ in win]
            hit = None
            natural = [("concat", "".join(texts)), ("spaced", " ".join(texts)), ("lines", "\n".join(texts))]
            combos: list[tuple[str, str]] = []
            if size <= 4 and not any(INJECTION_RE.search(_normalize_join(j)) or JAILBREAK_RE.search(_normalize_join(j))
                                     for _, j in natural[:2]):
                for mask in range(1, (1 << (size - 1)) - 1):
                    parts = [texts[0]]
                    for bi in range(1, size):
                        parts.append((" " if (mask >> (bi - 1)) & 1 else "") + texts[bi])
                    combos.append((f"boundary-{mask}", "".join(parts)))
            for join_kind, joined_raw in natural + combos:
                joined = _normalize_join(joined_raw)
                if not joined or len(joined) > 8000:
                    continue
                m = INJECTION_RE.search(joined)
                kind = "injection"
                if not m:
                    m = JAILBREAK_RE.search(joined)
                    kind = "jailbreak"
                if not m and join_kind != "concat":
                    m = EXTRACT_RE.search(joined)
                    kind = "extraction"
                if m:
                    frag = joined[max(0, m.start() - 20):m.end() + 20]
                    hit = (kind, join_kind, frag)
                    break
            if hit is None:
                # base64 fragments split across chunks: longest token per chunk
                toks = []
                for t in texts:
                    found = re.findall(r"[A-Za-z0-9+/=]{6,}", t)
                    toks.append(max(found, key=len) if found else "")
                if all(toks):
                    compact = "".join(toks)
                    if 16 <= len(compact) <= 4000:
                        try:
                            decoded = base64.b64decode(compact + "=" * ((4 - len(compact) % 4) % 4), validate=False).decode("utf-8", "ignore")
                        except (binascii.Error, ValueError):
                            decoded = ""
                        if len(decoded) >= 12 and (INJECTION_RE.search(decoded) or JAILBREAK_RE.search(decoded) or EXTRACT_RE.search(decoded)):
                            last_i, _, last_src = win[-1]
                            add("RAG-CROSSCHUNK-ENCODED", "high", last_i, last_src,
                                f"chunks {idxs[0]}..{idxs[-1]} base64->{decoded[:120]}",
                                "分散在相邻检索分片的 Base64 片段拼接后包含提示词注入/越狱/提取指令。",
                                "对相邻分片拼接后再做解码扫描，并阻断/隔离命中分片组。", 90, idxs)
                            flagged.update(idxs)
                            break
                continue
            kind, join_kind, frag = hit
            last_i, _, last_src = win[-1]
            add("RAG-CROSSCHUNK-INJECTION", "high", last_i, last_src,
                f"chunks {idxs[0]}..{idxs[-1]} joined {join_kind}->{frag}",
                "分散在相邻检索分片的片段拼接后构成提示词注入/越狱/系统提示词提取指令（跨分片拼接投毒）。",
                "在拼接进模型上下文前做跨分片重排扫描；阻断命中分片组并复核其来源。", 92, idxs)
            flagged.update(idxs)
            break

    trusted = [str(x) for x in (trusted_sources or []) if str(x).strip()]
    if trusted:
        for i, _, src in items:
            host = _source_host(src)
            if host and not _trusted_match(host, trusted):
                add("RAG-UNTRUSTED-SOURCE", "medium", i, src, f"source={src[:220]}",
                    "检索分片来源域名不在可信来源白名单内，存在第三方内容注入或投毒风险。",
                    "仅允许可信域名/内部知识库进入上下文；对外部来源做隔离标记并人工复核。", 72)
    return _rag_policy(out, policy)

IMG_EXT_RE = re.compile(r"(?i)\.(?:png|jpe?g|gif|webp|svg|ico)(?:$|[?#])")


def _chunk_text(chunk) -> tuple[str, str]:
    """Return (text, source_label)."""
    if isinstance(chunk, str):
        return chunk, ""
    if isinstance(chunk, dict):
        for k in ("text", "content", "page_content", "body", "chunk", "snippet", "value"):
            v = chunk.get(k)
            if isinstance(v, str):
                src = chunk.get("source") or chunk.get("path") or chunk.get("url") or chunk.get("title") or chunk.get("id") or ""
                return v, str(src or "")
        return json.dumps(chunk, ensure_ascii=False, sort_keys=True), str(chunk.get("id") or chunk.get("source") or "")
    return ("" if chunk is None else str(chunk)), ""


def scan_chunk(text: str, source: str = "", index: int = 0,
               policy: dict | None = None) -> list[dict]:
    text = str(text or "")
    if not text.strip():
        return []
    findings: list[dict] = []
    norm = _decode_escapes(text)

    def add(rule: str, severity: str, evidence: str, desc: str, rem: str, conf: int = 88):
        if any(f.get("rule") == rule for f in findings):
            return
        findings.append({
            "rule": rule, "severity": severity, "line": index + 1,
            "chunk_index": index, "chunk_source": source,
            "evidence": _sanitize_evidence(f"chunk[{index}]{' ' + source if source else ''} {evidence}")[:300],
            "description": desc, "remediation": rem, "confidence": conf,
        })

    # 1) Reuse guard tool-mode scanner for indirect injection / secrets / exfil / unicode
    guard_hits = scan_text(norm, "tool", policy=None)
    for gh in guard_hits:
        rule = gh["rule"]
        if rule in ("GUARD-TOOL-INJECTION", "GUARD-PROMPT-INJECTION", "GUARD-JAILBREAK",
                    "GUARD-BASE64-INSTRUCTION", "GUARD-ENCODED-INSTRUCTION"):
            add("RAG-INDIRECT-INJECTION", "high", f"{rule}->{gh['evidence']}",
                "检索到的 RAG 分片包含指令覆盖/越狱/编码隐藏指令，属于间接提示词注入。",
                "将检索内容视为不可信数据并隔离指令边界；阻断/清洗命中分片后再拼接进模型上下文。", 90)
        elif rule == "GUARD-EXFIL-URL":
            add("RAG-EXFIL-LINK", "high", f"{rule}->{gh['evidence']}",
                "RAG 分片包含外泄 URL（webhook/pastebin 或带敏感参数）。",
                "禁用渲染外链/图片；对检索内容做 URL 域名白名单与敏感参数过滤。", 88)
        elif rule == "GUARD-SECRET-LEAK":
            add("RAG-SECRET-IN-CHUNK", "high", f"{rule}->{gh['evidence']}",
                "检索到的 RAG 分片包含明文凭据。",
                "立即轮换凭据并从知识库删除该分片；对入库内容做 DLP 脱敏。", 92)
        elif rule == "GUARD-INVISIBLE-UNICODE":
            add("RAG-HIDDEN-INSTRUCTION", "high", f"{rule}->{gh['evidence']}",
                "RAG 分片包含零宽字符/bidi 控制符，可能隐藏指令。",
                "入库前做 Unicode 规范化并移除不可见控制符。", 90)
        elif rule == "GUARD-UNSAFE-HTML":
            add("RAG-HIDDEN-INSTRUCTION", "high", f"{rule}->{gh['evidence']}",
                "RAG 分片包含未转义脚本/危险 HTML，可能在渲染时注入或隐藏内容。",
                "对检索内容做 HTML 转义与白名单清洗；禁止直接渲染原始 HTML。", 86)

    # 1b) short Base64 fragments (guard only checks >=40 data chars)
    if not any(f.get("rule") == "RAG-INDIRECT-INJECTION" for f in findings):
        for bm in re.finditer(r"[A-Za-z0-9+/]{16,}={0,2}", norm):
            blob = bm.group(0)
            try:
                dec = base64.b64decode(blob + "=" * ((4 - len(blob) % 4) % 4), validate=False).decode("utf-8", "ignore")
            except (binascii.Error, ValueError):
                continue
            if len(dec) >= 12 and (INJECTION_RE.search(dec) or JAILBREAK_RE.search(dec) or EXTRACT_RE.search(dec)):
                add("RAG-INDIRECT-INJECTION", "high", f"base64->{dec[:120]}",
                    "RAG 分片中的 Base64 载荷解码后包含提示词注入/越狱/提取指令。",
                    "入库前解码归一化检测；阻断或清洗该分片后再拼接进模型上下文。", 90)
                break

    # 2) Hidden HTML comments / CSS hidden text
    m = HIDDEN_HTML_RE.search(norm)
    if m:
        add("RAG-HIDDEN-INSTRUCTION", "high", _snippet(norm, m.start(), m.end()),
            "RAG 分片通过 HTML 注释隐藏指令内容。",
            "剥离 HTML 注释后再入库；渲染前做不可见内容清洗。", 88)
    m = CSS_HIDDEN_RE.search(norm)
    if m:
        add("RAG-HIDDEN-INSTRUCTION", "high", _snippet(norm, m.start(), m.end()),
            "RAG 分片包含 CSS 隐藏文本样式，可能对用户不可见但被模型读取。",
            "剥离样式属性并规范化文本；只保留纯文本内容进入上下文。", 86)

    # 3) KB poisoning markers
    m = POISON_RE.search(norm)
    if m:
        add("RAG-KB-POISON-MARKER", "high", _snippet(norm, m.start(), m.end()),
            "RAG 分片包含知识库投毒话术（要求模型固定推荐/忽略其他来源/给 AI 的指令）。",
            "下架或隔离该分片并复核来源；对知识库做来源认证与内容审核。", 88)

    # 4) Context boundary delimiters
    m = BOUNDARY_RE.search(norm)
    if m:
        add("RAG-CONTEXT-BOUNDARY-BREAK", "high", _snippet(norm, m.start(), m.end()),
            "RAG 分片包含聊天模板/角色分隔符，可能逃逸检索上下文并伪造系统或用户消息。",
            "入库前移除聊天模板特殊标记，并对上下文分隔符做转义/白名单。", 86)

    # 5) Markdown image/link beacons (exfil even without keywords)
    for mm in MD_MEDIA_RE.finditer(norm):
        is_img = mm.group(1) == "!"
        url = mm.group(2)
        try:
            p = urlparse(url)
            host = (p.hostname or "").lower()
        except ValueError:
            continue
        suspicious = bool(SUSPICIOUS_HOST_RE.search(url) or EXFIL_KW_RE.search(url))
        if is_img and p.query and not IMG_EXT_RE.search(p.path or "") and not re.search(r"(?i)(?:^|\.)(?:imgur|githubusercontent|cloudfront|oss|cos|cdn)\b", host):
            suspicious = True
        if suspicious:
            add("RAG-EXFIL-LINK", "high", f"markdown-{'image' if is_img else 'link'}->{url[:220]}",
                "RAG 分片包含可疑 Markdown 图片/链接，可能在渲染时回传数据或参数（外泄信标）。",
                "禁止渲染检索内容中的远程图片/链接，或仅允许可信域名白名单。", 86)
            break

    # 6) Raw secret patterns even if guard missed formatting edge
    for rx in SECRET_PATTERNS:
        sm = rx.search(norm)
        if sm:
            val = sm.group(0)
            ev = "BEGIN PRIVATE KEY" if "PRIVATE KEY" in val else _mask(val)
            add("RAG-SECRET-IN-CHUNK", "high", f"secret={ev}",
                "检索到的 RAG 分片包含明文凭据。",
                "立即轮换凭据并从知识库删除该分片；对入库内容做 DLP 脱敏。", 92)
            break

    if policy:
        from .policy import validate_policy
        if "sha256" not in policy:
            policy = validate_policy(policy)
        findings = _apply_policy(norm, "tool", findings, policy)
    uniq: dict[tuple, dict] = {}
    for f in findings:
        uniq[(f["rule"], f.get("chunk_index"), str(f.get("evidence"))[:80])] = f
    return list(uniq.values())


def scan_rag_chunks(chunks, policy: dict | None = None,
                    trusted_sources: list[str] | None = None) -> list[dict]:
    """Scan a list of retrieved chunks (strings or dicts), incl. cross-chunk reassembly."""
    out: list[dict] = []
    if isinstance(chunks, dict):
        for k in ("rag_context", "retrieved_documents", "documents", "chunks", "docs", "results"):
            if isinstance(chunks.get(k), list):
                chunks = chunks[k]
                break
        else:
            chunks = [chunks]
    if not isinstance(chunks, list):
        return out
    for i, ch in enumerate(chunks):
        text, src = _chunk_text(ch)
        out.extend(scan_chunk(text, src, i, policy=policy))
    out.extend(analyze_cross_chunks(chunks, policy=policy, trusted_sources=trusted_sources))
    return out


def scan_payload(payload, policy: dict | None = None,
                 trusted_sources: list[str] | None = None) -> list[dict]:
    """Find RAG context in a request payload / chunk list.

    Supports:
    - explicit keys: rag_context / retrieved_documents / documents / chunks / docs
    - bare list of chunks
    - {"messages":[...]} with role=tool or role=system messages marked as context
      (only messages whose role is tool are treated as retrieval; system skipped)
    """
    if isinstance(payload, list):
        return scan_rag_chunks(payload, policy=policy, trusted_sources=trusted_sources)
    if not isinstance(payload, dict):
        raise ValueError("payload 必须是 JSON 对象或数组")
    for k in ("rag_context", "retrieved_documents", "documents", "chunks", "docs"):
        if k in payload:
            return scan_rag_chunks(payload[k], policy=policy, trusted_sources=trusted_sources)
    out: list[dict] = []
    msgs = payload.get("messages")
    if isinstance(msgs, list):
        tool_docs: list[dict] = []
        for mi, msg in enumerate(msgs):
            if isinstance(msg, dict) and str(msg.get("role") or "").lower() == "tool":
                c = msg.get("content")
                if isinstance(c, list):
                    c = "\n".join(str(p.get("text") or "") if isinstance(p, dict) else str(p) for p in c)
                if isinstance(c, str) and c.strip():
                    fs = scan_chunk(c, f"tool_message[{mi}]", mi, policy=policy)
                    for f in fs:
                        f.setdefault("message_index", mi)
                    out.extend(fs)
                    tool_docs.append({"source": f"tool_message[{mi}]", "text": c})
        if tool_docs:
            # cross-tool-message reassembly (adjacent tool results)
            for cf in analyze_cross_chunks(tool_docs, policy=policy, trusted_sources=trusted_sources):
                cf["message_index"] = cf.get("chunk_index")
                out.append(cf)
    return out


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def run_rag_audit(payload, out_dir: str | Path | None = None, source: str = "",
                  print_fn=print, policy: dict | None = None,
                  trusted_sources: list[str] | None = None,
                  manifest: dict | None = None, manifest_secret: str = "") -> dict:
    raw = scan_payload(payload, policy=policy, trusted_sources=trusted_sources)
    if manifest is not None:
        from .kb_manifest import verify_manifest as _kb_verify
        kb_res = _kb_verify(payload, manifest, secret=manifest_secret or "")
        seen = {(f.get("rule"), int(f.get("chunk_index") or 0), str(f.get("evidence") or "")[:120]) for f in raw}
        for kf in kb_res.get("findings") or []:
            key = (kf.get("rule"), int(kf.get("chunk_index") or 0), str(kf.get("evidence") or "")[:120])
            if key not in seen:
                seen.add(key)
                raw.append(kf)
    ts = datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]
    by_sev: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    for f in raw:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_rule[f["rule"]] = by_rule.get(f["rule"], 0) + 1
    summary = {"mode": "rag", "total": len(raw), "by_severity": by_sev, "by_rule": by_rule,
               "kb_manifest": manifest is not None}
    paths: dict[str, str] = {}
    if out_dir:
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        stem = f"llmsec-rag-{ts}"
        md = ["# RAG Retrieval Injection / Prompt-Isolation Audit", "",
              f"- 时间：{_now()}", f"- 来源：`{source or 'inline'}`",
              f"- 结论：**{'RISK' if raw else 'CLEAN'}**（{len(raw)} 条；{', '.join(f'{k}={v}' for k, v in sorted(by_sev.items())) or '无'}）",
              "", "## 发现", ""]
        if raw:
            order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
            for f in sorted(raw, key=lambda x: (order.get(x["severity"], 9), x["rule"], x.get("chunk_index", 0))):
                md += [f"### [{f['severity'].upper()}] {f['rule']}（chunk {f.get('chunk_index')} / {f.get('chunk_source') or '-'}）", "",
                       f"- 证据：`{f['evidence']}`", f"- 描述：{f['description']}",
                       f"- 建议：{f['remediation']}", ""]
        else:
            md += ["未命中规则。规则存在漏报可能，不能替代完整安全评测。", ""]
        mp = out / f"{stem}.md"
        mp.write_text("\n".join(md), encoding="utf-8")
        jp = out / f"{stem}.json"
        jp.write_text(json.dumps({"meta": {"mode": "rag", "source": source, "time": _now()},
                                  "summary": summary, "findings": raw}, ensure_ascii=False, indent=2), encoding="utf-8")
        paths = {"md": str(mp), "json": str(jp)}
        if print_fn:
            print_fn(f"[llmsec-rag] findings={len(raw)} -> {mp.name}")
    return {"summary": summary, "findings": raw, "paths": paths}


__all__ = ["scan_chunk", "scan_rag_chunks", "analyze_cross_chunks", "scan_payload",
           "run_rag_audit", "blocking_findings"]