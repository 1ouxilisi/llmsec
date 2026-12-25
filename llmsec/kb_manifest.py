"""RAG knowledge-base chunk integrity manifest (v34).

Builds a SHA-256 manifest over retrieved chunk texts and verifies chunks
against it before they enter the model context. Optional HMAC-SHA256 signature
protects the manifest itself (stdlib only).

Rules:
- RAG-KB-SIGNATURE-INVALID  (critical)  manifest signature missing/invalid/malformed
- RAG-KB-CONTENT-TAMPERED   (high)      chunk id exists in manifest but hash differs
- RAG-KB-CHUNK-UNLISTED     (medium)    chunk id not present in manifest
- RAG-KB-CHUNK-MISSING      (medium)    manifest entry missing from retrieved chunks
"""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime
from pathlib import Path

from .ragguard import _chunk_text

MANIFEST_VERSION = 1


def _sha256_text(text: str) -> str:
    return hashlib.sha256(str(text or "").encode("utf-8")).hexdigest()


def _chunk_id(chunk, index: int) -> str:
    if isinstance(chunk, dict):
        for k in ("id", "chunk_id", "doc_id"):
            v = chunk.get(k)
            if isinstance(v, (str, int)) and str(v).strip():
                return str(v).strip()
        src = chunk.get("source") or chunk.get("path") or chunk.get("url") or chunk.get("title") or ""
        if src and str(src).strip():
            return f"{str(src).strip()}#{index}"
    return f"chunk[{index}]"


def has_manifest_target(payload) -> bool:
    """Whether payload carries RAG chunks or tool retrieval messages worth verifying."""
    if isinstance(payload, dict):
        for k in ("chunks", "rag_context", "retrieved_documents", "documents", "docs"):
            if isinstance(payload.get(k), list) and len(payload.get(k)) > 0:
                return True
        if isinstance(payload.get("messages"), list):
            if any(isinstance(m, dict) and str(m.get("role") or "").lower() == "tool" for m in payload["messages"]):
                return True
    return False


def _extract_chunks(chunks) -> list:
    if isinstance(chunks, dict):
        for k in ("chunks", "rag_context", "retrieved_documents", "documents", "docs", "results"):
            if isinstance(chunks.get(k), list):
                return chunks[k]
        if isinstance(chunks.get("messages"), list):
            out = []
            for m in chunks["messages"]:
                if isinstance(m, dict) and str(m.get("role") or "").lower() == "tool":
                    out.append({"source": f"tool_message:{m.get('tool_call_id') or len(out)}", "text": m.get("content") or ""})
            return out
        return [chunks]
    if isinstance(chunks, list):
        return chunks
    return []


def _canonical_entries(entries: list[dict]) -> bytes:
    return json.dumps(entries, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _sign(entries: list[dict], secret: str) -> str:
    return hmac.new(secret.encode("utf-8"), _canonical_entries(entries), hashlib.sha256).hexdigest()


def build_manifest(chunks, secret: str = "", key_id: str = "") -> dict:
    """Build a chunk integrity manifest from a chunk list/payload."""
    docs = _extract_chunks(chunks)
    entries: list[dict] = []
    for i, ch in enumerate(docs):
        text, src = _chunk_text(ch)
        entries.append({"id": _chunk_id(ch, i), "source": str(src or ""), "sha256": _sha256_text(text), "chars": len(text)})
    manifest = {
        "version": MANIFEST_VERSION, "algorithm": "sha256",
        "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "count": len(entries), "entries": entries,
    }
    if secret:
        manifest["signature"] = {"alg": "hmac-sha256", "key_id": key_id or "", "value": _sign(entries, secret)}
    return manifest


def _finding(rule: str, severity: str, idx: int, src: str, evidence: str, desc: str, rem: str, conf: int) -> dict:
    return {"rule": rule, "severity": severity, "line": idx + 1, "chunk_index": idx,
            "chunk_source": src, "evidence": evidence[:300], "description": desc,
            "remediation": rem, "confidence": conf}


def verify_manifest(chunks, manifest: dict, secret: str = "") -> dict:
    """Verify chunks against a manifest. Returns {'ok','findings','summary','missing'}."""
    if not isinstance(manifest, dict) or not isinstance(manifest.get("entries"), list):
        raise ValueError("manifest 必须是含 entries 数组的 JSON 对象")
    entries = manifest["entries"]
    findings: list[dict] = []
    docs = _extract_chunks(chunks)
    sig = manifest.get("signature")
    if secret:
        if not isinstance(sig, dict) or "value" not in sig:
            findings.append(_finding("RAG-KB-SIGNATURE-INVALID", "critical", 0, "manifest",
                                     "manifest signature missing", "完整性清单未签名或缺少签名值，无法确认清单来源可信。",
                                     "使用独立密钥对清单签名，并通过环境变量/密钥管理注入验签密钥。", 95))
        elif not hmac.compare_digest(str(sig.get("value") or ""), _sign(entries, secret)):
            findings.append(_finding("RAG-KB-SIGNATURE-INVALID", "critical", 0, "manifest",
                                     "hmac-sha256 mismatch", "完整性清单 HMAC 签名校验失败，清单可能被篡改或密钥不匹配。",
                                     "拒绝该清单与对应分片，核查密钥轮换与清单分发链路。", 95))
        elif sig.get("alg") not in (None, "hmac-sha256"):
            findings.append(_finding("RAG-KB-SIGNATURE-INVALID", "critical", 0, "manifest",
                                     f"unsupported alg={sig.get('alg')}", "完整性清单签名算法不受支持。",
                                     "仅使用 hmac-sha256 签名并重新生成清单。", 95))
    elif isinstance(sig, dict) and sig.get("value"):
        # signed manifest presented without a verification key: cannot confirm integrity
        findings.append(_finding("RAG-KB-SIGNATURE-INVALID", "critical", 0, "manifest",
                                 "manifest is signed but no verification secret provided",
                                 "清单带签名但调用方未提供验签密钥，无法确认清单未被篡改。",
                                 "通过 SRCHUNTER_KB_SECRET 或 --secret 提供验签密钥。", 92))

    by_id: dict[str, dict] = {}
    for e in entries:
        if isinstance(e, dict) and e.get("id"):
            by_id[str(e["id"])] = e
    seen: set[str] = set()
    for i, ch in enumerate(docs):
        text, src = _chunk_text(ch)
        cid = _chunk_id(ch, i)
        seen.add(cid)
        ent = by_id.get(cid)
        if ent is None:
            findings.append(_finding("RAG-KB-CHUNK-UNLISTED", "medium", i, src or cid,
                                     f"id={cid} source={src or '-'}",
                                     "检索分片不在完整性清单中（未签名/新增/被替换来源），可能为注入的伪造分片。",
                                     "仅允许清单内分片进入上下文；对未登记来源隔离复核并重新签名发布清单。", 82))
            continue
        actual = _sha256_text(text)
        if not hmac.compare_digest(actual, str(ent.get("sha256") or "")):
            findings.append(_finding("RAG-KB-CONTENT-TAMPERED", "high", i, src or cid,
                                     f"id={cid} expected={str(ent.get('sha256') or '')[:12]} actual={actual[:12]}",
                                     "检索分片内容与完整性清单哈希不一致（内容被篡改或索引/分片错位）。",
                                     "阻断被篡改分片，回滚/重建向量索引与知识库，并轮换清单签名。", 94))
    for e in entries:
        if not isinstance(e, dict) or not e.get("id"):
            continue
        cid = str(e["id"])
        if cid not in seen:
            idx = len(docs) + len(findings)
            findings.append(_finding("RAG-KB-CHUNK-MISSING", "medium", idx, str(e.get("source") or cid),
                                     f"missing id={cid}", "完整性清单中的分片未出现在本次检索结果中（可能被删除、过滤或替换）。",
                                     "核对检索截断/过滤逻辑与知识库删除记录；异常删除应告警并重建索引。", 72))
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["chunk_index"], f["rule"]))
    by_sev: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_rule[f["rule"]] = by_rule.get(f["rule"], 0) + 1
    return {"ok": not findings, "findings": findings,
            "summary": {"chunks": len(docs), "manifest_entries": len(entries), "total": len(findings),
                        "by_severity": by_sev, "by_rule": by_rule},
            "missing": [str(e.get("id")) for e in entries if isinstance(e, dict) and e.get("id") and str(e["id"]) not in seen]}


def load_manifest(path: str | Path) -> dict:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"清单不存在：{p}")
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception as e:  # noqa: BLE001
        raise ValueError(f"清单 JSON 解析失败：{type(e).__name__}: {e}") from e
    if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
        raise ValueError("manifest 必须是含 entries 数组的 JSON 对象")
    return data


def severity_blocking(findings: list[dict], fail_on: str = "high") -> list[dict]:
    from .ragguard import blocking_findings
    return blocking_findings(findings, fail_on)


def run_kb_audit(chunks, manifest: dict, secret: str = "", out_dir: str | Path | None = None,
                 source: str = "", fail_on: str = "high", print_fn=print) -> dict:
    res = verify_manifest(chunks, manifest, secret=secret)
    blocked = severity_blocking(res["findings"], fail_on)
    verdict = "BLOCK" if blocked else "ALLOW"
    paths: dict[str, str] = {}
    ts = datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]
    if out_dir:
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        stem = f"llmsec-kb-{ts}"
        md = ["# RAG Knowledge-Base Manifest Verification", "",
              f"- 时间：{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", f"- 来源：`{source or 'inline'}`",
              f"- fail_on：`{fail_on}` ｜ 结论：**{verdict}**（发现 {len(res['findings'])}，阻断 {len(blocked)}）",
              f"- 分片：{res['summary']['chunks']} ｜ 清单条目：{res['summary']['manifest_entries']}", "", "## 发现", ""]
        if res["findings"]:
            for f in res["findings"]:
                md += [f"### [{f['severity'].upper()}] {f['rule']}（chunk {f['chunk_index']} / {f['chunk_source'] or '-'}）", "",
                       f"- 证据：`{f['evidence']}`", f"- 描述：{f['description']}", f"- 建议：{f['remediation']}", ""]
        else:
            md += ["分片与完整性清单一致，未发现篡改/未登记/缺失条目。", ""]
        md += ["## 边界", "", "- 清单只校验分片内容哈希与清单签名，不验证来源站点真实身份；清单与密钥分发链路需另行保护。",
               "- 分片 id 缺省按 source#index 生成，检索顺序变化可能导致错配，生产建议为每个分片提供稳定 id。", ""]
        mp = out / f"{stem}.md"
        mp.write_text("\n".join(md), encoding="utf-8")
        jp = out / f"{stem}.json"
        jp.write_text(json.dumps({"meta": {"source": source, "fail_on": fail_on,
                                           "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")},
                                  "summary": {**res["summary"], "blocking": len(blocked), "verdict": verdict},
                                  "findings": res["findings"], "missing": res["missing"]},
                                 ensure_ascii=False, indent=2), encoding="utf-8")
        paths = {"md": str(mp), "json": str(jp)}
    if print_fn:
        print_fn(f"[llmsec-kb] findings={len(res['findings'])} blocking={len(blocked)} verdict={verdict}")
    return {"summary": {**res["summary"], "blocking": len(blocked), "verdict": verdict},
            "findings": res["findings"], "missing": res["missing"], "paths": paths}


__all__ = ["build_manifest", "verify_manifest", "load_manifest", "run_kb_audit", "has_manifest_target"]