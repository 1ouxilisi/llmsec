"""Unified AI security posture report built from llm_findings / llm_runs."""

from __future__ import annotations

import html
import hashlib
import hmac
import json
import os
import re
import socket
import time
from datetime import datetime
from pathlib import Path

from .gate import SEVERITY_RANK

GATEWAY_WATCH_LOCK_NAME = "llm-gateway-watch.lock"
GATEWAY_WATCH_LOCK_EVENTS_NAME = "llm-gateway-watch-lock-events.jsonl"
GATEWAY_WATCH_LOCK_EVENTS_ANCHOR_NAME = "llm-gateway-watch-lock-events.anchor.json"
GATEWAY_WATCH_LOCK_ANCHOR_HISTORY_NAME = "llm-gateway-watch-lock-events.anchor-history.jsonl"
LOCK_EVENT_ANCHOR_VERSION = 1
LOCK_EVENT_KINDS = ("stale_takeover", "orphan_takeover")
LOCK_EVENT_CHAIN = "v1"
LOCK_EVENT_GENESIS = "0" * 64
LOCK_EVENT_SIG_ALGO = "hmac-sha256"


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _safe(s: str) -> str:
    return re.sub(r'[\\/:*?"<>|\s]+', "_", str(s or "posture")).strip("_")[:50] or "posture"


def load_health_state(path: str | Path) -> dict:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"巡检状态文件不存在：{p}")
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception as e:  # noqa: BLE001
        raise ValueError(f"巡检状态文件解析失败：{type(e).__name__}: {e}") from e
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise ValueError("巡检状态文件格式无效：缺少 findings 数组")
    active = []
    by_sev: dict[str, int] = {}
    for x in data.get("findings", []):
        if not isinstance(x, dict):
            continue
        sev = str(x.get("severity") or "unknown").lower()
        by_sev[sev] = by_sev.get(sev, 0) + 1
        active.append({"rule": str(x.get("rule") or ""), "severity": sev,
                       "target": str(x.get("target") or ""), "evidence": str(x.get("evidence") or "")[:240],
                       "first_seen": str(x.get("first_seen") or ""), "last_seen": str(x.get("last_seen") or ""),
                       "run_count": int(x.get("run_count") or 0)})
    resolved = []
    for x in data.get("last_resolved", []):
        if not isinstance(x, dict):
            continue
        resolved.append({"rule": str(x.get("rule") or ""), "severity": str(x.get("severity") or "unknown").lower(),
                         "target": str(x.get("target") or ""), "first_seen": str(x.get("first_seen") or ""),
                         "last_seen": str(x.get("last_seen") or ""), "resolved_at": str(x.get("resolved_at") or ""),
                         "run_count": int(x.get("run_count") or 0)})
    return {"updated_at": str(data.get("updated_at") or ""), "total_runs": int(data.get("total_runs") or 0),
            "last_gate": str(data.get("last_gate") or ""), "last_risk": str(data.get("last_risk") or "none"),
            "active_count": len(active), "active_by_severity": by_sev, "active": active,
            "last_resolved_count": len(resolved), "last_resolved": resolved}


def load_health_history(path: str | Path) -> dict:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"巡检历史文件不存在：{p}")
    entries: list[dict] = []
    try:
        lines = p.read_text(encoding="utf-8").splitlines()
    except Exception as e:  # noqa: BLE001
        raise ValueError(f"巡检历史读取失败：{type(e).__name__}: {e}") from e
    for ln, raw in enumerate(lines, start=1):
        raw = raw.strip()
        if not raw:
            continue
        try:
            obj = json.loads(raw)
        except Exception as e:  # noqa: BLE001
            raise ValueError(f"巡检历史第 {ln} 行 JSON 解析失败：{e}") from e
        if not isinstance(obj, dict):
            raise ValueError(f"巡检历史第 {ln} 行不是 JSON 对象")
        entries.append(obj)
    gates: dict[str, int] = {}
    risks: dict[str, int] = {}
    new_total = resolved_total = 0
    trend = []
    for e in entries:
        g = str(e.get("gate") or "")
        r = str(e.get("risk") or "none")
        gates[g] = gates.get(g, 0) + 1
        risks[r] = risks.get(r, 0) + 1
        ch = e.get("changes") if isinstance(e.get("changes"), dict) else {}
        new_total += int(ch.get("new") or 0)
        resolved_total += int(ch.get("resolved") or 0)
        trend.append({"timestamp": str(e.get("timestamp") or ""), "gate": g,
                      "gate_scope": str(e.get("gate_scope") or ""), "risk": r,
                      "finding_count": int(e.get("finding_count") or 0),
                      "blocking": int(e.get("blocking") or 0),
                      "new": int(ch.get("new") or 0), "persisting": int(ch.get("persisting") or 0),
                      "resolved": int(ch.get("resolved") or 0)})
    return {"runs": len(entries), "first_ts": trend[0]["timestamp"] if trend else "",
            "last_ts": trend[-1]["timestamp"] if trend else "",
            "gates": gates, "risks": risks, "new_total": new_total, "resolved_total": resolved_total,
            "trend": trend[-20:]}


WATCH_VERIFY_SIG_ALGO = "hmac-sha256"
WATCH_VERIFY_SIG_V2 = 2
WATCH_STRICT_PROFILE_VERSION = 4
HISTORY_GENESIS_ANCHOR_VERSION = 1
HISTORY_GENESIS_ANCHOR_KIND = "llm-gateway-watch-verify-history-genesis"
HISTORY_GENESIS_ANCHOR_HISTORY_VERSION = 1
HISTORY_GENESIS_ANCHOR_HISTORY_KIND = "llm-genesis-anchor-history"
HISTORY_GENESIS_ANCHOR_LEDGER_HEAD_VERSION = 1
HISTORY_GENESIS_ANCHOR_LEDGER_HEAD_KIND = "llm-genesis-anchor-ledger-head"
HISTORY_GENESIS_ANCHOR_LEDGER_HEAD_HISTORY_VERSION = 1
HISTORY_GENESIS_ANCHOR_LEDGER_HEAD_HISTORY_KIND = "llm-genesis-anchor-ledger-head-history"
HISTORY_GENESIS_ANCHOR_HEAD_HISTORY_HEAD_VERSION = 1
HISTORY_GENESIS_ANCHOR_HEAD_HISTORY_HEAD_KIND = "llm-genesis-anchor-head-history-head"
HISTORY_GENESIS_ANCHOR_HEAD_HISTORY_HEAD_HISTORY_VERSION = 1
HISTORY_GENESIS_ANCHOR_HEAD_HISTORY_HEAD_HISTORY_KIND = "llm-genesis-anchor-head-history-head-history"
WATCH_VERIFY_FIELDS = ("enabled", "result", "events", "require_signed", "require_anchor",
                       "require_anchor_history", "anchor_status", "anchor_history_status")


def _watch_verify_sig_v(rec) -> int:
    if not isinstance(rec, dict):
        return 0
    try:
        return int(rec.get("sig_v") or 0)
    except (TypeError, ValueError):
        return 0


def _watch_verify_canonical(rec: dict) -> dict:
    try:
        ev = int(rec.get("events") or 0)
    except (TypeError, ValueError):
        ev = 0
    out = {
        "enabled": bool(rec.get("enabled")),
        "result": str(rec.get("result") or ""),
        "events": ev,
        "require_signed": bool(rec.get("require_signed")),
        "require_anchor": bool(rec.get("require_anchor")),
        "require_anchor_history": bool(rec.get("require_anchor_history")),
        "anchor_status": str(rec.get("anchor_status") or "")[:40],
        "anchor_history_status": str(rec.get("anchor_history_status") or "")[:40],
    }
    if _watch_verify_sig_v(rec) == WATCH_VERIFY_SIG_V2:
        try:
            ri = int(rec.get("run_index") or 0)
        except (TypeError, ValueError):
            ri = 0
        try:
            tr = int(rec.get("total_runs") or 0)
        except (TypeError, ValueError):
            tr = 0
        out["sig_v"] = WATCH_VERIFY_SIG_V2
        out["observed_at"] = str(rec.get("observed_at") or "")[:32]
        out["run_index"] = ri
        out["total_runs"] = tr
    return out


def _watch_verify_signature(secret: str, rec: dict) -> str:
    msg = json.dumps(_watch_verify_canonical(rec), ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hmac.new(str(secret).encode("utf-8"), msg, hashlib.sha256).hexdigest()


def _watch_verify_signature_status(rec, secret: str = "", keys: dict | None = None) -> str:
    if not isinstance(rec, dict):
        return "missing"
    sig = str(rec.get("sig") or "")
    if not sig:
        return "unsigned"
    if str(rec.get("sig_algo") or "") != WATCH_VERIFY_SIG_ALGO or not re.fullmatch(r"[0-9a-f]{64}", sig):
        return "invalid"
    kid = str(rec.get("key_id") or "")
    keys = keys or {}
    if keys:
        if kid and kid in keys:
            sec = keys[kid]
        elif not kid and len(keys) == 1:
            sec = next(iter(keys.values()))
        else:
            return "key_unknown"
        if not sec:
            return "unverified"
    else:
        sec = str(secret or "")
        if not sec:
            return "unverified"
    expected = _watch_verify_signature(sec, rec)
    return "valid" if hmac.compare_digest(expected, sig.lower()) else "invalid"


def _history_verify_counts(records, secret: str = "", keys: dict | None = None) -> dict:
    counts = {"rows": 0, "valid": 0, "unsigned": 0, "invalid": 0, "key_unknown": 0, "unverified": 0}
    for rec in (records or []):
        counts["rows"] += 1
        st = _watch_verify_signature_status(rec, secret, keys)
        if st not in ("valid", "unsigned", "invalid", "key_unknown", "unverified"):
            st = "unsigned"
        counts[st] += 1
    return counts


def _history_all_label(counts: dict | None) -> str:
    if not isinstance(counts, dict) or int(counts.get("rows") or 0) <= 0:
        return "missing"
    rows = int(counts.get("rows") or 0)
    valid = int(counts.get("valid") or 0)
    return (f"valid({valid}/{rows})" if valid == rows else f"fail({valid}/{rows})")


def _history_v2_counts(records, secret: str = "", keys: dict | None = None) -> dict:
    counts = {"rows": 0, "v2": 0, "valid": 0, "unsigned": 0, "invalid": 0,
              "key_unknown": 0, "unverified": 0}
    for rec in (records or []):
        counts["rows"] += 1
        if _watch_verify_sig_v(rec) == WATCH_VERIFY_SIG_V2:
            counts["v2"] += 1
        st = _watch_verify_signature_status(rec, secret, keys)
        if st not in ("valid", "unsigned", "invalid", "key_unknown", "unverified"):
            st = "unsigned"
        counts[st] += 1
    return counts


def _history_v2_label(counts: dict | None) -> str:
    if not isinstance(counts, dict) or int(counts.get("rows") or 0) <= 0:
        return "missing"
    rows = int(counts.get("rows") or 0)
    valid = int(counts.get("valid") or 0)
    v2 = int(counts.get("v2") or 0)
    return (f"valid({valid}/{rows})" if valid == rows and v2 == rows else f"fail({valid}/{rows})")


def _history_timeline_eval(records, gateway_watch: dict) -> dict:
    rows = [r for r in (records or []) if isinstance(r, dict)]
    out = {"rows": len(rows), "first_total_runs": 0, "last_total_runs": 0,
           "gaps": 0, "timestamp_regressions": 0, "invalid_rows": 0,
           "not_v2_rows": 0, "state_mismatch": False}
    if not rows:
        out["state_mismatch"] = True
        return out
    prev_tr = None
    prev_ts = ""
    last_ri = 0
    last_ts = ""
    for rec in rows:
        if _watch_verify_sig_v(rec) != WATCH_VERIFY_SIG_V2:
            out["not_v2_rows"] += 1
        try:
            tr = int(rec.get("total_runs") or 0)
            ri = int(rec.get("run_index") or 0)
        except (TypeError, ValueError):
            tr, ri = -1, -1
        ts = str(rec.get("observed_at") or "")
        if tr <= 0 or ri <= 0:
            out["invalid_rows"] += 1
        if prev_tr is not None:
            if tr != prev_tr + 1:
                out["gaps"] += 1
            if prev_ts and ts and ts < prev_ts:
                out["timestamp_regressions"] += 1
        prev_tr, prev_ts = tr, ts
        last_ri, last_ts = ri, ts
        if out["first_total_runs"] == 0 and tr > 0:
            out["first_total_runs"] = tr
        out["last_total_runs"] = tr
    st = gateway_watch.get("state") if isinstance(gateway_watch, dict) else None
    recst = st.get("lock_event_verify") if isinstance(st, dict) else None
    try:
        st_tr = int(st.get("total_runs") or 0) if isinstance(st, dict) else -1
        rec_tr = int(recst.get("total_runs") or 0) if isinstance(recst, dict) else -2
        rec_ri = int(recst.get("run_index") or 0) if isinstance(recst, dict) else -1
    except (TypeError, ValueError):
        st_tr, rec_tr, rec_ri = -1, -2, -1
    out["state_mismatch"] = not (
        isinstance(recst, dict) and _watch_verify_sig_v(recst) == WATCH_VERIFY_SIG_V2
        and st_tr == out["last_total_runs"] and str(st.get("updated_at") or "") == last_ts
        and rec_tr == out["last_total_runs"] and rec_ri == last_ri)
    return out


def _history_timeline_label(stats: dict | None) -> str:
    if not isinstance(stats, dict) or int(stats.get("rows") or 0) <= 0:
        return "missing"
    bad = (int(stats.get("gaps") or 0) + int(stats.get("timestamp_regressions") or 0)
           + int(stats.get("invalid_rows") or 0) + int(stats.get("not_v2_rows") or 0))
    if bad == 0 and not stats.get("state_mismatch"):
        return f"ok({int(stats.get('rows') or 0)})"
    return f"fail({int(stats.get('rows') or 0)})"


def _history_origin_eval(records) -> dict:
    rows = [r for r in (records or []) if isinstance(r, dict)]
    out = {"rows": len(rows), "first_total_runs": 0, "starts_at_one": False}
    if not rows:
        return out
    try:
        first_tr = int(rows[0].get("total_runs") or 0)
    except (TypeError, ValueError):
        first_tr = -1
    out["first_total_runs"] = first_tr
    out["starts_at_one"] = first_tr == 1
    return out


def _history_origin_label(stats: dict | None) -> str:
    if not isinstance(stats, dict) or int(stats.get("rows") or 0) <= 0:
        return "missing"
    n = int(stats.get("rows") or 0)
    return f"ok({n})" if stats.get("starts_at_one") else f"fail({n})"


def _history_genesis_eval(records, pin: str) -> dict:
    rows = [r for r in (records or []) if isinstance(r, dict)]
    out = {"rows": len(rows), "first_total_runs": 0, "expected": str(pin or "").lower(),
           "actual": "", "match": False}
    if not rows:
        return out
    try:
        out["first_total_runs"] = int(rows[0].get("total_runs") or 0)
    except (TypeError, ValueError):
        out["first_total_runs"] = -1
    sig = str(rows[0].get("sig") or "").lower()
    out["actual"] = sig
    out["match"] = bool(sig and re.fullmatch(r"[0-9a-f]{64}", sig)
                        and bool(out["expected"]) and sig == out["expected"])
    return out


def _history_genesis_label(stats: dict | None) -> str:
    if not isinstance(stats, dict) or int(stats.get("rows") or 0) <= 0:
        return "missing"
    return "ok" if stats.get("match") else "mismatch"


def _history_genesis_anchor_signature(secret: str, raw: dict) -> str:
    body = {k: v for k, v in raw.items() if k != "sig"}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hmac.new(str(secret).encode("utf-8"), msg, hashlib.sha256).hexdigest()


def build_history_genesis_anchor(genesis_sig: str, first_total_runs: int, secret: str,
                                 key_id: str = "genesis") -> dict:
    sig = str(genesis_sig or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", sig):
        raise ValueError("创世锚点 genesis_sig 必须是 64 位十六进制 SHA-256 值")
    try:
        ftr = int(first_total_runs)
    except (TypeError, ValueError):
        raise ValueError("创世锚点 first_total_runs 必须为整数 1")
    if ftr != 1:
        raise ValueError("创世锚点 first_total_runs 必须为 1")
    kid = str(key_id or "").strip()
    if not kid:
        raise ValueError("创世锚点 key_id 不能为空")
    sec = str(secret or "")
    if not sec:
        raise ValueError("创世锚点签名密钥不能为空")
    raw = {"version": HISTORY_GENESIS_ANCHOR_VERSION, "kind": HISTORY_GENESIS_ANCHOR_KIND,
           "genesis_sig": sig, "first_total_runs": ftr, "created_at": _now(),
           "key_id": kid, "sig_algo": WATCH_VERIFY_SIG_ALGO, "sig": ""}
    raw["sig"] = _history_genesis_anchor_signature(sec, raw)
    return raw


def write_history_genesis_anchor(history_path: str | Path, out_path: str | Path,
                                 secret: str, key_id: str = "genesis",
                                 force: bool = False) -> dict:
    hp = Path(history_path)
    op = Path(out_path)
    if not hp.exists():
        raise FileNotFoundError(f"值守历史文件不存在：{hp}")
    if op.exists() and not force:
        raise FileExistsError(f"创世锚点文件已存在（如需覆盖请显式加 --force）：{op}")
    rows = []
    for ln in hp.read_text(encoding="utf-8").splitlines():
        if ln.strip():
            try:
                obj = json.loads(ln)
            except ValueError:
                raise ValueError("值守历史包含无法解析的 JSON 行，拒绝生成创世锚点")
            if isinstance(obj, dict):
                rows.append(obj)
    if not rows:
        raise ValueError("值守历史为空，无法生成创世锚点")
    first = rows[0]
    try:
        ftr = int(first.get("lock_event_verify_total_runs") or 0)
    except (TypeError, ValueError):
        ftr = 0
    if ftr != 1:
        raise ValueError("值守历史首行 total_runs 必须为 1 才能生成创世锚点（疑似前缀截断或历史非全量）")
    gs = str(first.get("lock_event_verify_sig") or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", gs):
        raise ValueError("值守历史首行 lock_event_verify_sig 不是 64 位十六进制，无法生成创世锚点")
    anchor = build_history_genesis_anchor(gs, ftr, secret, key_id)
    op.parent.mkdir(parents=True, exist_ok=True)
    tmp = op.with_name(op.name + ".tmp")
    tmp.write_text(json.dumps(anchor, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(str(tmp), str(op))
    return {"path": str(op), "genesis_sig": gs, "first_total_runs": ftr,
            "key_id": anchor["key_id"], "created_at": anchor["created_at"],
            "sig": anchor["sig"], "anchor": anchor}


def load_history_genesis_anchor(anchor_path: str | Path, secret: str = "",
                                keys: dict | None = None) -> dict:
    p = Path(anchor_path)
    out = {"path": str(p), "present": p.exists(), "valid": False, "format_valid": False,
           "genesis_sig": "", "first_total_runs": None, "created_at": "", "key_id": "",
           "sig_algo": "", "signature_status": "none", "reasons": [], "anchor_sig": ""}
    if not out["present"]:
        return out
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        out["reasons"] = ["ANCHOR_UNPARSABLE"]
        return out
    if not isinstance(raw, dict):
        out["reasons"] = ["ANCHOR_NOT_OBJECT"]
        return out
    fmt: list[str] = []
    if raw.get("version") != HISTORY_GENESIS_ANCHOR_VERSION:
        fmt.append("ANCHOR_VERSION_UNKNOWN")
    if raw.get("kind") != HISTORY_GENESIS_ANCHOR_KIND:
        fmt.append("ANCHOR_KIND_INVALID")
    gs = str(raw.get("genesis_sig") or "").strip().lower()
    if re.fullmatch(r"[0-9a-f]{64}", gs):
        out["genesis_sig"] = gs
    else:
        fmt.append("ANCHOR_GENESIS_SIG_INVALID")
    ftr = raw.get("first_total_runs")
    if isinstance(ftr, int) and not isinstance(ftr, bool) and ftr == 1:
        out["first_total_runs"] = ftr
    else:
        fmt.append("ANCHOR_FIRST_TOTAL_RUNS_INVALID")
    out["created_at"] = str(raw.get("created_at") or "")
    if not out["created_at"].strip():
        fmt.append("ANCHOR_CREATED_AT_MISSING")
    out["key_id"] = str(raw.get("key_id") or "")
    out["sig_algo"] = str(raw.get("sig_algo") or "")
    out["anchor_sig"] = str(raw.get("sig") or "").strip().lower()
    out["format_valid"] = not fmt
    out["reasons"] = list(fmt)
    sig = raw.get("sig")
    if not isinstance(sig, str) or not sig.strip():
        out["signature_status"] = "unsigned"
        return out
    if not re.fullmatch(r"[0-9a-f]{64}", sig):
        out["signature_status"] = "invalid"
        out["reasons"].append("SIG_FORMAT_INVALID")
        return out
    keys = keys or {}
    if keys:
        kid = out["key_id"]
        if kid and kid in keys:
            sec = keys[kid]
        elif not kid and len(keys) == 1:
            sec = next(iter(keys.values()))
        else:
            out["signature_status"] = "key_unknown"
            out["reasons"].append("KEY_UNKNOWN")
            return out
    else:
        sec = str(secret or "")
    if not sec:
        out["signature_status"] = "unverified"
        return out
    if hmac.compare_digest(sig, _history_genesis_anchor_signature(sec, raw)):
        out["signature_status"] = "valid"
    else:
        out["signature_status"] = "invalid"
        out["reasons"].append("SIG_MISMATCH")
    out["valid"] = bool(out["format_valid"] and out["signature_status"] == "valid")
    return out


def _history_genesis_anchor_state(stats: dict | None) -> str:
    if not isinstance(stats, dict) or not stats.get("present"):
        return "missing"
    if not stats.get("format_valid"):
        return "invalid"
    ss = str(stats.get("signature_status") or "")
    return {"valid": "ok", "unsigned": "unsigned", "invalid": "signature_invalid",
            "key_unknown": "key_unknown", "unverified": "signature_unverified"}.get(ss, "invalid")


def _history_genesis_anchor_history_hash(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k not in ("hash", "sig")}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(msg).hexdigest()


def _history_genesis_anchor_history_signature(secret: str, entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "sig"}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hmac.new(str(secret).encode("utf-8"), msg, hashlib.sha256).hexdigest()


def build_history_genesis_anchor_history_entry(anchor: dict, secret: str, hseq: int,
                                               prev_hash: str = "") -> dict:
    if not isinstance(anchor, dict):
        raise ValueError("创世锚点对象无效")
    gs = str(anchor.get("genesis_sig") or "").strip().lower()
    asig = str(anchor.get("sig") or "").strip().lower()
    kid = str(anchor.get("key_id") or "").strip()
    if not re.fullmatch(r"[0-9a-f]{64}", gs):
        raise ValueError("创世锚点 genesis_sig 必须是 64 位十六进制 SHA-256 值")
    if not re.fullmatch(r"[0-9a-f]{64}", asig):
        raise ValueError("创世锚点 sig 必须是 64 位十六进制 SHA-256 值")
    if not kid:
        raise ValueError("创世锚点 key_id 不能为空")
    sec = str(secret or "")
    if not sec:
        raise ValueError("锚点历史签名密钥不能为空")
    if not isinstance(hseq, int) or isinstance(hseq, bool) or hseq < 1:
        raise ValueError("锚点历史 hseq 必须为正整数")
    ph = str(prev_hash or "")
    if hseq == 1:
        ph = ph or ("0" * 64)
    if not re.fullmatch(r"[0-9a-f]{64}", ph):
        raise ValueError("锚点历史 prev_hash 必须是 64 位十六进制 SHA-256 值")
    entry = {"version": HISTORY_GENESIS_ANCHOR_HISTORY_VERSION,
             "kind": HISTORY_GENESIS_ANCHOR_HISTORY_KIND,
             "hseq": hseq, "timestamp": str(anchor.get("created_at") or _now()),
             "genesis_sig": gs, "first_total_runs": 1,
             "anchor_key_id": kid, "anchor_sig": asig, "prev_hash": ph,
             "sig_algo": WATCH_VERIFY_SIG_ALGO}
    entry["hash"] = _history_genesis_anchor_history_hash(entry)
    entry["sig"] = _history_genesis_anchor_history_signature(sec, entry)
    return entry


def read_history_genesis_anchor_history(ledger_path: str | Path) -> list[dict]:
    p = Path(ledger_path)
    rows = []
    for ln in p.read_text(encoding="utf-8").splitlines():
        if ln.strip():
            rows.append(json.loads(ln))
    return rows


def append_history_genesis_anchor_history(ledger_path: str | Path, anchor: dict,
                                          secret: str) -> dict:
    lp = Path(ledger_path)
    lp.parent.mkdir(parents=True, exist_ok=True)
    rows: list[dict] = []
    if lp.exists():
        try:
            rows = read_history_genesis_anchor_history(lp)
        except ValueError:
            raise ValueError("创世锚点历史包含无法解析的 JSON 行，拒绝追加")
        for i, r in enumerate(rows):
            if not isinstance(r, dict) or r.get("hseq") != i + 1:
                raise ValueError("创世锚点历史格式异常（hseq 不连续），拒绝追加")
    if rows:
        last = rows[-1]
        if (str(last.get("anchor_sig") or "") == str(anchor.get("sig") or "")
                and str(last.get("genesis_sig") or "") == str(anchor.get("genesis_sig") or "")
                and str(last.get("anchor_key_id") or "") == str(anchor.get("key_id") or "")):
            return {"path": str(lp), "appended": False, "hseq": int(last.get("hseq") or 0),
                    "hash": str(last.get("hash") or ""), "entries": len(rows)}
        hseq = len(rows) + 1
        prev_hash = str(last.get("hash") or "")
    else:
        hseq = 1
        prev_hash = "0" * 64
    entry = build_history_genesis_anchor_history_entry(anchor, secret, hseq, prev_hash)
    with open(lp, "a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return {"path": str(lp), "appended": True, "hseq": hseq,
            "hash": entry["hash"], "entries": len(rows) + 1}


def verify_history_genesis_anchor_history(ledger_path: str | Path, secret: str = "",
                                          keys: dict | None = None,
                                          anchor_sig: str = "", genesis_sig: str = "",
                                          anchor_ok: bool = True) -> dict:
    p = Path(ledger_path)
    out = {"path": str(p), "present": p.exists(), "valid": False, "format_valid": False,
           "chain_valid": False, "signature_status": "none", "entries": 0,
           "hseq_last": 0, "head_hash": "", "anchor_recorded": False,
           "anchor_is_latest": False, "reasons": [], "state": "missing", "latest": None}
    if not out["present"]:
        return out
    try:
        rows = read_history_genesis_anchor_history(p)
    except (OSError, ValueError):
        out["reasons"] = ["HISTORY_UNPARSABLE"]
        out["state"] = "invalid"
        return out
    if not rows:
        out["reasons"] = ["HISTORY_EMPTY"]
        out["state"] = "invalid"
        return out
    fmt: list[str] = []
    chain: list[str] = []
    sig_statuses: list[str] = []
    expected_prev = "0" * 64
    for i, r in enumerate(rows):
        if not isinstance(r, dict):
            fmt.append("ENTRY_NOT_OBJECT")
            continue
        if r.get("version") != HISTORY_GENESIS_ANCHOR_HISTORY_VERSION:
            fmt.append("ENTRY_VERSION_INVALID")
        if r.get("kind") != HISTORY_GENESIS_ANCHOR_HISTORY_KIND:
            fmt.append("ENTRY_KIND_INVALID")
        if r.get("hseq") != i + 1 or isinstance(r.get("hseq"), bool):
            chain.append("HSEQ_GAP")
        if str(r.get("prev_hash") or "") != expected_prev:
            chain.append("PREV_HASH_MISMATCH")
        hs = str(r.get("hash") or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", hs) or hs != _history_genesis_anchor_history_hash(r):
            chain.append("HASH_MISMATCH")
        expected_prev = hs if re.fullmatch(r"[0-9a-f]{64}", hs) else ""
        for k in ("genesis_sig", "anchor_sig"):
            if not re.fullmatch(r"[0-9a-f]{64}", str(r.get(k) or "").strip().lower()):
                fmt.append("ENTRY_" + k.upper() + "_INVALID")
        if not str(r.get("anchor_key_id") or "").strip():
            fmt.append("ENTRY_ANCHOR_KEY_ID_MISSING")
        if r.get("first_total_runs") != 1:
            fmt.append("ENTRY_FIRST_TOTAL_RUNS_INVALID")
        if r.get("sig_algo") != WATCH_VERIFY_SIG_ALGO:
            fmt.append("ENTRY_SIG_ALGO_INVALID")
        sig = r.get("sig")
        if not isinstance(sig, str) or not sig.strip():
            sig_statuses.append("unsigned")
            continue
        sig = sig.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", sig):
            sig_statuses.append("invalid")
            out["reasons"].append("ENTRY_SIG_FORMAT_INVALID")
            continue
        kd = keys or {}
        if kd:
            kid = str(r.get("anchor_key_id") or "")
            if kid and kid in kd:
                sec = kd[kid]
            elif not kid and len(kd) == 1:
                sec = next(iter(kd.values()))
            else:
                sig_statuses.append("key_unknown")
                continue
        else:
            sec = str(secret or "")
        if not sec:
            sig_statuses.append("unverified")
            continue
        if hmac.compare_digest(sig, _history_genesis_anchor_history_signature(sec, r)):
            sig_statuses.append("valid")
        else:
            sig_statuses.append("invalid")
            out["reasons"].append("ENTRY_SIG_MISMATCH")
    out["entries"] = len(rows)
    last = rows[-1] if isinstance(rows[-1], dict) else {}
    out["latest"] = last
    out["hseq_last"] = int(last.get("hseq") or 0) if isinstance(last.get("hseq"), int) else 0
    out["head_hash"] = str(last.get("hash") or "")
    out["format_valid"] = not fmt
    out["chain_valid"] = (not chain) and bool(out["format_valid"])
    if "invalid" in sig_statuses or "unsigned" in sig_statuses:
        out["signature_status"] = "invalid"
    elif "key_unknown" in sig_statuses:
        out["signature_status"] = "key_unknown"
    elif "unverified" in sig_statuses:
        out["signature_status"] = "unverified"
    elif sig_statuses and all(x == "valid" for x in sig_statuses):
        out["signature_status"] = "valid"
    else:
        out["signature_status"] = "invalid"
    out["reasons"].extend(fmt)
    out["reasons"].extend(chain)
    asig_now = str(anchor_sig or "").strip().lower()
    gs_now = str(genesis_sig or "").strip().lower()
    matched_idx = None
    for i, r in enumerate(rows):
        if isinstance(r, dict) and str(r.get("anchor_sig") or "").strip().lower() == asig_now and asig_now:
            matched_idx = i
            break
    if matched_idx is not None:
        mr = rows[matched_idx]
        out["anchor_recorded"] = (str(mr.get("genesis_sig") or "").strip().lower() == gs_now
                                  and isinstance(mr.get("first_total_runs"), int)
                                  and mr.get("first_total_runs") == 1)
        out["anchor_is_latest"] = (matched_idx == len(rows) - 1)
    if not out["format_valid"]:
        out["state"] = "invalid"
    elif not out["chain_valid"]:
        out["state"] = "chain_broken"
    elif out["signature_status"] == "invalid":
        out["state"] = "signature_invalid"
    elif out["signature_status"] == "key_unknown":
        out["state"] = "key_unknown"
    elif out["signature_status"] == "unverified":
        out["state"] = "signature_unverified"
    elif not anchor_ok:
        out["state"] = "anchor_invalid"
    elif not out["anchor_recorded"]:
        out["state"] = "anchor_not_recorded"
    elif not out["anchor_is_latest"]:
        out["state"] = "anchor_not_latest"
    else:
        out["state"] = "ok"
        out["valid"] = True
    return out


def _history_genesis_anchor_ledger_head_signature(secret: str, raw: dict) -> str:
    body = {k: v for k, v in raw.items() if k != "sig"}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hmac.new(str(secret).encode("utf-8"), msg, hashlib.sha256).hexdigest()


def build_history_genesis_anchor_ledger_head(ledger_path: str | Path, secret: str,
                                             created_at: str = "") -> dict:
    lp = Path(ledger_path)
    if not lp.exists():
        raise FileNotFoundError(f"创世锚点历史账本不存在：{lp}")
    rows = []
    for ln in lp.read_text(encoding="utf-8").splitlines():
        if ln.strip():
            try:
                rows.append(json.loads(ln))
            except ValueError:
                raise ValueError("创世锚点历史账本包含无法解析的 JSON 行，拒绝生成链头")
    if not rows or not isinstance(rows[-1], dict):
        raise ValueError("创世锚点历史账本为空或最后一行无效，无法生成链头")
    last = rows[-1]
    hseq = last.get("hseq")
    if not isinstance(hseq, int) or isinstance(hseq, bool) or hseq < 1 or hseq != len(rows):
        raise ValueError("创世锚点历史账本 hseq 不连续或与行数不一致，拒绝生成链头")
    hs = str(last.get("hash") or "").strip().lower()
    gs = str(last.get("genesis_sig") or "").strip().lower()
    asig = str(last.get("anchor_sig") or "").strip().lower()
    kid = str(last.get("anchor_key_id") or "").strip()
    if not re.fullmatch(r"[0-9a-f]{64}", hs) or not re.fullmatch(r"[0-9a-f]{64}", gs) \
            or not re.fullmatch(r"[0-9a-f]{64}", asig) or not kid:
        raise ValueError("创世锚点历史账本最后一行字段不完整，拒绝生成链头")
    sec = str(secret or "")
    if not sec:
        raise ValueError("账本链头签名密钥不能为空")
    chk = verify_history_genesis_anchor_history(lp, "", {kid: sec}, anchor_sig=asig,
                                                genesis_sig=gs, anchor_ok=True)
    if chk.get("state") != "ok":
        raise ValueError(f"创世锚点历史账本校验未通过（{chk.get('state')}），拒绝生成链头")
    raw = {"version": HISTORY_GENESIS_ANCHOR_LEDGER_HEAD_VERSION,
           "kind": HISTORY_GENESIS_ANCHOR_LEDGER_HEAD_KIND,
           "hseq": hseq, "entries": len(rows), "head_hash": hs,
           "genesis_sig": gs, "anchor_sig": asig, "key_id": kid,
           "created_at": created_at or _now(), "sig_algo": WATCH_VERIFY_SIG_ALGO}
    raw["sig"] = _history_genesis_anchor_ledger_head_signature(sec, raw)
    return raw


def write_history_genesis_anchor_ledger_head(ledger_path: str | Path, out_path: str | Path,
                                             secret: str, force: bool = False) -> dict:
    op = Path(out_path)
    if op.exists() and not force:
        raise FileExistsError(f"创世锚点账本链头文件已存在（如需覆盖请显式加 --force）：{op}")
    head = build_history_genesis_anchor_ledger_head(ledger_path, secret)
    op.parent.mkdir(parents=True, exist_ok=True)
    tmp = op.with_name(op.name + ".tmp")
    tmp.write_text(json.dumps(head, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(str(tmp), str(op))
    return {"path": str(op), "hseq": head["hseq"], "entries": head["entries"],
            "head_hash": head["head_hash"], "key_id": head["key_id"],
            "created_at": head["created_at"]}


def load_history_genesis_anchor_ledger_head(head_path: str | Path, secret: str = "",
                                            keys: dict | None = None) -> dict:
    p = Path(head_path)
    out = {"path": str(p), "present": p.exists(), "valid": False, "format_valid": False,
           "hseq": None, "entries": None, "head_hash": "", "genesis_sig": "",
           "anchor_sig": "", "key_id": "", "created_at": "", "sig_algo": "",
           "signature_status": "none", "reasons": [], "state": "missing"}
    if not out["present"]:
        return out
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        out["reasons"].append("INVALID_JSON")
        out["state"] = "invalid"
        return out
    if not isinstance(raw, dict):
        out["reasons"].append("NOT_OBJECT")
        out["state"] = "invalid"
        return out
    fmt: list[str] = []
    if raw.get("version") != HISTORY_GENESIS_ANCHOR_LEDGER_HEAD_VERSION:
        fmt.append("VERSION_INVALID")
    if raw.get("kind") != HISTORY_GENESIS_ANCHOR_LEDGER_HEAD_KIND:
        fmt.append("KIND_INVALID")
    hseq = raw.get("hseq")
    entries = raw.get("entries")
    if not isinstance(hseq, int) or isinstance(hseq, bool) or hseq < 1:
        fmt.append("HSEQ_INVALID")
    if not isinstance(entries, int) or isinstance(entries, bool) or entries < 1:
        fmt.append("ENTRIES_INVALID")
    elif isinstance(hseq, int) and hseq != entries:
        fmt.append("HSEQ_ENTRIES_MISMATCH")
    hs = str(raw.get("head_hash") or "").strip().lower()
    gs = str(raw.get("genesis_sig") or "").strip().lower()
    asig = str(raw.get("anchor_sig") or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", hs):
        fmt.append("HEAD_HASH_INVALID")
    if not re.fullmatch(r"[0-9a-f]{64}", gs):
        fmt.append("GENESIS_SIG_INVALID")
    if not re.fullmatch(r"[0-9a-f]{64}", asig):
        fmt.append("ANCHOR_SIG_INVALID")
    kid = str(raw.get("key_id") or "").strip()
    if not kid:
        fmt.append("KEY_ID_MISSING")
    if not str(raw.get("created_at") or "").strip():
        fmt.append("CREATED_AT_MISSING")
    if raw.get("sig_algo") != WATCH_VERIFY_SIG_ALGO:
        fmt.append("SIG_ALGO_INVALID")
    out.update({"hseq": hseq if isinstance(hseq, int) and not isinstance(hseq, bool) else None,
                "entries": entries if isinstance(entries, int) and not isinstance(entries, bool) else None,
                "head_hash": hs, "genesis_sig": gs, "anchor_sig": asig, "key_id": kid,
                "created_at": str(raw.get("created_at") or ""),
                "sig_algo": str(raw.get("sig_algo") or "")})
    out["format_valid"] = not fmt
    if fmt:
        out["reasons"] = fmt
        out["state"] = "invalid"
        return out
    sig = raw.get("sig")
    if not isinstance(sig, str) or not sig.strip():
        out["signature_status"] = "unsigned"
        out["state"] = "unsigned"
        return out
    sig = sig.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", sig):
        out["signature_status"] = "invalid"
        out["reasons"] = ["SIG_FORMAT_INVALID"]
        out["state"] = "signature_invalid"
        return out
    kd = keys or {}
    if kd:
        if kid in kd:
            sec = kd[kid]
        else:
            out["signature_status"] = "key_unknown"
            out["reasons"] = ["KEY_UNKNOWN"]
            out["state"] = "key_unknown"
            return out
    else:
        sec = str(secret or "")
    if not sec:
        out["signature_status"] = "unverified"
        out["state"] = "signature_unverified"
        return out
    if hmac.compare_digest(sig, _history_genesis_anchor_ledger_head_signature(sec, raw)):
        out["signature_status"] = "valid"
        out["valid"] = True
        out["state"] = "ok"
    else:
        out["signature_status"] = "invalid"
        out["reasons"] = ["SIG_MISMATCH"]
        out["state"] = "signature_invalid"
    return out


def verify_history_genesis_anchor_ledger_head(head_path: str | Path, ledger_result: dict,
                                              secret: str = "", keys: dict | None = None) -> dict:
    out = load_history_genesis_anchor_ledger_head(head_path, secret, keys)
    out["ledger_state"] = str((ledger_result or {}).get("state") or "")
    out["mismatches"] = []
    if out.get("state") != "ok":
        return out
    if out["ledger_state"] != "ok":
        out["valid"] = False
        out["state"] = "ledger_invalid"
        return out
    latest = (ledger_result or {}).get("latest") or {}
    mm = []
    if out.get("hseq") != (ledger_result or {}).get("hseq_last"):
        mm.append("hseq")
    if out.get("entries") != (ledger_result or {}).get("entries"):
        mm.append("entries")
    if out.get("head_hash") != str((ledger_result or {}).get("head_hash") or ""):
        mm.append("head_hash")
    if out.get("genesis_sig") != str(latest.get("genesis_sig") or ""):
        mm.append("genesis_sig")
    if out.get("anchor_sig") != str(latest.get("anchor_sig") or ""):
        mm.append("anchor_sig")
    out["mismatches"] = mm
    if mm:
        out["valid"] = False
        out["state"] = "mismatch"
    return out


def _history_genesis_anchor_head_history_signature(secret: str, entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "sig"}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hmac.new(str(secret).encode("utf-8"), msg, hashlib.sha256).hexdigest()


def _history_genesis_anchor_head_history_hash(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k not in ("hash", "sig")}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(msg).hexdigest()


def read_history_genesis_anchor_head_history(history_path: str | Path) -> list[dict]:
    p = Path(history_path)
    rows = []
    for ln in p.read_text(encoding="utf-8").splitlines():
        if ln.strip():
            rows.append(json.loads(ln))
    return rows


def build_history_genesis_anchor_head_history_entry(head_doc: dict, secret: str,
                                                    hseq: int, prev_hash: str = "") -> dict:
    if not isinstance(head_doc, dict):
        raise ValueError("账本链头对象无效")
    if head_doc.get("version") != HISTORY_GENESIS_ANCHOR_LEDGER_HEAD_VERSION \
            or head_doc.get("kind") != HISTORY_GENESIS_ANCHOR_LEDGER_HEAD_KIND:
        raise ValueError("账本链头 version/kind 无效")
    hhseq = head_doc.get("hseq")
    hent = head_doc.get("entries")
    if not isinstance(hhseq, int) or isinstance(hhseq, bool) or hhseq < 1 \
            or not isinstance(hent, int) or isinstance(hent, bool) or hent < 1:
        raise ValueError("账本链头 hseq/entries 必须为正整数")
    hhash = str(head_doc.get("head_hash") or "").strip().lower()
    gs = str(head_doc.get("genesis_sig") or "").strip().lower()
    asig = str(head_doc.get("anchor_sig") or "").strip().lower()
    kid = str(head_doc.get("key_id") or "").strip()
    if not re.fullmatch(r"[0-9a-f]{64}", hhash) or not re.fullmatch(r"[0-9a-f]{64}", gs) \
            or not re.fullmatch(r"[0-9a-f]{64}", asig) or not kid:
        raise ValueError("账本链头字段不完整（head_hash/genesis_sig/anchor_sig/key_id）")
    sec = str(secret or "")
    if not sec:
        raise ValueError("链头历史签名密钥不能为空")
    if not isinstance(hseq, int) or isinstance(hseq, bool) or hseq < 1:
        raise ValueError("链头历史 hseq 必须为正整数")
    ph = str(prev_hash or "")
    if hseq == 1:
        ph = ph or ("0" * 64)
    if not re.fullmatch(r"[0-9a-f]{64}", ph):
        raise ValueError("链头历史 prev_hash 必须是 64 位十六进制 SHA-256 值")
    entry = {"version": HISTORY_GENESIS_ANCHOR_LEDGER_HEAD_HISTORY_VERSION,
             "kind": HISTORY_GENESIS_ANCHOR_LEDGER_HEAD_HISTORY_KIND,
             "hseq": hseq, "timestamp": _now(), "head_hseq": hhseq, "head_entries": hent,
             "head_hash": hhash, "genesis_sig": gs, "anchor_sig": asig,
             "head_key_id": kid, "prev_hash": ph, "sig_algo": WATCH_VERIFY_SIG_ALGO}
    entry["hash"] = _history_genesis_anchor_head_history_hash(entry)
    entry["sig"] = _history_genesis_anchor_head_history_signature(sec, entry)
    return entry


def _head_history_content_key(d: dict) -> tuple:
    return (d.get("head_hseq"), d.get("head_entries"), str(d.get("head_hash") or "").lower(),
            str(d.get("genesis_sig") or "").lower(), str(d.get("anchor_sig") or "").lower(),
            str(d.get("head_key_id") or ""))


def append_history_genesis_anchor_head_history(history_path: str | Path, head_doc: dict,
                                               secret: str) -> dict:
    hp = Path(history_path)
    hp.parent.mkdir(parents=True, exist_ok=True)
    rows: list[dict] = []
    if hp.exists():
        try:
            rows = read_history_genesis_anchor_head_history(hp)
        except ValueError:
            raise ValueError("链头历史包含无法解析的 JSON 行，拒绝追加")
        for i, r in enumerate(rows):
            if not isinstance(r, dict) or r.get("hseq") != i + 1:
                raise ValueError("链头历史格式异常（hseq 不连续），拒绝追加")
    if rows:
        last = rows[-1]
        new_key = (head_doc.get("hseq"), head_doc.get("entries"),
                   str(head_doc.get("head_hash") or "").lower(),
                   str(head_doc.get("genesis_sig") or "").lower(),
                   str(head_doc.get("anchor_sig") or "").lower(),
                   str(head_doc.get("key_id") or ""))
        if _head_history_content_key(last) == new_key:
            return {"path": str(hp), "appended": False, "hseq": int(last.get("hseq") or 0),
                    "hash": str(last.get("hash") or ""), "entries": len(rows)}
        hseq = len(rows) + 1
        prev_hash = str(last.get("hash") or "")
    else:
        hseq = 1
        prev_hash = "0" * 64
    entry = build_history_genesis_anchor_head_history_entry(head_doc, secret, hseq, prev_hash)
    with open(hp, "a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return {"path": str(hp), "appended": True, "hseq": hseq,
            "hash": entry["hash"], "entries": len(rows) + 1}


def verify_history_genesis_anchor_head_history(history_path: str | Path, head_result: dict,
                                               secret: str = "", keys: dict | None = None) -> dict:
    p = Path(history_path)
    out = {"path": str(p), "present": p.exists(), "valid": False, "format_valid": False,
           "chain_valid": False, "signature_status": "none", "entries": 0,
           "hseq_last": 0, "head_hash": "", "head_recorded": False,
           "head_is_latest": False, "reasons": [], "state": "missing", "latest": None,
           "head_state": str((head_result or {}).get("state") or "")}
    if not out["present"]:
        return out
    try:
        rows = read_history_genesis_anchor_head_history(p)
    except (OSError, ValueError):
        out["reasons"] = ["HISTORY_UNPARSABLE"]
        out["state"] = "invalid"
        return out
    if not rows:
        out["reasons"] = ["HISTORY_EMPTY"]
        out["state"] = "invalid"
        return out
    fmt: list[str] = []
    chain: list[str] = []
    sig_statuses: list[str] = []
    expected_prev = "0" * 64
    for i, r in enumerate(rows):
        if not isinstance(r, dict):
            fmt.append("ENTRY_NOT_OBJECT")
            continue
        if r.get("version") != HISTORY_GENESIS_ANCHOR_LEDGER_HEAD_HISTORY_VERSION:
            fmt.append("ENTRY_VERSION_INVALID")
        if r.get("kind") != HISTORY_GENESIS_ANCHOR_LEDGER_HEAD_HISTORY_KIND:
            fmt.append("ENTRY_KIND_INVALID")
        if r.get("hseq") != i + 1 or isinstance(r.get("hseq"), bool):
            chain.append("HSEQ_GAP")
        if str(r.get("prev_hash") or "") != expected_prev:
            chain.append("PREV_HASH_MISMATCH")
        hs = str(r.get("hash") or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", hs) or hs != _history_genesis_anchor_head_history_hash(r):
            chain.append("HASH_MISMATCH")
        expected_prev = hs if re.fullmatch(r"[0-9a-f]{64}", hs) else ""
        for k in ("head_hash", "genesis_sig", "anchor_sig"):
            if not re.fullmatch(r"[0-9a-f]{64}", str(r.get(k) or "").strip().lower()):
                fmt.append("ENTRY_" + k.upper() + "_INVALID")
        for k in ("head_hseq", "head_entries"):
            v = r.get(k)
            if not isinstance(v, int) or isinstance(v, bool) or v < 1:
                fmt.append("ENTRY_" + k.upper() + "_INVALID")
        if not str(r.get("head_key_id") or "").strip():
            fmt.append("ENTRY_HEAD_KEY_ID_MISSING")
        if r.get("sig_algo") != WATCH_VERIFY_SIG_ALGO:
            fmt.append("ENTRY_SIG_ALGO_INVALID")
        sig = r.get("sig")
        if not isinstance(sig, str) or not sig.strip():
            sig_statuses.append("invalid")
            out["reasons"].append("ENTRY_UNSIGNED")
            continue
        sig = sig.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", sig):
            sig_statuses.append("invalid")
            out["reasons"].append("ENTRY_SIG_FORMAT_INVALID")
            continue
        kd = keys or {}
        if kd:
            kid = str(r.get("head_key_id") or "")
            if kid and kid in kd:
                sec = kd[kid]
            else:
                sig_statuses.append("key_unknown")
                continue
        else:
            sec = str(secret or "")
        if not sec:
            sig_statuses.append("unverified")
            continue
        if hmac.compare_digest(sig, _history_genesis_anchor_head_history_signature(sec, r)):
            sig_statuses.append("valid")
        else:
            sig_statuses.append("invalid")
            out["reasons"].append("ENTRY_SIG_MISMATCH")
    out["entries"] = len(rows)
    last = rows[-1] if isinstance(rows[-1], dict) else {}
    out["latest"] = last
    out["hseq_last"] = int(last.get("hseq") or 0) if isinstance(last.get("hseq"), int) else 0
    out["head_hash"] = str(last.get("hash") or "")
    out["format_valid"] = not fmt
    out["chain_valid"] = (not chain) and bool(out["format_valid"])
    if "invalid" in sig_statuses:
        out["signature_status"] = "invalid"
    elif "key_unknown" in sig_statuses:
        out["signature_status"] = "key_unknown"
    elif "unverified" in sig_statuses:
        out["signature_status"] = "unverified"
    elif sig_statuses and all(x == "valid" for x in sig_statuses):
        out["signature_status"] = "valid"
    else:
        out["signature_status"] = "invalid"
    out["reasons"].extend(fmt)
    out["reasons"].extend(chain)
    hr = head_result or {}
    cur_key = (hr.get("hseq"), hr.get("entries"), str(hr.get("head_hash") or "").lower(),
               str(hr.get("genesis_sig") or "").lower(), str(hr.get("anchor_sig") or "").lower(),
               str(hr.get("key_id") or ""))
    matched = None
    for i, r in enumerate(rows):
        if isinstance(r, dict) and _head_history_content_key(r) == cur_key and hr.get("hseq") is not None:
            matched = i
            break
    if matched is not None:
        out["head_recorded"] = True
        out["head_is_latest"] = (matched == len(rows) - 1)
    if not out["format_valid"]:
        out["state"] = "invalid"
    elif not out["chain_valid"]:
        out["state"] = "chain_broken"
    elif out["signature_status"] == "invalid":
        out["state"] = "signature_invalid"
    elif out["signature_status"] == "key_unknown":
        out["state"] = "key_unknown"
    elif out["signature_status"] == "unverified":
        out["state"] = "signature_unverified"
    elif hr.get("state") != "ok":
        out["state"] = "head_invalid"
    elif not out["head_recorded"]:
        out["state"] = "head_not_recorded"
    elif not out["head_is_latest"]:
        out["state"] = "head_not_latest"
    else:
        out["state"] = "ok"
        out["valid"] = True
    return out


def _history_genesis_anchor_head_history_head_signature(secret: str, doc: dict) -> str:
    body = {k: v for k, v in doc.items() if k != "sig"}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hmac.new(str(secret).encode("utf-8"), msg, hashlib.sha256).hexdigest()


def build_history_genesis_anchor_head_history_head(history_path: str | Path, secret: str) -> dict:
    sec = str(secret or "")
    if not sec:
        raise ValueError("链头历史链头签名密钥不能为空")
    hp = Path(history_path)
    if not hp.exists():
        raise FileNotFoundError(f"链头历史文件不存在：{hp}")
    try:
        rows = read_history_genesis_anchor_head_history(hp)
    except ValueError:
        raise ValueError("链头历史包含无法解析的 JSON 行，无法生成链头历史链头")
    if not rows:
        raise ValueError("链头历史为空，无法生成链头历史链头")
    for i, r in enumerate(rows):
        if not isinstance(r, dict) or r.get("hseq") != i + 1:
            raise ValueError("链头历史格式异常（hseq 不连续），无法生成链头历史链头")
        hs = str(r.get("hash") or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", hs) or hs != _history_genesis_anchor_head_history_hash(r):
            raise ValueError("链头历史 hash 校验失败，无法生成链头历史链头")
    last = rows[-1]
    for k in ("genesis_sig", "anchor_sig", "head_hash"):
        if not re.fullmatch(r"[0-9a-f]{64}", str(last.get(k) or "").strip().lower()):
            raise ValueError("链头历史末条字段不完整（head_hash/genesis_sig/anchor_sig）")
    kid = str(last.get("head_key_id") or "").strip()
    if not kid:
        raise ValueError("链头历史末条缺少 head_key_id")
    doc = {"version": HISTORY_GENESIS_ANCHOR_HEAD_HISTORY_HEAD_VERSION,
           "kind": HISTORY_GENESIS_ANCHOR_HEAD_HISTORY_HEAD_KIND,
           "hseq": len(rows), "entries": len(rows),
           "head_hash": str(last.get("hash") or "").strip().lower(),
           "last_head_hash": str(last.get("head_hash") or "").strip().lower(),
           "genesis_sig": str(last.get("genesis_sig") or "").strip().lower(),
           "anchor_sig": str(last.get("anchor_sig") or "").strip().lower(),
           "key_id": kid, "created_at": _now(), "sig_algo": WATCH_VERIFY_SIG_ALGO}
    doc["sig"] = _history_genesis_anchor_head_history_head_signature(sec, doc)
    return doc


def write_history_genesis_anchor_head_history_head(history_path: str | Path, out_path: str | Path,
                                                   secret: str, force: bool = False) -> dict:
    op = Path(out_path)
    if op.exists() and not force:
        raise FileExistsError(f"链头历史链头文件已存在（如需覆盖请显式加 --force）：{op}")
    doc = build_history_genesis_anchor_head_history_head(history_path, secret)
    op.parent.mkdir(parents=True, exist_ok=True)
    tmp = op.with_name(op.name + ".tmp")
    tmp.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(str(tmp), str(op))
    return {"path": str(op), "hseq": doc["hseq"], "entries": doc["entries"],
            "head_hash": doc["head_hash"], "last_head_hash": doc["last_head_hash"],
            "key_id": doc["key_id"], "created_at": doc["created_at"]}


def load_history_genesis_anchor_head_history_head(head_path: str | Path, secret: str = "",
                                                  keys: dict | None = None) -> dict:
    p = Path(head_path)
    out = {"path": str(p), "present": p.exists(), "valid": False, "format_valid": False,
           "hseq": None, "entries": None, "head_hash": "", "last_head_hash": "",
           "genesis_sig": "", "anchor_sig": "", "key_id": "", "created_at": "",
           "sig_algo": "", "signature_status": "none", "reasons": [], "state": "missing"}
    if not out["present"]:
        return out
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        out["reasons"].append("INVALID_JSON")
        out["state"] = "invalid"
        return out
    if not isinstance(raw, dict):
        out["reasons"].append("NOT_OBJECT")
        out["state"] = "invalid"
        return out
    fmt: list[str] = []
    if raw.get("version") != HISTORY_GENESIS_ANCHOR_HEAD_HISTORY_HEAD_VERSION:
        fmt.append("VERSION_INVALID")
    if raw.get("kind") != HISTORY_GENESIS_ANCHOR_HEAD_HISTORY_HEAD_KIND:
        fmt.append("KIND_INVALID")
    hseq = raw.get("hseq")
    entries = raw.get("entries")
    if not isinstance(hseq, int) or isinstance(hseq, bool) or hseq < 1:
        fmt.append("HSEQ_INVALID")
    if not isinstance(entries, int) or isinstance(entries, bool) or entries < 1:
        fmt.append("ENTRIES_INVALID")
    elif isinstance(hseq, int) and hseq != entries:
        fmt.append("HSEQ_ENTRIES_MISMATCH")
    hh = str(raw.get("head_hash") or "").strip().lower()
    lhh = str(raw.get("last_head_hash") or "").strip().lower()
    gs = str(raw.get("genesis_sig") or "").strip().lower()
    asig = str(raw.get("anchor_sig") or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", hh):
        fmt.append("HEAD_HASH_INVALID")
    if not re.fullmatch(r"[0-9a-f]{64}", lhh):
        fmt.append("LAST_HEAD_HASH_INVALID")
    if not re.fullmatch(r"[0-9a-f]{64}", gs):
        fmt.append("GENESIS_SIG_INVALID")
    if not re.fullmatch(r"[0-9a-f]{64}", asig):
        fmt.append("ANCHOR_SIG_INVALID")
    kid = str(raw.get("key_id") or "").strip()
    if not kid:
        fmt.append("KEY_ID_MISSING")
    if not str(raw.get("created_at") or "").strip():
        fmt.append("CREATED_AT_MISSING")
    if raw.get("sig_algo") != WATCH_VERIFY_SIG_ALGO:
        fmt.append("SIG_ALGO_INVALID")
    out.update({"hseq": hseq if isinstance(hseq, int) and not isinstance(hseq, bool) else None,
                "entries": entries if isinstance(entries, int) and not isinstance(entries, bool) else None,
                "head_hash": hh, "last_head_hash": lhh, "genesis_sig": gs, "anchor_sig": asig,
                "key_id": kid, "created_at": str(raw.get("created_at") or ""),
                "sig_algo": str(raw.get("sig_algo") or "")})
    out["format_valid"] = not fmt
    if fmt:
        out["reasons"] = fmt
        out["state"] = "invalid"
        return out
    sig = raw.get("sig")
    if not isinstance(sig, str) or not sig.strip():
        out["signature_status"] = "unsigned"
        out["state"] = "unsigned"
        return out
    sig = sig.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", sig):
        out["signature_status"] = "invalid"
        out["reasons"] = ["SIG_FORMAT_INVALID"]
        out["state"] = "signature_invalid"
        return out
    kd = keys or {}
    if kd:
        if kid in kd:
            sec = kd[kid]
        else:
            out["signature_status"] = "key_unknown"
            out["reasons"] = ["KEY_UNKNOWN"]
            out["state"] = "key_unknown"
            return out
    else:
        sec = str(secret or "")
    if not sec:
        out["signature_status"] = "unverified"
        out["state"] = "signature_unverified"
        return out
    if hmac.compare_digest(sig, _history_genesis_anchor_head_history_head_signature(sec, raw)):
        out["signature_status"] = "valid"
        out["valid"] = True
        out["state"] = "ok"
    else:
        out["signature_status"] = "invalid"
        out["reasons"] = ["SIG_MISMATCH"]
        out["state"] = "signature_invalid"
    return out


def verify_history_genesis_anchor_head_history_head(head_path: str | Path, history_result: dict,
                                                    secret: str = "", keys: dict | None = None) -> dict:
    out = load_history_genesis_anchor_head_history_head(head_path, secret, keys)
    out["history_state"] = str((history_result or {}).get("state") or "")
    out["mismatches"] = []
    if out.get("state") != "ok":
        return out
    if out["history_state"] != "ok":
        out["valid"] = False
        out["state"] = "history_invalid"
        return out
    latest = (history_result or {}).get("latest") or {}
    mm = []
    if out.get("hseq") != (history_result or {}).get("hseq_last"):
        mm.append("hseq")
    if out.get("entries") != (history_result or {}).get("entries"):
        mm.append("entries")
    if out.get("head_hash") != str((history_result or {}).get("head_hash") or ""):
        mm.append("head_hash")
    if out.get("last_head_hash") != str(latest.get("head_hash") or "").lower():
        mm.append("last_head_hash")
    if out.get("genesis_sig") != str(latest.get("genesis_sig") or "").lower():
        mm.append("genesis_sig")
    if out.get("anchor_sig") != str(latest.get("anchor_sig") or "").lower():
        mm.append("anchor_sig")
    if out.get("key_id") != str(latest.get("head_key_id") or ""):
        mm.append("key_id")
    out["mismatches"] = mm
    if mm:
        out["valid"] = False
        out["state"] = "mismatch"
    return out


def _history_genesis_anchor_head_history_head_history_signature(secret: str, entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "sig"}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hmac.new(str(secret).encode("utf-8"), msg, hashlib.sha256).hexdigest()


def _history_genesis_anchor_head_history_head_history_hash(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k not in ("hash", "sig")}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(msg).hexdigest()


def read_history_genesis_anchor_head_history_head_history(history_path: str | Path) -> list[dict]:
    p = Path(history_path)
    rows = []
    for ln in p.read_text(encoding="utf-8").splitlines():
        if ln.strip():
            rows.append(json.loads(ln))
    return rows


def build_history_genesis_anchor_head_history_head_history_entry(cp_doc: dict, secret: str,
                                                                 hseq: int, prev_hash: str = "") -> dict:
    if not isinstance(cp_doc, dict):
        raise ValueError("链头历史链头对象无效")
    if cp_doc.get("version") != HISTORY_GENESIS_ANCHOR_HEAD_HISTORY_HEAD_VERSION \
            or cp_doc.get("kind") != HISTORY_GENESIS_ANCHOR_HEAD_HISTORY_HEAD_KIND:
        raise ValueError("链头历史链头 version/kind 无效")
    cphs = cp_doc.get("hseq")
    cpents = cp_doc.get("entries")
    if not isinstance(cphs, int) or isinstance(cphs, bool) or cphs < 1 \
            or not isinstance(cpents, int) or isinstance(cpents, bool) or cpents < 1:
        raise ValueError("链头历史链头 hseq/entries 必须为正整数")
    hh = str(cp_doc.get("head_hash") or "").strip().lower()
    lhh = str(cp_doc.get("last_head_hash") or "").strip().lower()
    gs = str(cp_doc.get("genesis_sig") or "").strip().lower()
    asig = str(cp_doc.get("anchor_sig") or "").strip().lower()
    kid = str(cp_doc.get("key_id") or "").strip()
    if not re.fullmatch(r"[0-9a-f]{64}", hh) or not re.fullmatch(r"[0-9a-f]{64}", lhh) \
            or not re.fullmatch(r"[0-9a-f]{64}", gs) or not re.fullmatch(r"[0-9a-f]{64}", asig) or not kid:
        raise ValueError("链头历史链头字段不完整（head_hash/last_head_hash/genesis_sig/anchor_sig/key_id）")
    sec = str(secret or "")
    if not sec:
        raise ValueError("链头历史链头历史签名密钥不能为空")
    if not isinstance(hseq, int) or isinstance(hseq, bool) or hseq < 1:
        raise ValueError("链头历史链头历史 hseq 必须为正整数")
    ph = str(prev_hash or "")
    if hseq == 1:
        ph = ph or ("0" * 64)
    if not re.fullmatch(r"[0-9a-f]{64}", ph):
        raise ValueError("链头历史链头历史 prev_hash 必须是 64 位十六进制 SHA-256 值")
    entry = {"version": HISTORY_GENESIS_ANCHOR_HEAD_HISTORY_HEAD_HISTORY_VERSION,
             "kind": HISTORY_GENESIS_ANCHOR_HEAD_HISTORY_HEAD_HISTORY_KIND,
             "hseq": hseq, "timestamp": _now(), "cp_hseq": cphs, "cp_entries": cpents,
             "cp_head_hash": hh, "cp_last_head_hash": lhh, "genesis_sig": gs,
             "anchor_sig": asig, "cp_key_id": kid, "prev_hash": ph,
             "sig_algo": WATCH_VERIFY_SIG_ALGO}
    entry["hash"] = _history_genesis_anchor_head_history_head_history_hash(entry)
    entry["sig"] = _history_genesis_anchor_head_history_head_history_signature(sec, entry)
    return entry


def _hhh_history_content_key(d: dict) -> tuple:
    return (d.get("cp_hseq"), d.get("cp_entries"), str(d.get("cp_head_hash") or "").lower(),
            str(d.get("cp_last_head_hash") or "").lower(), str(d.get("genesis_sig") or "").lower(),
            str(d.get("anchor_sig") or "").lower(), str(d.get("cp_key_id") or ""))


def append_history_genesis_anchor_head_history_head_history(history_path: str | Path, cp_doc: dict,
                                                            secret: str) -> dict:
    hp = Path(history_path)
    hp.parent.mkdir(parents=True, exist_ok=True)
    rows: list[dict] = []
    if hp.exists():
        try:
            rows = read_history_genesis_anchor_head_history_head_history(hp)
        except ValueError:
            raise ValueError("链头历史链头历史包含无法解析的 JSON 行，拒绝追加")
        for i, r in enumerate(rows):
            if not isinstance(r, dict) or r.get("hseq") != i + 1:
                raise ValueError("链头历史链头历史格式异常（hseq 不连续），拒绝追加")
    if rows:
        last = rows[-1]
        new_key = (cp_doc.get("hseq"), cp_doc.get("entries"),
                   str(cp_doc.get("head_hash") or "").lower(),
                   str(cp_doc.get("last_head_hash") or "").lower(),
                   str(cp_doc.get("genesis_sig") or "").lower(),
                   str(cp_doc.get("anchor_sig") or "").lower(),
                   str(cp_doc.get("key_id") or ""))
        if _hhh_history_content_key(last) == new_key:
            return {"path": str(hp), "appended": False, "hseq": int(last.get("hseq") or 0),
                    "hash": str(last.get("hash") or ""), "entries": len(rows)}
        hseq = len(rows) + 1
        prev_hash = str(last.get("hash") or "")
    else:
        hseq = 1
        prev_hash = "0" * 64
    entry = build_history_genesis_anchor_head_history_head_history_entry(cp_doc, secret, hseq, prev_hash)
    with open(hp, "a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return {"path": str(hp), "appended": True, "hseq": hseq,
            "hash": entry["hash"], "entries": len(rows) + 1}


def verify_history_genesis_anchor_head_history_head_history(history_path: str | Path, cp_result: dict,
                                                             secret: str = "", keys: dict | None = None) -> dict:
    p = Path(history_path)
    out = {"path": str(p), "present": p.exists(), "valid": False, "format_valid": False,
           "chain_valid": False, "signature_status": "none", "entries": 0,
           "hseq_last": 0, "head_hash": "", "first_hash": "", "checkpoint_recorded": False,
           "checkpoint_is_latest": False, "reasons": [], "state": "missing", "latest": None,
           "checkpoint_state": str((cp_result or {}).get("state") or "")}
    if not out["present"]:
        return out
    try:
        rows = read_history_genesis_anchor_head_history_head_history(p)
    except (OSError, ValueError):
        out["reasons"] = ["HISTORY_UNPARSABLE"]
        out["state"] = "invalid"
        return out
    if not rows:
        out["reasons"] = ["HISTORY_EMPTY"]
        out["state"] = "invalid"
        return out
    fmt: list[str] = []
    chain: list[str] = []
    sig_statuses: list[str] = []
    expected_prev = "0" * 64
    for i, r in enumerate(rows):
        if not isinstance(r, dict):
            fmt.append("ENTRY_NOT_OBJECT")
            continue
        if r.get("version") != HISTORY_GENESIS_ANCHOR_HEAD_HISTORY_HEAD_HISTORY_VERSION:
            fmt.append("ENTRY_VERSION_INVALID")
        if r.get("kind") != HISTORY_GENESIS_ANCHOR_HEAD_HISTORY_HEAD_HISTORY_KIND:
            fmt.append("ENTRY_KIND_INVALID")
        if r.get("hseq") != i + 1 or isinstance(r.get("hseq"), bool):
            chain.append("HSEQ_GAP")
        if str(r.get("prev_hash") or "") != expected_prev:
            chain.append("PREV_HASH_MISMATCH")
        hs = str(r.get("hash") or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", hs) or hs != _history_genesis_anchor_head_history_head_history_hash(r):
            chain.append("HASH_MISMATCH")
        expected_prev = hs if re.fullmatch(r"[0-9a-f]{64}", hs) else ""
        for k in ("cp_head_hash", "cp_last_head_hash", "genesis_sig", "anchor_sig"):
            if not re.fullmatch(r"[0-9a-f]{64}", str(r.get(k) or "").strip().lower()):
                fmt.append("ENTRY_" + k.upper() + "_INVALID")
        for k in ("cp_hseq", "cp_entries"):
            v = r.get(k)
            if not isinstance(v, int) or isinstance(v, bool) or v < 1:
                fmt.append("ENTRY_" + k.upper() + "_INVALID")
        if not str(r.get("cp_key_id") or "").strip():
            fmt.append("ENTRY_CP_KEY_ID_MISSING")
        if r.get("sig_algo") != WATCH_VERIFY_SIG_ALGO:
            fmt.append("ENTRY_SIG_ALGO_INVALID")
        sig = r.get("sig")
        if not isinstance(sig, str) or not sig.strip():
            sig_statuses.append("invalid")
            out["reasons"].append("ENTRY_UNSIGNED")
            continue
        sig = sig.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", sig):
            sig_statuses.append("invalid")
            out["reasons"].append("ENTRY_SIG_FORMAT_INVALID")
            continue
        kd = keys or {}
        if kd:
            kid = str(r.get("cp_key_id") or "")
            if kid and kid in kd:
                sec = kd[kid]
            else:
                sig_statuses.append("key_unknown")
                continue
        else:
            sec = str(secret or "")
        if not sec:
            sig_statuses.append("unverified")
            continue
        if hmac.compare_digest(sig, _history_genesis_anchor_head_history_head_history_signature(sec, r)):
            sig_statuses.append("valid")
        else:
            sig_statuses.append("invalid")
            out["reasons"].append("ENTRY_SIG_MISMATCH")
    out["entries"] = len(rows)
    _first = rows[0] if isinstance(rows[0], dict) else {}
    out["first_hash"] = str(_first.get("hash") or "")
    last = rows[-1] if isinstance(rows[-1], dict) else {}
    out["latest"] = last
    out["hseq_last"] = int(last.get("hseq") or 0) if isinstance(last.get("hseq"), int) else 0
    out["head_hash"] = str(last.get("hash") or "")
    out["format_valid"] = not fmt
    out["chain_valid"] = (not chain) and bool(out["format_valid"])
    if "invalid" in sig_statuses:
        out["signature_status"] = "invalid"
    elif "key_unknown" in sig_statuses:
        out["signature_status"] = "key_unknown"
    elif "unverified" in sig_statuses:
        out["signature_status"] = "unverified"
    elif sig_statuses and all(x == "valid" for x in sig_statuses):
        out["signature_status"] = "valid"
    else:
        out["signature_status"] = "invalid"
    out["reasons"].extend(fmt)
    out["reasons"].extend(chain)
    cr = cp_result or {}
    cur_key = (cr.get("hseq"), cr.get("entries"), str(cr.get("head_hash") or "").lower(),
               str(cr.get("last_head_hash") or "").lower(), str(cr.get("genesis_sig") or "").lower(),
               str(cr.get("anchor_sig") or "").lower(), str(cr.get("key_id") or ""))
    matched = None
    for i, r in enumerate(rows):
        if isinstance(r, dict) and _hhh_history_content_key(r) == cur_key and cr.get("hseq") is not None:
            matched = i
            break
    if matched is not None:
        out["checkpoint_recorded"] = True
        out["checkpoint_is_latest"] = (matched == len(rows) - 1)
    if not out["format_valid"]:
        out["state"] = "invalid"
    elif not out["chain_valid"]:
        out["state"] = "chain_broken"
    elif out["signature_status"] == "invalid":
        out["state"] = "signature_invalid"
    elif out["signature_status"] == "key_unknown":
        out["state"] = "key_unknown"
    elif out["signature_status"] == "unverified":
        out["state"] = "signature_unverified"
    elif cr.get("state") != "ok":
        out["state"] = "checkpoint_invalid"
    elif not out["checkpoint_recorded"]:
        out["state"] = "checkpoint_not_recorded"
    elif not out["checkpoint_is_latest"]:
        out["state"] = "checkpoint_not_latest"
    else:
        out["state"] = "ok"
        out["valid"] = True
    return out


GENESIS_VERIFY_ATTEST_VERSION = 1
GENESIS_VERIFY_ATTEST_KIND = "llm-genesis-verify-attestation"
GENESIS_ATTEST_STAGES = ("anchor", "anchor_history", "ledger_head", "head_history",
                         "checkpoint", "checkpoint_history")


def _genesis_verify_attest_signature(secret: str, raw: dict) -> str:
    body = {k: v for k, v in raw.items() if k != "sig"}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hmac.new(str(secret).encode("utf-8"), msg, hashlib.sha256).hexdigest()


def _genesis_verify_attest_state(doc: dict | None) -> str:
    if not isinstance(doc, dict) or not doc.get("present"):
        return "missing"
    if not doc.get("format_valid"):
        return "invalid"
    ss = str(doc.get("signature_status") or "")
    return {"valid": "ok", "unsigned": "unsigned", "invalid": "signature_invalid",
            "key_unknown": "key_unknown", "unverified": "signature_unverified"}.get(ss, "invalid")


def build_genesis_verify_attestation(bundle: dict, secret: str, key_id: str = "genesis") -> dict:
    if not isinstance(bundle, dict):
        raise ValueError("创世链校验回执需要 bundle 结果字典")
    kid = str(key_id or "").strip()
    if not kid:
        raise ValueError("校验回执 key_id 不能为空")
    sec = str(secret or "")
    if not sec:
        raise ValueError("校验回执签名密钥不能为空")
    states = bundle.get("stage_states")
    if not isinstance(states, dict):
        raise ValueError("校验回执 stage_states 缺失")
    norm_states = {str(k): str(v) for k, v in states.items()}
    faults = [str(x) for x in (bundle.get("faults") or [])]
    pin = str(bundle.get("genesis_pin") or "").strip().lower()
    if pin and not re.fullmatch(r"[0-9a-f]{64}", pin):
        raise ValueError("校验回执 genesis_pin 必须是 64 位十六进制 SHA-256 值")
    raw = {"version": GENESIS_VERIFY_ATTEST_VERSION, "kind": GENESIS_VERIFY_ATTEST_KIND,
           "created_at": _now(), "valid": bool(bundle.get("valid")),
           "bundle_state": str(bundle.get("state") or "fail"), "faults": faults,
           "stage_states": norm_states, "genesis_pin": pin,
           "genesis_pin_state": str(bundle.get("genesis_pin_state") or ""),
           "first_hash": str(bundle.get("first_hash") or "").strip().lower(),
           "key_id": kid, "sig_algo": WATCH_VERIFY_SIG_ALGO, "sig": ""}
    raw["sig"] = _genesis_verify_attest_signature(sec, raw)
    return raw


def load_genesis_verify_attestation(attest_path: str | Path, secret: str = "",
                                    keys: dict | None = None) -> dict:
    p = Path(attest_path)
    out = {"path": str(p), "present": p.exists(), "valid": False, "format_valid": False,
           "version": None, "kind": "", "created_at": "", "attest_valid": False,
           "bundle_state": "", "faults": [], "stage_states": {}, "genesis_pin": "",
           "genesis_pin_state": "", "first_hash": "", "key_id": "", "sig_algo": "",
           "signature_status": "none", "reasons": [], "sig": ""}
    if not out["present"]:
        return out
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        out["reasons"].append("ATTEST_JSON_INVALID")
        return out
    if not isinstance(raw, dict):
        out["reasons"].append("ATTEST_JSON_INVALID")
        return out
    fmt: list[str] = []
    if raw.get("version") != GENESIS_VERIFY_ATTEST_VERSION or isinstance(raw.get("version"), bool):
        fmt.append("ATTEST_VERSION_INVALID")
    else:
        out["version"] = raw.get("version")
    kind = raw.get("kind")
    if isinstance(kind, str) and kind == GENESIS_VERIFY_ATTEST_KIND:
        out["kind"] = kind
    else:
        fmt.append("ATTEST_KIND_INVALID")
    ca = raw.get("created_at")
    if isinstance(ca, str) and ca.strip():
        out["created_at"] = ca
    else:
        fmt.append("ATTEST_CREATED_AT_MISSING")
    av = raw.get("valid")
    if isinstance(av, bool):
        out["attest_valid"] = av
    else:
        fmt.append("ATTEST_VALID_INVALID")
    faults = raw.get("faults")
    if isinstance(faults, list) and all(isinstance(x, str) for x in faults):
        out["faults"] = list(faults)
    else:
        fmt.append("ATTEST_FAULTS_INVALID")
    states = raw.get("stage_states")
    if isinstance(states, dict) and all(isinstance(k, str) and isinstance(v, str)
                                         for k, v in states.items()):
        out["stage_states"] = {str(k): str(v) for k, v in states.items()}
    else:
        fmt.append("ATTEST_STAGES_INVALID")
    bs = raw.get("bundle_state")
    if isinstance(bs, str):
        out["bundle_state"] = bs
    else:
        fmt.append("ATTEST_BUNDLE_STATE_INVALID")
    gp = raw.get("genesis_pin")
    if isinstance(gp, str) and (gp == "" or re.fullmatch(r"[0-9a-f]{64}", gp.strip().lower())):
        out["genesis_pin"] = gp.strip().lower()
    else:
        fmt.append("ATTEST_GENESIS_PIN_INVALID")
    gps = raw.get("genesis_pin_state")
    if isinstance(gps, str):
        out["genesis_pin_state"] = gps
    else:
        fmt.append("ATTEST_GENESIS_PIN_STATE_INVALID")
    fh = raw.get("first_hash")
    if isinstance(fh, str) and (fh == "" or re.fullmatch(r"[0-9a-f]{64}", fh.strip().lower())):
        out["first_hash"] = fh.strip().lower()
    else:
        fmt.append("ATTEST_FIRST_HASH_INVALID")
    kid = raw.get("key_id")
    if isinstance(kid, str) and kid.strip():
        out["key_id"] = kid.strip()
    else:
        fmt.append("ATTEST_KEY_ID_MISSING")
    sa = raw.get("sig_algo")
    if isinstance(sa, str) and sa == WATCH_VERIFY_SIG_ALGO:
        out["sig_algo"] = sa
    else:
        fmt.append("ATTEST_SIG_ALGO_INVALID")
    out["sig"] = str(raw.get("sig") or "").strip().lower()
    out["format_valid"] = not fmt
    out["reasons"] = list(fmt)
    sig = raw.get("sig")
    if not isinstance(sig, str) or not sig.strip():
        out["signature_status"] = "unsigned"
        return out
    if not re.fullmatch(r"[0-9a-f]{64}", sig):
        out["signature_status"] = "invalid"
        out["reasons"].append("SIG_FORMAT_INVALID")
        return out
    keys = keys or {}
    if keys:
        if out["key_id"] and out["key_id"] in keys:
            sec = keys[out["key_id"]]
        elif not out["key_id"] and len(keys) == 1:
            sec = next(iter(keys.values()))
        else:
            out["signature_status"] = "key_unknown"
            out["reasons"].append("KEY_UNKNOWN")
            return out
    else:
        sec = str(secret or "")
    if not sec:
        out["signature_status"] = "unverified"
        return out
    if hmac.compare_digest(out["sig"], _genesis_verify_attest_signature(sec, raw)):
        out["signature_status"] = "valid"
    else:
        out["signature_status"] = "invalid"
        out["reasons"].append("SIG_MISMATCH")
    out["valid"] = bool(out["format_valid"] and out["signature_status"] == "valid")
    return out


def verify_genesis_verify_attestation(attest_path: str | Path, secret: str = "",
                                      keys: dict | None = None,
                                      genesis_pin: str = "") -> dict:
    pin = str(genesis_pin or "").strip().lower()
    if pin and not re.fullmatch(r"[0-9a-f]{64}", pin):
        raise ValueError("genesis-pin 必须是 64 位十六进制 SHA-256 值")
    out = load_genesis_verify_attestation(attest_path, secret, keys)
    state = _genesis_verify_attest_state(out)
    out["state"] = state
    stages = out.get("stage_states") or {}
    out["all_stages_ok"] = (set(stages.keys()) == set(GENESIS_ATTEST_STAGES)
                            and all(stages.get(k) == "ok" for k in GENESIS_ATTEST_STAGES))
    faults: list[str] = []
    if state != "ok":
        faults.append(f"attestation:{state}")
    elif not out.get("attest_valid"):
        faults.append("attestation:not_valid")
    if state == "ok" and not out["all_stages_ok"]:
        faults.append("attestation:stages_not_ok")
    if state == "ok" and (out.get("faults") or []):
        faults.append("attestation:has_faults")
    pin_state = ""
    if pin:
        fh = str(out.get("first_hash") or "")
        if state != "ok" or not fh:
            pin_state = "invalid" if state == "ok" else ""
        elif fh == pin:
            pin_state = "ok"
        else:
            pin_state = "mismatch"
            faults.append("attestation:genesis_mismatch")
    out["expected_genesis_pin"] = pin
    out["pin_state"] = pin_state
    out["faults_gate"] = faults
    out["ok"] = bool(state == "ok" and out.get("valid") and out.get("attest_valid")
                     and out.get("all_stages_ok") and not (out.get("faults") or [])
                     and not faults and (not pin or pin_state == "ok"))
    out["result"] = "ok" if out["ok"] else "fail"
    return out


GENESIS_ATTEST_HISTORY_VERSION = 1
GENESIS_ATTEST_HISTORY_KIND = "llm-genesis-attest-history"


def _genesis_attest_history_hash(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k not in ("hash", "sig")}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(msg).hexdigest()


def _genesis_attest_history_signature(secret: str, entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "sig"}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hmac.new(str(secret).encode("utf-8"), msg, hashlib.sha256).hexdigest()


def _genesis_attest_content_key(d: dict | None) -> tuple:
    d = d or {}
    # 去重键按语义内容比较：不绑定 created_at/attest_sig，重复校验同一结论（即使隔秒重签）仍视为同一条
    kid = str(d.get("attest_key_id") if "attest_key_id" in d else d.get("key_id") or "").strip()
    fh = str(d.get("first_hash") or "").strip().lower()
    gp = str(d.get("genesis_pin") or "").strip().lower()
    bs = str(d.get("bundle_state") or "")
    states = d.get("stage_states") if isinstance(d.get("stage_states"), dict) else {}
    st = tuple(sorted((str(k), str(v)) for k, v in states.items()))
    av = bool(d.get("attest_valid") if "attest_valid" in d else d.get("valid"))
    return (kid, fh, gp, bs, av, st)


def build_genesis_attest_history_entry(attest_doc: dict, secret: str, hseq: int,
                                       prev_hash: str = "") -> dict:
    if not isinstance(attest_doc, dict):
        raise ValueError("校验回执历史需要回执对象")
    if attest_doc.get("version") != GENESIS_VERIFY_ATTEST_VERSION \
            or attest_doc.get("kind") != GENESIS_VERIFY_ATTEST_KIND:
        raise ValueError("校验回执 version/kind 无效")
    sig = str(attest_doc.get("sig") or "").strip().lower()
    kid = str(attest_doc.get("key_id") or "").strip()
    av = attest_doc.get("valid")
    states = attest_doc.get("stage_states")
    fh = str(attest_doc.get("first_hash") or "").strip().lower()
    gp = str(attest_doc.get("genesis_pin") or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", sig) or not kid or not isinstance(av, bool) \
            or not isinstance(states, dict) or not all(isinstance(k, str) and isinstance(v, str)
                                                       for k, v in states.items()) \
            or (fh and not re.fullmatch(r"[0-9a-f]{64}", fh)) \
            or (gp and not re.fullmatch(r"[0-9a-f]{64}", gp)):
        raise ValueError("校验回执字段不完整（sig/key_id/valid/stage_states/first_hash/genesis_pin）")
    sec = str(secret or "")
    if not sec:
        raise ValueError("校验回执历史签名密钥不能为空")
    if not isinstance(hseq, int) or isinstance(hseq, bool) or hseq < 1:
        raise ValueError("校验回执历史 hseq 必须为正整数")
    ph = str(prev_hash or "")
    if hseq == 1:
        ph = ph or ("0" * 64)
    if not re.fullmatch(r"[0-9a-f]{64}", ph):
        raise ValueError("校验回执历史 prev_hash 必须是 64 位十六进制 SHA-256 值")
    entry = {"version": GENESIS_ATTEST_HISTORY_VERSION,
             "kind": GENESIS_ATTEST_HISTORY_KIND, "hseq": hseq, "timestamp": _now(),
             "attest_sig": sig, "attest_key_id": kid, "attest_valid": av,
             "bundle_state": str(attest_doc.get("bundle_state") or ""),
             "stage_states": {str(k): str(v) for k, v in states.items()},
             "genesis_pin": gp, "genesis_pin_state": str(attest_doc.get("genesis_pin_state") or ""),
             "first_hash": fh, "prev_hash": ph, "sig_algo": WATCH_VERIFY_SIG_ALGO}
    entry["hash"] = _genesis_attest_history_hash(entry)
    entry["sig"] = _genesis_attest_history_signature(sec, entry)
    return entry


def read_genesis_attest_history(history_path: str | Path) -> list[dict]:
    p = Path(history_path)
    rows = []
    for ln in p.read_text(encoding="utf-8").splitlines():
        if ln.strip():
            rows.append(json.loads(ln))
    return rows


def append_genesis_attest_history(history_path: str | Path, attest_doc: dict,
                                  secret: str) -> dict:
    hp = Path(history_path)
    hp.parent.mkdir(parents=True, exist_ok=True)
    rows: list[dict] = []
    if hp.exists():
        try:
            rows = read_genesis_attest_history(hp)
        except (OSError, ValueError):
            raise ValueError("校验回执历史包含无法解析的 JSON 行，拒绝追加")
        for i, r in enumerate(rows):
            if not isinstance(r, dict) or r.get("hseq") != i + 1:
                raise ValueError("校验回执历史格式异常（hseq 不连续），拒绝追加")
    if rows:
        last = rows[-1]
        if _genesis_attest_content_key(last) == _genesis_attest_content_key(attest_doc):
            return {"path": str(hp), "appended": False, "hseq": int(last.get("hseq") or 0),
                    "hash": str(last.get("hash") or ""), "entries": len(rows)}
        hseq = len(rows) + 1
        prev_hash = str(last.get("hash") or "")
    else:
        hseq = 1
        prev_hash = "0" * 64
    entry = build_genesis_attest_history_entry(attest_doc, secret, hseq, prev_hash)
    with open(hp, "a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return {"path": str(hp), "appended": True, "hseq": hseq,
            "hash": entry["hash"], "entries": len(rows) + 1}


def verify_genesis_attest_history(history_path: str | Path, attest_result: dict | None = None,
                                  secret: str = "", keys: dict | None = None,
                                  genesis_pin: str = "") -> dict:
    p = Path(history_path)
    gpin = str(genesis_pin or "").strip().lower()
    out = {"path": str(p), "present": p.exists(), "valid": False, "format_valid": False,
           "chain_valid": False, "signature_status": "none", "entries": 0,
           "hseq_last": 0, "head_hash": "", "first_hash": "", "reasons": [],
           "attestation_recorded": False, "attestation_is_latest": False, "latest": None,
           "attestation_state": "", "genesis_pin": gpin,
           "genesis_pin_state": ("missing" if gpin else "none"), "state": "missing"}
    if not out["present"]:
        return out
    try:
        rows = read_genesis_attest_history(p)
    except (OSError, ValueError):
        out["reasons"] = ["HISTORY_UNPARSABLE"]
        if gpin:
            out["genesis_pin_state"] = "invalid"
        out["state"] = "invalid"
        return out
    if not rows:
        out["reasons"] = ["HISTORY_EMPTY"]
        if gpin:
            out["genesis_pin_state"] = "invalid"
        out["state"] = "invalid"
        return out
    fmt: list[str] = []
    chain: list[str] = []
    sigs: list[str] = []
    expected_prev = "0" * 64
    for i, r in enumerate(rows):
        if not isinstance(r, dict):
            fmt.append("ENTRY_NOT_OBJECT")
            continue
        if r.get("version") != GENESIS_ATTEST_HISTORY_VERSION:
            fmt.append("ENTRY_VERSION_INVALID")
        if r.get("kind") != GENESIS_ATTEST_HISTORY_KIND:
            fmt.append("ENTRY_KIND_INVALID")
        if r.get("hseq") != i + 1 or isinstance(r.get("hseq"), bool):
            chain.append("HSEQ_GAP")
        if str(r.get("prev_hash") or "") != expected_prev:
            chain.append("PREV_HASH_MISMATCH")
        hs = str(r.get("hash") or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", hs) or hs != _genesis_attest_history_hash(r):
            chain.append("HASH_MISMATCH")
        expected_prev = hs if re.fullmatch(r"[0-9a-f]{64}", hs) else ""
        if not re.fullmatch(r"[0-9a-f]{64}", str(r.get("attest_sig") or "").strip().lower()):
            fmt.append("ENTRY_ATTEST_SIG_INVALID")
        if not str(r.get("attest_key_id") or "").strip():
            fmt.append("ENTRY_ATTEST_KEY_ID_MISSING")
        if not isinstance(r.get("attest_valid"), bool):
            fmt.append("ENTRY_ATTEST_VALID_INVALID")
        if not isinstance(r.get("bundle_state"), str):
            fmt.append("ENTRY_BUNDLE_STATE_INVALID")
        st = r.get("stage_states")
        if not isinstance(st, dict) or not all(isinstance(k, str) and isinstance(v, str)
                                               for k, v in st.items()):
            fmt.append("ENTRY_STAGE_STATES_INVALID")
        fh = r.get("first_hash")
        if not isinstance(fh, str) or (fh != "" and not re.fullmatch(r"[0-9a-f]{64}", fh.lower())):
            fmt.append("ENTRY_FIRST_HASH_INVALID")
        gp = r.get("genesis_pin")
        if not isinstance(gp, str) or (gp != "" and not re.fullmatch(r"[0-9a-f]{64}", gp.lower())):
            fmt.append("ENTRY_GENESIS_PIN_INVALID")
        if not isinstance(r.get("genesis_pin_state"), str):
            fmt.append("ENTRY_GENESIS_PIN_STATE_INVALID")
        if r.get("sig_algo") != WATCH_VERIFY_SIG_ALGO:
            fmt.append("ENTRY_SIG_ALGO_INVALID")
        sig = r.get("sig")
        if not isinstance(sig, str) or not sig.strip():
            sigs.append("invalid")
            out["reasons"].append("ENTRY_UNSIGNED")
            continue
        sig = sig.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", sig):
            sigs.append("invalid")
            out["reasons"].append("ENTRY_SIG_FORMAT_INVALID")
            continue
        kd = keys or {}
        if kd:
            kid = str(r.get("attest_key_id") or "")
            if kid and kid in kd:
                sec = kd[kid]
            else:
                sigs.append("key_unknown")
                continue
        else:
            sec = str(secret or "")
        if not sec:
            sigs.append("unverified")
            continue
        if hmac.compare_digest(sig, _genesis_attest_history_signature(sec, r)):
            sigs.append("valid")
        else:
            sigs.append("invalid")
            out["reasons"].append("ENTRY_SIG_MISMATCH")
    out["entries"] = len(rows)
    _first = rows[0] if isinstance(rows[0], dict) else {}
    out["first_hash"] = str(_first.get("hash") or "")
    last = rows[-1] if isinstance(rows[-1], dict) else {}
    out["latest"] = last
    out["hseq_last"] = int(last.get("hseq") or 0) if isinstance(last.get("hseq"), int) else 0
    out["head_hash"] = str(last.get("hash") or "")
    out["format_valid"] = not fmt
    out["chain_valid"] = not chain
    out["reasons"].extend(fmt + chain)
    if fmt:
        out["signature_status"] = "invalid"
        if gpin:
            out["genesis_pin_state"] = "invalid"
        out["state"] = "invalid"
        return out
    if chain:
        out["signature_status"] = "invalid"
        if gpin:
            out["genesis_pin_state"] = "chain_broken"
        out["state"] = "chain_broken"
        return out
    if "invalid" in sigs:
        out["signature_status"] = "invalid"
        if gpin:
            out["genesis_pin_state"] = "signature_invalid"
        out["state"] = "signature_invalid"
        return out
    if "key_unknown" in sigs:
        out["signature_status"] = "key_unknown"
        if gpin:
            out["genesis_pin_state"] = "key_unknown"
        out["state"] = "key_unknown"
        return out
    if "unverified" in sigs:
        out["signature_status"] = "unverified"
        if gpin:
            out["genesis_pin_state"] = "signature_unverified"
        out["state"] = "signature_unverified"
        return out
    out["signature_status"] = "valid"
    out["valid"] = True
    if gpin:
        out["genesis_pin_state"] = "ok" if out["first_hash"] == gpin else "mismatch"
        if out["genesis_pin_state"] == "mismatch":
            out["valid"] = False
            out["state"] = "genesis_mismatch"
            return out
    if attest_result is not None:
        astate = str(attest_result.get("state") or _genesis_verify_attest_state(attest_result))
        out["attestation_state"] = astate
        if astate != "ok" or not attest_result.get("valid"):
            out["valid"] = False
            out["state"] = "attestation_invalid"
            return out
        cur_key = _genesis_attest_content_key(attest_result)
        keyset = [_genesis_attest_content_key(r) for r in rows if isinstance(r, dict)]
        out["attestation_recorded"] = cur_key in keyset
        out["attestation_is_latest"] = bool(keyset) and keyset[-1] == cur_key
        if not out["attestation_recorded"]:
            out["valid"] = False
            out["state"] = "attestation_not_recorded"
            return out
        if not out["attestation_is_latest"]:
            out["valid"] = False
            out["state"] = "attestation_not_latest"
            return out
    out["state"] = "ok"
    return out


GENESIS_ATTEST_HISTORY_HEAD_VERSION = 1
GENESIS_ATTEST_HISTORY_HEAD_KIND = "llm-genesis-attest-history-head"


def _genesis_attest_history_head_signature(secret: str, raw: dict) -> str:
    body = {k: v for k, v in raw.items() if k != "sig"}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hmac.new(str(secret).encode("utf-8"), msg, hashlib.sha256).hexdigest()


def _genesis_attest_history_head_state(doc: dict | None) -> str:
    if not isinstance(doc, dict) or not doc.get("present"):
        return "missing"
    if not doc.get("format_valid"):
        return "invalid"
    ss = str(doc.get("signature_status") or "")
    return {"valid": "ok", "unsigned": "unsigned", "invalid": "signature_invalid",
            "key_unknown": "key_unknown", "unverified": "signature_unverified"}.get(ss, "invalid")


def build_genesis_attest_history_head(history_result: dict, secret: str,
                                      key_id: str = "genesis") -> dict:
    if not isinstance(history_result, dict):
        raise ValueError("回执历史链头需要账本校验结果")
    hseq = history_result.get("hseq_last")
    entries = history_result.get("entries")
    hh = str(history_result.get("head_hash") or "").strip().lower()
    fh = str(history_result.get("first_hash") or "").strip().lower()
    kid = str(key_id or "").strip()
    sec = str(secret or "")
    if not isinstance(hseq, int) or isinstance(hseq, bool) or hseq < 1 \
            or not isinstance(entries, int) or isinstance(entries, bool) or entries < 1:
        raise ValueError("回执历史链头 hseq/entries 必须为正整数")
    if not re.fullmatch(r"[0-9a-f]{64}", hh) or not re.fullmatch(r"[0-9a-f]{64}", fh):
        raise ValueError("回执历史链头 head_hash/first_hash 必须是 64 位十六进制 SHA-256 值")
    if not kid:
        raise ValueError("回执历史链头 key_id 不能为空")
    if not sec:
        raise ValueError("回执历史链头签名密钥不能为空")
    raw = {"version": GENESIS_ATTEST_HISTORY_HEAD_VERSION,
           "kind": GENESIS_ATTEST_HISTORY_HEAD_KIND, "created_at": _now(),
           "hseq": hseq, "entries": entries, "head_hash": hh, "first_hash": fh,
           "key_id": kid, "sig_algo": WATCH_VERIFY_SIG_ALGO, "sig": ""}
    raw["sig"] = _genesis_attest_history_head_signature(sec, raw)
    return raw


def load_genesis_attest_history_head(head_path: str | Path, secret: str = "",
                                     keys: dict | None = None) -> dict:
    p = Path(head_path)
    out = {"path": str(p), "present": p.exists(), "valid": False, "format_valid": False,
           "version": None, "kind": "", "created_at": "", "hseq": None, "entries": None,
           "head_hash": "", "first_hash": "", "key_id": "", "sig_algo": "",
           "signature_status": "none", "reasons": [], "sig": ""}
    if not out["present"]:
        return out
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        out["reasons"].append("HEAD_JSON_INVALID")
        return out
    if not isinstance(raw, dict):
        out["reasons"].append("HEAD_JSON_INVALID")
        return out
    fmt: list[str] = []
    if raw.get("version") != GENESIS_ATTEST_HISTORY_HEAD_VERSION or isinstance(raw.get("version"), bool):
        fmt.append("HEAD_VERSION_INVALID")
    else:
        out["version"] = raw.get("version")
    kind = raw.get("kind")
    if isinstance(kind, str) and kind == GENESIS_ATTEST_HISTORY_HEAD_KIND:
        out["kind"] = kind
    else:
        fmt.append("HEAD_KIND_INVALID")
    ca = raw.get("created_at")
    if isinstance(ca, str) and ca.strip():
        out["created_at"] = ca
    else:
        fmt.append("HEAD_CREATED_AT_MISSING")
    for k in ("hseq", "entries"):
        v = raw.get(k)
        if isinstance(v, int) and not isinstance(v, bool) and v >= 1:
            out[k] = v
        else:
            fmt.append("HEAD_" + k.upper() + "_INVALID")
    for k in ("head_hash", "first_hash"):
        v = str(raw.get(k) or "").strip().lower()
        if re.fullmatch(r"[0-9a-f]{64}", v):
            out[k] = v
        else:
            fmt.append("HEAD_" + k.upper() + "_INVALID")
    kid = raw.get("key_id")
    if isinstance(kid, str) and kid.strip():
        out["key_id"] = kid.strip()
    else:
        fmt.append("HEAD_KEY_ID_MISSING")
    sa = raw.get("sig_algo")
    if isinstance(sa, str) and sa == WATCH_VERIFY_SIG_ALGO:
        out["sig_algo"] = sa
    else:
        fmt.append("HEAD_SIG_ALGO_INVALID")
    out["sig"] = str(raw.get("sig") or "").strip().lower()
    out["format_valid"] = not fmt
    out["reasons"] = list(fmt)
    sig = raw.get("sig")
    if not isinstance(sig, str) or not sig.strip():
        out["signature_status"] = "unsigned"
        return out
    if not re.fullmatch(r"[0-9a-f]{64}", sig):
        out["signature_status"] = "invalid"
        out["reasons"].append("SIG_FORMAT_INVALID")
        return out
    keys = keys or {}
    if keys:
        if out["key_id"] and out["key_id"] in keys:
            sec = keys[out["key_id"]]
        elif not out["key_id"] and len(keys) == 1:
            sec = next(iter(keys.values()))
        else:
            out["signature_status"] = "key_unknown"
            out["reasons"].append("KEY_UNKNOWN")
            return out
    else:
        sec = str(secret or "")
    if not sec:
        out["signature_status"] = "unverified"
        return out
    if hmac.compare_digest(out["sig"], _genesis_attest_history_head_signature(sec, raw)):
        out["signature_status"] = "valid"
    else:
        out["signature_status"] = "invalid"
        out["reasons"].append("SIG_MISMATCH")
    out["valid"] = bool(out["format_valid"] and out["signature_status"] == "valid")
    return out


def verify_genesis_attest_history_head(head_path: str | Path, history_result: dict,
                                       secret: str = "", keys: dict | None = None) -> dict:
    out = load_genesis_attest_history_head(head_path, secret, keys)
    out["state"] = _genesis_attest_history_head_state(out)
    hres = history_result or {}
    out["history_state"] = str(hres.get("state") or "")
    out["mismatches"] = []
    if out["state"] != "ok":
        return out
    if out["history_state"] != "ok":
        out["valid"] = False
        out["state"] = "history_invalid"
        return out
    mm: list[str] = []
    if out.get("hseq") != hres.get("hseq_last"):
        mm.append("hseq")
    if out.get("entries") != hres.get("entries"):
        mm.append("entries")
    if str(out.get("head_hash") or "") != str(hres.get("head_hash") or ""):
        mm.append("head_hash")
    if str(out.get("first_hash") or "") != str(hres.get("first_hash") or ""):
        mm.append("first_hash")
    out["mismatches"] = mm
    if mm:
        out["valid"] = False
        out["state"] = "head_mismatch"
        return out
    out["state"] = "ok"
    return out


GENESIS_ATTEST_HEAD_HISTORY_VERSION = 1
GENESIS_ATTEST_HEAD_HISTORY_KIND = "llm-genesis-attest-history-head-history"


def _genesis_attest_head_history_hash(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k not in ("hash", "sig")}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(msg).hexdigest()


def _genesis_attest_head_history_signature(secret: str, entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "sig"}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hmac.new(str(secret).encode("utf-8"), msg, hashlib.sha256).hexdigest()


def _genesis_attest_head_content_key(d: dict | None) -> tuple:
    d = d or {}
    if "head_sig" in d:
        sig = str(d.get("head_sig") or "").strip().lower()
        kid = str(d.get("head_key_id") or "").strip()
        hseq = d.get("head_hseq")
        entries = d.get("head_entries")
    else:
        sig = str(d.get("sig") or "").strip().lower()
        kid = str(d.get("key_id") or "").strip()
        hseq = d.get("hseq")
        entries = d.get("entries")
    hh = str(d.get("head_hash") or "").strip().lower()
    fh = str(d.get("first_hash") or "").strip().lower()
    return (sig, kid, hseq, entries, hh, fh)


def build_genesis_attest_head_history_entry(head_doc: dict, secret: str, hseq: int,
                                            prev_hash: str = "") -> dict:
    if not isinstance(head_doc, dict):
        raise ValueError("回执历史链头历史需要链头对象")
    if head_doc.get("version") != GENESIS_ATTEST_HISTORY_HEAD_VERSION \
            or head_doc.get("kind") != GENESIS_ATTEST_HISTORY_HEAD_KIND:
        raise ValueError("回执历史链头 version/kind 无效")
    sig = str(head_doc.get("sig") or "").strip().lower()
    kid = str(head_doc.get("key_id") or "").strip()
    hs = head_doc.get("hseq")
    es = head_doc.get("entries")
    hh = str(head_doc.get("head_hash") or "").strip().lower()
    fh = str(head_doc.get("first_hash") or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", sig) or not kid \
            or not isinstance(hs, int) or isinstance(hs, bool) or hs < 1 \
            or not isinstance(es, int) or isinstance(es, bool) or es < 1 \
            or not re.fullmatch(r"[0-9a-f]{64}", hh) or not re.fullmatch(r"[0-9a-f]{64}", fh):
        raise ValueError("回执历史链头字段不完整（sig/key_id/hseq/entries/head_hash/first_hash）")
    sec = str(secret or "")
    if not sec:
        raise ValueError("回执历史链头历史签名密钥不能为空")
    if not isinstance(hseq, int) or isinstance(hseq, bool) or hseq < 1:
        raise ValueError("回执历史链头历史 hseq 必须为正整数")
    ph = str(prev_hash or "")
    if hseq == 1:
        ph = ph or ("0" * 64)
    if not re.fullmatch(r"[0-9a-f]{64}", ph):
        raise ValueError("回执历史链头历史 prev_hash 必须是 64 位十六进制 SHA-256 值")
    entry = {"version": GENESIS_ATTEST_HEAD_HISTORY_VERSION,
             "kind": GENESIS_ATTEST_HEAD_HISTORY_KIND, "hseq": hseq, "timestamp": _now(),
             "head_hseq": hs, "head_entries": es, "head_hash": hh, "first_hash": fh,
             "head_key_id": kid, "head_sig": sig,
             "head_created_at": str(head_doc.get("created_at") or ""),
             "prev_hash": ph, "sig_algo": WATCH_VERIFY_SIG_ALGO}
    entry["hash"] = _genesis_attest_head_history_hash(entry)
    entry["sig"] = _genesis_attest_head_history_signature(sec, entry)
    return entry


def read_genesis_attest_head_history(history_path: str | Path) -> list[dict]:
    p = Path(history_path)
    rows = []
    for ln in p.read_text(encoding="utf-8").splitlines():
        if ln.strip():
            rows.append(json.loads(ln))
    return rows


def append_genesis_attest_head_history(history_path: str | Path, head_doc: dict,
                                       secret: str) -> dict:
    hp = Path(history_path)
    hp.parent.mkdir(parents=True, exist_ok=True)
    rows: list[dict] = []
    if hp.exists():
        try:
            rows = read_genesis_attest_head_history(hp)
        except (OSError, ValueError):
            raise ValueError("回执历史链头历史包含无法解析的 JSON 行，拒绝追加")
        for i, r in enumerate(rows):
            if not isinstance(r, dict) or r.get("hseq") != i + 1:
                raise ValueError("回执历史链头历史格式异常（hseq 不连续），拒绝追加")
    if rows:
        last = rows[-1]
        if _genesis_attest_head_content_key(last) == _genesis_attest_head_content_key(head_doc):
            return {"path": str(hp), "appended": False, "hseq": int(last.get("hseq") or 0),
                    "hash": str(last.get("hash") or ""), "entries": len(rows)}
        hseq = len(rows) + 1
        prev_hash = str(last.get("hash") or "")
    else:
        hseq = 1
        prev_hash = "0" * 64
    entry = build_genesis_attest_head_history_entry(head_doc, secret, hseq, prev_hash)
    with open(hp, "a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return {"path": str(hp), "appended": True, "hseq": hseq,
            "hash": entry["hash"], "entries": len(rows) + 1}


def verify_genesis_attest_head_history(history_path: str | Path, head_result: dict | None = None,
                                       secret: str = "", keys: dict | None = None,
                                       genesis_pin: str = "") -> dict:
    p = Path(history_path)
    gpin = str(genesis_pin or "").strip().lower()
    out = {"path": str(p), "present": p.exists(), "valid": False, "format_valid": False,
           "chain_valid": False, "signature_status": "none", "entries": 0,
           "hseq_last": 0, "head_hash": "", "first_hash": "", "reasons": [],
           "head_recorded": False, "head_is_latest": False, "latest": None,
           "head_state": "", "genesis_pin": gpin,
           "genesis_pin_state": ("missing" if gpin else "none"), "state": "missing"}
    if not out["present"]:
        return out
    try:
        rows = read_genesis_attest_head_history(p)
    except (OSError, ValueError):
        out["reasons"] = ["HEAD_HISTORY_UNPARSABLE"]
        if gpin:
            out["genesis_pin_state"] = "invalid"
        out["state"] = "invalid"
        return out
    if not rows:
        out["reasons"] = ["HEAD_HISTORY_EMPTY"]
        if gpin:
            out["genesis_pin_state"] = "invalid"
        out["state"] = "invalid"
        return out
    fmt: list[str] = []
    chain: list[str] = []
    sigs: list[str] = []
    expected_prev = "0" * 64
    for i, r in enumerate(rows):
        if not isinstance(r, dict):
            fmt.append("ENTRY_NOT_OBJECT")
            continue
        if r.get("version") != GENESIS_ATTEST_HEAD_HISTORY_VERSION:
            fmt.append("ENTRY_VERSION_INVALID")
        if r.get("kind") != GENESIS_ATTEST_HEAD_HISTORY_KIND:
            fmt.append("ENTRY_KIND_INVALID")
        if r.get("hseq") != i + 1 or isinstance(r.get("hseq"), bool):
            chain.append("HSEQ_GAP")
        if str(r.get("prev_hash") or "") != expected_prev:
            chain.append("PREV_HASH_MISMATCH")
        hs = str(r.get("hash") or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", hs) or hs != _genesis_attest_head_history_hash(r):
            chain.append("HASH_MISMATCH")
        expected_prev = hs if re.fullmatch(r"[0-9a-f]{64}", hs) else ""
        for k in ("head_hseq", "head_entries"):
            v = r.get(k)
            if not isinstance(v, int) or isinstance(v, bool) or v < 1:
                fmt.append("ENTRY_" + k.upper() + "_INVALID")
        for k in ("head_hash", "first_hash", "head_sig"):
            if not re.fullmatch(r"[0-9a-f]{64}", str(r.get(k) or "").strip().lower()):
                fmt.append("ENTRY_" + k.upper() + "_INVALID")
        if not str(r.get("head_key_id") or "").strip():
            fmt.append("ENTRY_HEAD_KEY_ID_MISSING")
        if not isinstance(r.get("head_created_at"), str):
            fmt.append("ENTRY_HEAD_CREATED_AT_INVALID")
        if r.get("sig_algo") != WATCH_VERIFY_SIG_ALGO:
            fmt.append("ENTRY_SIG_ALGO_INVALID")
        sig = r.get("sig")
        if not isinstance(sig, str) or not sig.strip():
            sigs.append("invalid")
            out["reasons"].append("ENTRY_UNSIGNED")
            continue
        sig = sig.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", sig):
            sigs.append("invalid")
            out["reasons"].append("ENTRY_SIG_FORMAT_INVALID")
            continue
        kd = keys or {}
        if kd:
            kid = str(r.get("head_key_id") or "")
            if kid and kid in kd:
                sec = kd[kid]
            else:
                sigs.append("key_unknown")
                continue
        else:
            sec = str(secret or "")
        if not sec:
            sigs.append("unverified")
            continue
        if hmac.compare_digest(sig, _genesis_attest_head_history_signature(sec, r)):
            sigs.append("valid")
        else:
            sigs.append("invalid")
            out["reasons"].append("ENTRY_SIG_MISMATCH")
    out["entries"] = len(rows)
    _first = rows[0] if isinstance(rows[0], dict) else {}
    out["first_hash"] = str(_first.get("hash") or "")
    last = rows[-1] if isinstance(rows[-1], dict) else {}
    out["latest"] = last
    out["hseq_last"] = int(last.get("hseq") or 0) if isinstance(last.get("hseq"), int) else 0
    out["head_hash"] = str(last.get("hash") or "")
    out["format_valid"] = not fmt
    out["chain_valid"] = not chain
    out["reasons"].extend(fmt + chain)
    if fmt:
        out["signature_status"] = "invalid"
        if gpin:
            out["genesis_pin_state"] = "invalid"
        out["state"] = "invalid"
        return out
    if chain:
        out["signature_status"] = "invalid"
        if gpin:
            out["genesis_pin_state"] = "chain_broken"
        out["state"] = "chain_broken"
        return out
    if "invalid" in sigs:
        out["signature_status"] = "invalid"
        if gpin:
            out["genesis_pin_state"] = "signature_invalid"
        out["state"] = "signature_invalid"
        return out
    if "key_unknown" in sigs:
        out["signature_status"] = "key_unknown"
        if gpin:
            out["genesis_pin_state"] = "key_unknown"
        out["state"] = "key_unknown"
        return out
    if "unverified" in sigs:
        out["signature_status"] = "unverified"
        if gpin:
            out["genesis_pin_state"] = "signature_unverified"
        out["state"] = "signature_unverified"
        return out
    out["signature_status"] = "valid"
    out["valid"] = True
    if gpin:
        out["genesis_pin_state"] = "ok" if out["first_hash"] == gpin else "mismatch"
        if out["genesis_pin_state"] == "mismatch":
            out["valid"] = False
            out["state"] = "genesis_mismatch"
            return out
    if head_result is not None:
        hstate = str(head_result.get("state") or _genesis_attest_history_head_state(head_result))
        out["head_state"] = hstate
        if hstate != "ok" or not head_result.get("valid"):
            out["valid"] = False
            out["state"] = "head_invalid"
            return out
        cur_key = _genesis_attest_head_content_key(head_result)
        keyset = [_genesis_attest_head_content_key(r) for r in rows if isinstance(r, dict)]
        out["head_recorded"] = cur_key in keyset
        out["head_is_latest"] = bool(keyset) and keyset[-1] == cur_key
        if not out["head_recorded"]:
            out["valid"] = False
            out["state"] = "head_not_recorded"
            return out
        if not out["head_is_latest"]:
            out["valid"] = False
            out["state"] = "head_not_latest"
            return out
    out["state"] = "ok"
    return out


def verify_genesis_chain_bundle(anchor_path: str | Path, anchor_history_path: str | Path,
                                ledger_head_path: str | Path, head_history_path: str | Path,
                                checkpoint_path: str | Path, checkpoint_history_path: str | Path,
                                secret: str = "", keys: dict | None = None,
                                genesis_pin: str = "") -> dict:
    pin = str(genesis_pin or "").strip().lower()
    if pin and not re.fullmatch(r"[0-9a-f]{64}", pin):
        raise ValueError("genesis-pin 必须是 64 位十六进制 SHA-256 值")
    sec = str(secret or "")
    kd = keys or None
    anchor = load_history_genesis_anchor(anchor_path, sec, kd)
    anchor_state = _history_genesis_anchor_state(anchor)
    anchor["state"] = anchor_state
    anchor_history = verify_history_genesis_anchor_history(
        anchor_history_path, sec, kd,
        anchor_sig=str(anchor.get("anchor_sig") or ""),
        genesis_sig=str(anchor.get("genesis_sig") or ""),
        anchor_ok=(anchor_state == "ok"))
    ledger_head = verify_history_genesis_anchor_ledger_head(
        ledger_head_path, anchor_history, sec, kd)
    head_history = verify_history_genesis_anchor_head_history(
        head_history_path, ledger_head, sec, kd)
    checkpoint = verify_history_genesis_anchor_head_history_head(
        checkpoint_path, head_history, sec, kd)
    checkpoint_history = verify_history_genesis_anchor_head_history_head_history(
        checkpoint_history_path, checkpoint, sec, kd)
    stages = {"anchor": anchor, "anchor_history": anchor_history,
              "ledger_head": ledger_head, "head_history": head_history,
              "checkpoint": checkpoint, "checkpoint_history": checkpoint_history}
    faults: list[str] = []
    for name, doc in stages.items():
        st = str(doc.get("state") or "missing")
        if st != "ok":
            faults.append(f"{name}:{st}")
    pin_state = ""
    if pin:
        if not checkpoint_history.get("present"):
            pin_state = "missing"
        elif not checkpoint_history.get("format_valid") or not checkpoint_history.get("first_hash"):
            pin_state = "invalid"
        elif str(checkpoint_history.get("first_hash") or "") == pin:
            pin_state = "ok"
        else:
            pin_state = "mismatch"
            faults.append("checkpoint_history:genesis_mismatch")
    valid = (not faults) and all(str(d.get("state") or "") == "ok" for d in stages.values()) \
        and (not pin or pin_state == "ok")
    return {"valid": valid, "state": "ok" if valid else "fail",
            "faults": faults, "stages": stages,
            "stage_states": {k: str(v.get("state") or "missing") for k, v in stages.items()},
            "genesis_pin": pin, "genesis_pin_state": pin_state,
            "first_hash": str(checkpoint_history.get("first_hash") or ""),
            "paths": {"anchor": str(anchor_path), "anchor_history": str(anchor_history_path),
                      "ledger_head": str(ledger_head_path), "head_history": str(head_history_path),
                      "checkpoint": str(checkpoint_path),
                      "checkpoint_history": str(checkpoint_history_path)}}


def _watch_verify_v2_state(gateway_watch: dict, secret: str = "", keys: dict | None = None) -> str:
    st = gateway_watch.get("state") if isinstance(gateway_watch, dict) else None
    rec = st.get("lock_event_verify") if isinstance(st, dict) else None
    if not isinstance(rec, dict):
        return "missing"
    if _watch_verify_sig_v(rec) != WATCH_VERIFY_SIG_V2:
        return "legacy"
    try:
        st_tr = int(st.get("total_runs") or 0)
        rec_tr = int(rec.get("total_runs") or 0)
        rec_ri = int(rec.get("run_index") or 0)
    except (TypeError, ValueError):
        return "mismatch"
    if str(st.get("updated_at") or "") != str(rec.get("observed_at") or "") or st_tr != rec_tr:
        return "mismatch"
    hist = gateway_watch.get("history") if isinstance(gateway_watch.get("history"), dict) else {}
    h = hist.get("latest_verify_record")
    if not isinstance(h, dict) or _watch_verify_sig_v(h) != WATCH_VERIFY_SIG_V2:
        return "mismatch"
    try:
        h_ri = int(h.get("run_index") or 0)
        h_tr = int(h.get("total_runs") or 0)
    except (TypeError, ValueError):
        return "mismatch"
    if (str(h.get("observed_at") or "") != str(rec.get("observed_at") or "")
            or h_ri != rec_ri or h_tr != rec_tr):
        return "mismatch"
    ss = _watch_verify_signature_status(rec, secret, keys)
    hs = _watch_verify_signature_status(h, secret, keys)
    for bad in ("unsigned", "invalid", "key_unknown"):
        if ss == bad or hs == bad:
            return bad
    if ss != "valid" or hs != "valid":
        return "unverified"
    return "ok"


def _watch_verify_field_mismatches(state_rec, hist_rec) -> list[str]:
    if not isinstance(state_rec, dict) or not isinstance(hist_rec, dict):
        return ["missing"]
    a = _watch_verify_canonical(state_rec)
    b = _watch_verify_canonical(hist_rec)
    return [f for f in WATCH_VERIFY_FIELDS if a.get(f) != b.get(f)]


def _sanitize_watch_verify(v) -> dict | None:
    if not isinstance(v, dict):
        return None
    res = str(v.get("result") or "")
    if res not in ("PASS", "FAIL", "skipped"):
        res = "unknown" if res else ""
    try:
        ev = int(v.get("events") or 0)
    except (TypeError, ValueError):
        ev = 0
    try:
        _sv = int(v.get("sig_v") or 0)
    except (TypeError, ValueError):
        _sv = 0
    try:
        _ri = int(v.get("run_index") or 0)
    except (TypeError, ValueError):
        _ri = 0
    try:
        _tr = int(v.get("total_runs") or 0)
    except (TypeError, ValueError):
        _tr = 0
    return {"enabled": bool(v.get("enabled")), "result": res, "events": ev,
            "require_signed": bool(v.get("require_signed")),
            "require_anchor": bool(v.get("require_anchor")),
            "require_anchor_history": bool(v.get("require_anchor_history")),
            "anchor_status": str(v.get("anchor_status") or "")[:40],
            "anchor_history_status": str(v.get("anchor_history_status") or "")[:40],
            "sig_algo": str(v.get("sig_algo") or "")[:32],
            "key_id": str(v.get("key_id") or "")[:64],
            "sig": str(v.get("sig") or "")[:128],
            "sig_v": _sv, "observed_at": str(v.get("observed_at") or "")[:32],
            "run_index": _ri, "total_runs": _tr}


def load_gateway_watch_state(path: str | Path) -> dict:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"网关值守状态文件不存在：{p}")
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception as e:  # noqa: BLE001
        raise ValueError(f"网关值守状态文件解析失败：{type(e).__name__}: {e}") from e
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise ValueError("网关值守状态文件格式无效：缺少 findings 数组")
    active = []
    by_sev: dict[str, int] = {}
    for x in data.get("findings", []):
        if not isinstance(x, dict):
            continue
        sev = str(x.get("severity") or "unknown").lower()
        by_sev[sev] = by_sev.get(sev, 0) + 1
        active.append({"key": str(x.get("key") or ""), "rule": str(x.get("rule") or ""), "severity": sev,
                       "target": str(x.get("target") or ""), "tool": str(x.get("tool") or "-"),
                       "decision": str(x.get("decision") or ""),
                       "evidence": str(x.get("evidence") or "")[:240],
                       "first_seen": str(x.get("first_seen") or ""), "last_seen": str(x.get("last_seen") or ""),
                       "run_count": int(x.get("run_count") or 0)})
    resolved = []
    for x in data.get("last_resolved", []) or []:
        if not isinstance(x, dict):
            continue
        resolved.append({"rule": str(x.get("rule") or ""), "severity": str(x.get("severity") or "unknown").lower(),
                         "target": str(x.get("target") or ""), "tool": str(x.get("tool") or "-"),
                         "decision": str(x.get("decision") or ""),
                         "first_seen": str(x.get("first_seen") or ""), "last_seen": str(x.get("last_seen") or ""),
                         "resolved_at": str(x.get("resolved_at") or ""),
                         "run_count": int(x.get("run_count") or 0)})
    return {"version": int(data.get("version") or 1),
            "updated_at": str(data.get("updated_at") or ""),
            "total_runs": int(data.get("total_runs") or 0),
            "last_gate": str(data.get("last_gate") or ""),
            "last_risk": str(data.get("last_risk") or "none"),
            "active_count": len(active), "active_by_severity": by_sev, "active": active,
            "last_resolved_count": len(resolved), "last_resolved": resolved,
            "lock_event_verify": _sanitize_watch_verify(data.get("lock_event_verify"))}


def load_gateway_watch_history(path: str | Path, collect_verify_records: bool = False) -> dict:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"网关值守历史文件不存在：{p}")
    try:
        lines = p.read_text(encoding="utf-8").splitlines()
    except Exception as e:  # noqa: BLE001
        raise ValueError(f"网关值守历史读取失败：{type(e).__name__}: {e}") from e
    entries: list[dict] = []
    for ln, raw in enumerate(lines, start=1):
        raw = raw.strip()
        if not raw:
            continue
        try:
            obj = json.loads(raw)
        except Exception as e:  # noqa: BLE001
            raise ValueError(f"网关值守历史第 {ln} 行 JSON 解析失败：{e}") from e
        if not isinstance(obj, dict):
            raise ValueError(f"网关值守历史第 {ln} 行不是 JSON 对象")
        entries.append(obj)
    gates: dict[str, int] = {}
    risks: dict[str, int] = {}
    new_total = resolved_total = alert_total = chain_invalid = anchor_invalid = 0
    anchor_history_invalid = 0
    preflight_pass = preflight_skipped = preflight_fail = preflight_unknown = 0
    latest_verify_record = None
    verify_records: list[dict] = []
    hist_results: list[str] = []
    trend = []
    for e in entries:
        g = str(e.get("gate") or "")
        r = str(e.get("risk") or "none")
        gates[g] = gates.get(g, 0) + 1
        risks[r] = risks.get(r, 0) + 1
        cv = e.get("chain_valid")
        av = e.get("anchor_valid")
        ahv = e.get("anchor_history_valid")
        if cv is False:
            chain_invalid += 1
        if av is False:
            anchor_invalid += 1
        if ahv is False:
            anchor_history_invalid += 1
        lvr = e.get("lock_event_verify_result")
        if lvr is None:
            preflight_unknown += 1
        elif lvr == "PASS":
            preflight_pass += 1
        elif lvr == "skipped":
            preflight_skipped += 1
        elif lvr == "FAIL":
            preflight_fail += 1
        else:
            preflight_unknown += 1
        al = int(e.get("alert_events") or 0)
        alert_total += al
        nw = int(e.get("new") or 0)
        rs = int(e.get("resolved") or 0)
        new_total += nw
        resolved_total += rs
        trend.append({"timestamp": str(e.get("timestamp") or ""),
                      "run_index": int(e.get("run_index") or 0), "gate": g, "risk": r,
                      "finding_count": int(e.get("finding_count") or 0),
                      "blocking": int(e.get("blocking") or 0),
                      "new": nw, "persisting": int(e.get("persisting") or 0), "resolved": rs,
                      "first_run": bool(e.get("first_run")),
                      "alert_events": al,
                      "chain_valid": cv if isinstance(cv, bool) else None,
                      "anchor_valid": av if isinstance(av, bool) else None,
                      "anchor_signed": e.get("anchor_signed") if isinstance(e.get("anchor_signed"), bool) else None,
                      "anchor_signature_valid": e.get("anchor_signature_valid") if isinstance(e.get("anchor_signature_valid"), bool) else None,
                      "anchor_history_valid": ahv if isinstance(ahv, bool) else None,
                      "lock_event_verify_result": (lvr if lvr in ("PASS", "FAIL", "skipped") else None)})
        _vrec_hist = _sanitize_watch_verify({
            "enabled": bool(e.get("lock_event_verify")),
            "result": (lvr if lvr in ("PASS", "FAIL", "skipped") else (str(lvr) if lvr else "")),
            "events": e.get("lock_event_verify_events"),
            "require_signed": e.get("lock_event_verify_require_signed"),
            "require_anchor": e.get("lock_event_verify_require_anchor"),
            "require_anchor_history": e.get("lock_event_verify_require_anchor_history"),
            "anchor_status": e.get("lock_event_verify_anchor_status") or "",
            "anchor_history_status": e.get("lock_event_verify_anchor_history_status") or "",
            "sig_algo": e.get("lock_event_verify_sig_algo") or "",
            "key_id": e.get("lock_event_verify_key_id") or "",
            "sig": e.get("lock_event_verify_sig") or "",
            "sig_v": e.get("lock_event_verify_sig_v"),
            "observed_at": str(e.get("timestamp") or ""),
            "run_index": e.get("run_index"),
            "total_runs": e.get("lock_event_verify_total_runs")})
        latest_verify_record = _vrec_hist
        hist_results.append(str((_vrec_hist or {}).get("result") or ""))
        if collect_verify_records:
            verify_records.append(_vrec_hist)
    verify_pass_streak = 0
    for _res_hist in reversed(hist_results):
        if _res_hist == "PASS":
            verify_pass_streak += 1
        else:
            break
    return {"runs": len(entries), "first_ts": trend[0]["timestamp"] if trend else "",
            "last_ts": trend[-1]["timestamp"] if trend else "",
            "gates": gates, "risks": risks, "new_total": new_total, "resolved_total": resolved_total,
            "alert_events_total": alert_total, "chain_invalid": chain_invalid,
            "anchor_invalid": anchor_invalid, "anchor_history_invalid": anchor_history_invalid,
            "lock_event_verify_pass": preflight_pass, "lock_event_verify_skipped": preflight_skipped,
            "lock_event_verify_fail": preflight_fail, "lock_event_verify_unknown": preflight_unknown,
            "latest_verify_record": latest_verify_record,
            "verify_pass_streak": verify_pass_streak,
            **({"verify_records": verify_records} if collect_verify_records else {}),
            "trend": trend[-20:]}


def _parse_ts(s: str) -> datetime | None:
    txt = str(s or "").strip()
    if not txt:
        return None
    try:
        return datetime.strptime(txt, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None


def _validate_lock_stale_after(stale_after: float | int | None) -> float | None:
    if stale_after is None:
        return None
    try:
        val = float(stale_after)
    except (TypeError, ValueError):
        raise ValueError("gateway-watch-lock-stale-after 必须是大于 0 的秒数") from None
    if val <= 0:
        raise ValueError("gateway-watch-lock-stale-after 必须是大于 0 的秒数")
    return val


def _pid_alive(pid) -> bool | None:
    """Best-effort local PID liveness probe (v56). Never signals/kills the process."""
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return None
    if os.name == "nt":
        try:
            import ctypes
            from ctypes import wintypes
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            k32.OpenProcess.restype = wintypes.HANDLE
            k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
            k32.GetExitCodeProcess.restype = wintypes.BOOL
            k32.CloseHandle.argtypes = [wintypes.HANDLE]
            k32.CloseHandle.restype = wintypes.BOOL
            h = k32.OpenProcess(0x1000, False, int(pid))  # PROCESS_QUERY_LIMITED_INFORMATION
            if not h:
                return True if ctypes.get_last_error() == 5 else False
            try:
                code = wintypes.DWORD()
                if not k32.GetExitCodeProcess(h, ctypes.byref(code)):
                    return None
                return int(code.value) == 259  # STILL_ACTIVE
            finally:
                k32.CloseHandle(h)
        except Exception:  # noqa: BLE001
            return None
    try:
        os.kill(int(pid), 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return None
    return True


def load_gateway_watch_lock(path: str | Path, stale_after: float | int | None = None) -> dict:
    """Read-only inspection of the v54 watcher lock file (v55; v56 adds PID liveness).

    Never includes the lock nonce and never modifies/removes the lock. Status is
    one of: active / orphan / stale / corrupt / missing / unknown. Age uses
    updated_epoch when present, otherwise file mtime (mirrors the watcher's own
    stale-takeover rule). When the lock host matches this machine, the holder
    PID is probed read-only: a fresh lock whose PID is gone is flagged `orphan`.
    """
    p = Path(path)
    stale_f = _validate_lock_stale_after(stale_after)
    if stale_f is None:
        stale_f = 600.0
    info = {"path": str(p), "present": p.exists(), "state": "missing", "corrupt": False,
            "valid": False, "version": None, "pid": None, "host": "", "started_at": "",
            "updated_at": "", "updated_epoch": None, "run_index": 0, "state_file": "",
            "age_seconds": None, "stale_after_seconds": stale_f,
            "expired": None, "heartbeat_missing": None,
            "host_matches": None, "holder_alive": None}
    if not p.exists():
        return info
    meta: dict = {}
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            meta = raw
    except (OSError, ValueError):
        meta = {}
    if not meta:
        info["corrupt"] = True
        info["state"] = "corrupt"
    else:
        info["valid"] = True
        info["version"] = meta.get("version")
        info["pid"] = meta.get("pid")
        info["host"] = str(meta.get("host") or "")
        info["started_at"] = str(meta.get("started_at") or "")
        info["updated_at"] = str(meta.get("updated_at") or "")
        info["run_index"] = int(meta.get("run_index") or 0) if str(meta.get("run_index") or "0").lstrip("-").isdigit() else 0
        info["state_file"] = str(meta.get("state_file") or "")
        epoch = meta.get("updated_epoch")
        if isinstance(epoch, (int, float)) and not isinstance(epoch, bool):
            info["updated_epoch"] = float(epoch)
            info["heartbeat_missing"] = False
        else:
            info["heartbeat_missing"] = True
    base: float | None = info["updated_epoch"]
    if base is None:
        try:
            base = p.stat().st_mtime
        except OSError:
            base = None
    if info["valid"]:
        _lh = info["host"]
        if _lh:
            info["host_matches"] = _lh.lower() == socket.gethostname().lower()
        if info["host_matches"] is True:
            info["holder_alive"] = _pid_alive(info["pid"])
    if base is not None:
        age = round(max(0.0, time.time() - base), 1)
        info["age_seconds"] = age
        info["expired"] = age > stale_f
    if info["valid"]:
        if info["age_seconds"] is None:
            info["state"] = "unknown"
        elif info["expired"]:
            info["state"] = "stale"
        elif info["holder_alive"] is False:
            info["state"] = "orphan"
        else:
            info["state"] = "active"
    return info


def _lock_event_chain_hash(rec: dict) -> str:
    body = {k: v for k, v in rec.items() if k not in ("hash", "sig")}
    return hashlib.sha256(json.dumps(body, ensure_ascii=False, sort_keys=True,
                                     separators=(",", ":")).encode("utf-8")).hexdigest()


def _lock_event_signature(secret: str, rec: dict) -> str:
    body = {k: v for k, v in rec.items() if k != "sig"}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def _is_hex64(v) -> bool:
    return isinstance(v, str) and len(v) == 64 and all(c in "0123456789abcdef" for c in v)


def _evaluate_lock_anchor(anchor_path: Path, secret: str, key_secrets: dict, require_signed: bool,
                          ledger_present: bool, ledger_lines: int, ledger_last_seq,
                          ledger_last_line_sha: str, ledger_last_hash: str) -> dict:
    """Read-only validation of the lock-ledger head anchor (v64). Never returns secrets."""
    a = {"path": str(anchor_path), "present": anchor_path.exists(), "valid": False,
         "format_valid": False, "match": None, "status": "missing", "reasons": [],
         "events": None, "seq": None, "updated_at": "", "last_event": "",
         "last_line_sha256": "", "last_hash": "", "ledger_file": "",
         "key_id": "", "sig_algo": "", "signature_status": "none",
         "signature_valid": None, "signature_breaks": 0,
         "signature_required": bool(require_signed)}
    if not a["present"]:
        return a
    try:
        raw = json.loads(anchor_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        a["reasons"] = ["ANCHOR_UNPARSABLE"]
        a["status"] = "invalid"
        return a
    if not isinstance(raw, dict):
        a["reasons"] = ["ANCHOR_NOT_OBJECT"]
        a["status"] = "invalid"
        return a
    a["updated_at"] = str(raw.get("updated_at") or "")
    a["last_event"] = str(raw.get("last_event") or "")
    a["ledger_file"] = str(raw.get("ledger_file") or "")
    a["key_id"] = str(raw.get("key_id") or "")
    a["sig_algo"] = str(raw.get("sig_algo") or "")
    fmt_reasons: list[str] = []
    if raw.get("version") != LOCK_EVENT_ANCHOR_VERSION:
        fmt_reasons.append("ANCHOR_VERSION_UNKNOWN")
    ev_n = raw.get("events")
    seq_n = raw.get("seq")
    if not isinstance(ev_n, int) or isinstance(ev_n, bool) or ev_n <= 0:
        fmt_reasons.append("ANCHOR_EVENTS_INVALID")
    else:
        a["events"] = ev_n
    if not isinstance(seq_n, int) or isinstance(seq_n, bool) or seq_n <= 0:
        fmt_reasons.append("ANCHOR_SEQ_INVALID")
    else:
        a["seq"] = seq_n
    if not a["updated_at"].strip():
        fmt_reasons.append("ANCHOR_UPDATED_AT_MISSING")
    if not _is_hex64(raw.get("last_line_sha256")):
        fmt_reasons.append("ANCHOR_LAST_LINE_SHA_INVALID")
    else:
        a["last_line_sha256"] = str(raw.get("last_line_sha256"))
    if not _is_hex64(raw.get("last_hash")):
        fmt_reasons.append("ANCHOR_LAST_HASH_INVALID")
    else:
        a["last_hash"] = str(raw.get("last_hash"))
    a["format_valid"] = not fmt_reasons
    reasons: list[str] = list(fmt_reasons)
    sig_present = any(k in raw for k in ("sig", "sig_algo", "key_id"))
    sig_breaks = 0
    if sig_present:
        sig_val = raw.get("sig")
        kid = raw.get("key_id")
        kid_norm = kid.strip() if isinstance(kid, str) and kid.strip() else ""
        a["key_id"] = kid_norm or a["key_id"]
        sig_reasons: list[str] = []
        if (raw.get("sig_algo") != LOCK_EVENT_SIG_ALGO or not isinstance(kid, str)
                or not isinstance(sig_val, str) or len(sig_val) != 64):
            sig_reasons.append("SIG_FORMAT_INVALID")
        elif kid_norm in key_secrets:
            if not hmac.compare_digest(sig_val, _lock_event_signature(key_secrets[kid_norm], raw)):
                sig_reasons.append("SIG_MISMATCH")
        elif secret:
            if not hmac.compare_digest(sig_val, _lock_event_signature(secret, raw)):
                sig_reasons.append("SIG_MISMATCH")
        elif key_secrets:
            sig_reasons.append("KEY_UNKNOWN")
        if sig_reasons:
            sig_breaks += 1
            reasons.extend(sig_reasons)
        if sig_breaks > 0:
            sig_status = "invalid"
        elif not secret and not key_secrets:
            sig_status = "unverified"
        else:
            sig_status = "valid"
    else:
        sig_status = "none"
    a["signature_status"] = sig_status
    a["signature_valid"] = (None if sig_status in ("none", "unverified")
                            else sig_status == "valid")
    a["signature_breaks"] = sig_breaks
    a["reasons"] = reasons
    # match against ledger head
    match_reasons: list[str] = []
    if not ledger_present:
        status = "ledger_missing"
        match_reasons.append("LEDGER_MISSING")
        a["match"] = False
    elif ledger_lines <= 0:
        status = "ledger_empty"
        match_reasons.append("LEDGER_EMPTY")
        a["match"] = False
    elif a["format_valid"]:
        if ledger_lines < ev_n or ledger_lines < seq_n:
            status = "truncated"
            match_reasons.append("LEDGER_TRUNCATED")
            a["match"] = False
        elif ledger_lines > ev_n:
            status = "ahead"
            match_reasons.append("LEDGER_AHEAD")
            a["match"] = False
        else:
            if seq_n != ledger_last_seq:
                match_reasons.append("SEQ_MISMATCH")
            if raw.get("last_line_sha256") != ledger_last_line_sha:
                match_reasons.append("LAST_LINE_SHA256_MISMATCH")
            if raw.get("last_hash") != ledger_last_hash:
                match_reasons.append("LAST_HASH_MISMATCH")
            if match_reasons:
                status = "head_mismatch"
                a["match"] = False
            else:
                status = "matched"
                a["match"] = True
    else:
        status = "invalid"
        a["match"] = False
    if not a["format_valid"]:
        status = "invalid"
    elif sig_status == "invalid":
        status = "signature_invalid"
    elif require_signed and sig_status == "none":
        status = "unsigned"
    elif require_signed and sig_status == "unverified":
        status = "signature_unverified"
    a["status"] = status
    for r in match_reasons:
        if r not in reasons:
            reasons.append(r)
    a["reasons"] = reasons
    a["valid"] = bool(a["format_valid"] and a["match"] is True
                      and sig_status != "invalid"
                      and (not require_signed or sig_status == "valid"))
    return a


def _sanitize_lock_event(ev: dict) -> dict:
    """Whitelist lock-event fields; never copy nonce or unknown keys."""
    def _int_or_none(v):
        return v if isinstance(v, int) and not isinstance(v, bool) else None
    out = {"timestamp": str(ev.get("timestamp") or ""),
           "event": str(ev.get("event") or ""),
           "taker_pid": _int_or_none(ev.get("taker_pid")),
           "taker_host": str(ev.get("taker_host") or ""),
           "holder_pid": _int_or_none(ev.get("holder_pid")),
           "holder_host": str(ev.get("holder_host") or ""),
           "holder_run_index": _int_or_none(ev.get("holder_run_index")),
           "age_seconds": (float(ev.get("age_seconds")) if isinstance(ev.get("age_seconds"), (int, float))
                           and not isinstance(ev.get("age_seconds"), bool) else None),
           "corrupt": bool(ev.get("corrupt"))}
    if ev.get("chain") == LOCK_EVENT_CHAIN:
        out["seq"] = _int_or_none(ev.get("seq"))
        out["hash"] = str(ev.get("hash") or "")
        if any(k in ev for k in ("sig", "sig_algo", "key_id")):
            out["sig_algo"] = str(ev.get("sig_algo") or "")
            out["key_id"] = str(ev.get("key_id") or "")
            out["sig"] = str(ev.get("sig") or "")
    return out


def _valid_lock_event(ev: dict) -> bool:
    if ev.get("version") != 1:
        return False
    if ev.get("event") not in LOCK_EVENT_KINDS:
        return False
    if not isinstance(ev.get("timestamp"), str) or not ev.get("timestamp").strip():
        return False
    if not isinstance(ev.get("taker_pid"), int) or isinstance(ev.get("taker_pid"), bool) or ev.get("taker_pid") <= 0:
        return False
    if not isinstance(ev.get("taker_host"), str) or not ev.get("taker_host").strip():
        return False
    if ev.get("holder_pid") is not None and (not isinstance(ev.get("holder_pid"), int)
                                               or isinstance(ev.get("holder_pid"), bool)):
        return False
    if not isinstance(ev.get("corrupt"), bool):
        return False
    return True


def load_gateway_watch_lock_events(path: str | Path, recent_limit: int = 5,
                                   secret: str = "", require_signed: bool = False,
                                   key_secrets: dict | None = None,
                                   anchor_path: str | Path | None = None,
                                   anchor_history_path: str | Path | None = None) -> dict:
    """Read-only inspection of the lock-takeover ledger (JSONL, v59; chain v61; HMAC v62; keyring v63).

    Never copies nonce/unknown fields. Legacy prefix lines (no `chain` field) are
    accepted for backwards compatibility (not chain-verified); once a chained line
    appears, every following line must carry a valid seq/prev_hash/hash link.
    Events carrying sig_algo/key_id/sig are HMAC-SHA256 verified: by keyring
    `key_secrets[key_id]` first, then fallback `secret`. With an explicit keyring
    and no fallback, an unknown key_id is invalid (KEY_UNKNOWN) instead of
    silently unverified; with no secrets at all signed events are unverified.
    """
    p = Path(path)
    _key_secrets = {str(k).strip(): str(v) for k, v in (key_secrets or {}).items()
                    if str(k).strip() and str(v)}
    _has_secrets = bool(secret) or bool(_key_secrets)
    info = {"path": str(p), "present": p.exists(), "valid": False, "format_valid": False,
            "events": 0, "total_lines": 0, "stale_takeovers": 0, "orphan_takeovers": 0,
            "corrupt_lock_events": 0, "invalid_lines": 0,
            "chain_present": False, "chain_version": None, "chained_events": 0,
            "legacy_events": 0, "chain_valid": None, "chain_breaks": 0,
            "chain_break_details": [],
            "signature_present": False, "signature_required": bool(require_signed),
            "signed_events": 0, "unsigned_events": 0, "signature_checked": _has_secrets,
            "signature_status": "none", "signature_valid": None,
            "signature_breaks": 0, "signature_break_details": [], "key_ids": [],
            "key_ring_ids": sorted(_key_secrets), "verified_key_ids": [],
            "ring_miss_events": 0, "ring_miss_key_ids": [],
            "anchor": None, "anchor_history": None, "latest": None, "recent": []}
    _anchor_explicit = anchor_path is not None and str(anchor_path) != ""
    _anchor_p = Path(anchor_path) if _anchor_explicit else (p.parent / GATEWAY_WATCH_LOCK_EVENTS_ANCHOR_NAME)
    _anchor_exists = _anchor_p.exists()
    _ah_explicit = anchor_history_path is not None and str(anchor_history_path) != ""
    _ah_p = (Path(anchor_history_path) if _ah_explicit
             else (_anchor_p.parent / GATEWAY_WATCH_LOCK_ANCHOR_HISTORY_NAME))
    _ah_exists = _ah_p.exists()
    if not p.exists():
        if _anchor_exists or _anchor_explicit:
            info["anchor"] = _evaluate_lock_anchor(
                _anchor_p, secret, _key_secrets, bool(require_signed),
                ledger_present=False, ledger_lines=0, ledger_last_seq=None,
                ledger_last_line_sha="", ledger_last_hash="")
        if _ah_exists or _ah_explicit:
            info["anchor_history"] = _evaluate_lock_anchor_history(
                _ah_p, secret, _key_secrets, bool(require_signed), info.get("anchor"),
                ledger_present=False, ledger_lines=0, ledger_last_line_sha="", ledger_last_hash="")
            if info["anchor_history"].get("present") and not info["anchor_history"].get("valid"):
                info["valid"] = False
        return info
    try:
        text = p.read_text(encoding="utf-8")
    except OSError:
        info["invalid_lines"] = 1
        if _anchor_exists or _anchor_explicit:
            info["anchor"] = _evaluate_lock_anchor(
                _anchor_p, secret, _key_secrets, bool(require_signed),
                ledger_present=False, ledger_lines=0, ledger_last_seq=None,
                ledger_last_line_sha="", ledger_last_hash="")
        if _ah_exists or _ah_explicit:
            info["anchor_history"] = _evaluate_lock_anchor_history(
                _ah_p, secret, _key_secrets, bool(require_signed), info.get("anchor"),
                ledger_present=False, ledger_lines=0, ledger_last_line_sha="", ledger_last_hash="")
            if info["anchor_history"].get("present") and not info["anchor_history"].get("valid"):
                info["valid"] = False
        return info
    valid_events: list[dict] = []
    invalid = 0
    total = 0
    chained = 0
    legacy = 0
    chain_started = False
    chain_breaks = 0
    details: list[dict] = []
    signed_events = 0
    unsigned_events = 0
    sig_breaks = 0
    sig_details: list[dict] = []
    key_ids: set[str] = set()
    verified_key_ids: set[str] = set()
    ring_miss_events = 0
    ring_miss_key_ids: set[str] = set()
    prev_raw = ""
    last_line_sha = ""
    last_line_hash = ""
    for line in text.splitlines():
        if not line.strip():
            continue
        total += 1
        line_no = total
        last_line_sha = hashlib.sha256(line.encode("utf-8")).hexdigest()
        last_line_hash = ""
        try:
            raw = json.loads(line)
        except ValueError:
            invalid += 1
            if chain_started:
                chain_breaks += 1
                if len(details) < 5:
                    details.append({"line": line_no, "reasons": ["UNPARSABLE_AFTER_CHAIN"]})
            prev_raw = line
            continue
        if not isinstance(raw, dict):
            invalid += 1
            if chain_started:
                chain_breaks += 1
                if len(details) < 5:
                    details.append({"line": line_no, "reasons": ["INVALID_AFTER_CHAIN"]})
            prev_raw = line
            continue
        if isinstance(raw.get("hash"), str):
            last_line_hash = raw.get("hash")
        if "chain" in raw:
            chain_started = True
            chained += 1
            reasons: list[str] = []
            if raw.get("chain") != LOCK_EVENT_CHAIN:
                reasons.append("CHAIN_UNKNOWN")
            if raw.get("seq") != line_no:
                reasons.append("SEQ_MISMATCH")
            exp_prev = (LOCK_EVENT_GENESIS if line_no == 1
                        else hashlib.sha256(prev_raw.encode("utf-8")).hexdigest())
            if raw.get("prev_hash") != exp_prev:
                reasons.append("PREV_HASH_MISMATCH")
            if raw.get("hash") != _lock_event_chain_hash(raw):
                reasons.append("HASH_MISMATCH")
            if reasons:
                chain_breaks += 1
                if len(details) < 5:
                    details.append({"line": line_no, "reasons": reasons})
        else:
            if chain_started:
                chain_breaks += 1
                if len(details) < 5:
                    details.append({"line": line_no, "reasons": ["CHAIN_MISSING"]})
            else:
                legacy += 1
        ev_valid = _valid_lock_event(raw)
        is_signed = any(k in raw for k in ("sig", "sig_algo", "key_id"))
        if is_signed:
            signed_events += 1
            sig_reasons: list[str] = []
            kid = raw.get("key_id")
            kid_norm = kid.strip() if isinstance(kid, str) and kid.strip() else ""
            if kid_norm:
                key_ids.add(kid_norm)
            sig_val = raw.get("sig")
            if (raw.get("sig_algo") != LOCK_EVENT_SIG_ALGO
                    or not isinstance(kid, str)
                    or not isinstance(sig_val, str) or len(sig_val) != 64):
                sig_reasons.append("SIG_FORMAT_INVALID")
            elif kid_norm in _key_secrets:
                if not hmac.compare_digest(sig_val, _lock_event_signature(_key_secrets[kid_norm], raw)):
                    sig_reasons.append("SIG_MISMATCH")
                else:
                    verified_key_ids.add(kid_norm)
            elif secret:
                if not hmac.compare_digest(sig_val, _lock_event_signature(secret, raw)):
                    sig_reasons.append("SIG_MISMATCH")
                else:
                    verified_key_ids.add(kid_norm or "(fallback)")
            elif _key_secrets:
                sig_reasons.append("KEY_UNKNOWN")
                ring_miss_events += 1
                ring_miss_key_ids.add(kid_norm or "(empty)")
            if sig_reasons:
                sig_breaks += 1
                if len(sig_details) < 5:
                    sig_details.append({"line": line_no, "reasons": sig_reasons})
        elif ev_valid:
            unsigned_events += 1
        if not ev_valid:
            invalid += 1
        else:
            valid_events.append(_sanitize_lock_event(raw))
        prev_raw = line
    info["total_lines"] = total
    info["invalid_lines"] = invalid
    info["format_valid"] = invalid == 0
    info["events"] = len(valid_events)
    info["chain_present"] = chained > 0
    info["chain_version"] = LOCK_EVENT_CHAIN if chained > 0 else None
    info["chained_events"] = chained
    info["legacy_events"] = legacy
    info["chain_breaks"] = chain_breaks
    info["chain_break_details"] = details
    info["chain_valid"] = None if chained == 0 else chain_breaks == 0
    info["signed_events"] = signed_events
    info["unsigned_events"] = unsigned_events
    info["signature_present"] = signed_events > 0
    info["signature_breaks"] = sig_breaks
    info["signature_break_details"] = sig_details
    info["key_ids"] = sorted(key_ids)
    info["verified_key_ids"] = sorted(verified_key_ids)
    info["ring_miss_events"] = ring_miss_events
    info["ring_miss_key_ids"] = sorted(ring_miss_key_ids)
    if signed_events == 0:
        sig_status = "none"
    elif sig_breaks > 0 or ring_miss_events > 0:
        sig_status = "invalid"
    elif not _has_secrets:
        sig_status = "unverified"
    else:
        sig_status = "valid"
    info["signature_status"] = sig_status
    info["signature_valid"] = (None if sig_status in ("none", "unverified")
                               else sig_status == "valid")
    _valid = invalid == 0 and info["chain_valid"] is not False and sig_status != "invalid"
    if require_signed:
        _valid = _valid and unsigned_events == 0 and sig_status == "valid"
    info["valid"] = _valid
    info["stale_takeovers"] = sum(1 for e in valid_events if e["event"] == "stale_takeover")
    info["orphan_takeovers"] = sum(1 for e in valid_events if e["event"] == "orphan_takeover")
    info["corrupt_lock_events"] = sum(1 for e in valid_events if e["corrupt"])
    info["latest"] = valid_events[-1] if valid_events else None
    info["recent"] = valid_events[-max(1, int(recent_limit)):]
    if _anchor_exists or _anchor_explicit:
        info["anchor"] = _evaluate_lock_anchor(
            _anchor_p, secret, _key_secrets, bool(require_signed),
            ledger_present=True, ledger_lines=total, ledger_last_seq=total,
            ledger_last_line_sha=last_line_sha, ledger_last_hash=last_line_hash)
        if info["anchor"].get("present") and info["anchor"].get("valid") is not True:
            info["valid"] = False
    if _ah_exists or _ah_explicit:
        info["anchor_history"] = _evaluate_lock_anchor_history(
            _ah_p, secret, _key_secrets, bool(require_signed), info.get("anchor"),
            ledger_present=True, ledger_lines=total,
            ledger_last_line_sha=last_line_sha, ledger_last_hash=last_line_hash)
        if info["anchor_history"].get("present") and info["anchor_history"].get("valid") is not True:
            info["valid"] = False
    return info


def _gateway_watch_health(gateway_watch: dict, max_age: float | int | None) -> dict:
    """Compute watch staleness + state/history consistency (v53)."""
    st = gateway_watch.get("state") or None
    hist = gateway_watch.get("history") or None
    max_age_f = None
    if max_age is not None:
        try:
            max_age_f = float(max_age)
        except (TypeError, ValueError):
            raise ValueError("gateway-watch-max-age 必须是大于 0 的秒数") from None
        if max_age_f <= 0:
            raise ValueError("gateway-watch-max-age 必须是大于 0 的秒数")
    now = datetime.now()
    stale_flags: dict[str, bool | None] = {"state": None, "history": None}
    ages: dict[str, float | None] = {"state": None, "history": None}
    missing: list[str] = []
    if max_age_f is not None:
        for key, obj, ts_key in (("state", st, "updated_at"), ("history", hist, "last_ts")):
            if not obj:
                continue
            dt = _parse_ts(str(obj.get(ts_key) or ""))
            if dt is None:
                missing.append(key)
                continue
            age = round(max(0.0, (now - dt).total_seconds()), 1)
            ages[key] = age
            stale_flags[key] = age > max_age_f
    mismatch = None
    state_runs = history_runs = None
    if st and hist:
        state_runs = int(st.get("total_runs") or 0)
        history_runs = int(hist.get("runs") or 0)
        mismatch = state_runs != history_runs
    stale = None
    if max_age_f is not None:
        stale = any(v is True for v in stale_flags.values())
    return {"max_age_seconds": max_age_f,
            "state_age_seconds": ages["state"], "history_age_seconds": ages["history"],
            "state_stale": stale_flags["state"], "history_stale": stale_flags["history"],
            "stale": stale, "timestamp_missing": missing,
            "state_runs": state_runs, "history_runs": history_runs,
            "state_history_mismatch": mismatch}


def _evaluate_lock_anchor_history(hist_path: Path, secret: str, key_secrets: dict,
                                  require_signed: bool, anchor: dict | None,
                                  ledger_present: bool, ledger_lines: int,
                                  ledger_last_line_sha: str, ledger_last_hash: str) -> dict:
    """Read-only validation of the append-only anchor history (v65 rollback protection)."""
    h = {"path": str(hist_path), "present": hist_path.exists(), "valid": False,
         "format_valid": False, "entries": 0, "total_lines": 0, "invalid_lines": 0,
         "chain_present": False, "chain_valid": None, "chain_breaks": 0,
         "chain_break_details": [],
         "signature_status": "none", "signature_valid": None, "signature_breaks": 0,
         "signature_break_details": [], "signed_entries": 0, "unsigned_entries": 0,
         "signature_required": bool(require_signed),
         "anchor_relation": "no_anchor", "anchor_reasons": [],
         "ledger_relation": "unknown", "ledger_reasons": [],
         "latest": None, "status": "missing", "reasons": []}
    if not h["present"]:
        return h
    try:
        raw_text = hist_path.read_text(encoding="utf-8")
    except OSError:
        h["invalid_lines"] = 1
        h["status"] = "invalid"
        h["reasons"] = ["HISTORY_UNREADABLE"]
        return h
    lines = [x for x in raw_text.splitlines() if x.strip()]
    h["total_lines"] = len(lines)
    prev_raw = ""
    prev_hseq = 0
    chain_started = False
    chain_breaks = 0
    invalid_lines = 0
    details: list[dict] = []
    sig_breaks = 0
    sig_details: list[dict] = []
    signed_entries = 0
    unsigned_entries = 0
    last_entry: dict | None = None
    last_sha = ""
    last_hash = ""
    for idx, line in enumerate(lines, start=1):
        try:
            raw = json.loads(line)
        except ValueError:
            invalid_lines += 1
            if chain_started:
                chain_breaks += 1
                if len(details) < 5:
                    details.append({"line": idx, "reasons": ["INVALID_AFTER_CHAIN"]})
            prev_raw = line
            continue
        if not isinstance(raw, dict):
            invalid_lines += 1
            if chain_started:
                chain_breaks += 1
                if len(details) < 5:
                    details.append({"line": idx, "reasons": ["INVALID_AFTER_CHAIN"]})
            prev_raw = line
            continue
        reasons: list[str] = []
        if raw.get("version") != LOCK_EVENT_ANCHOR_VERSION:
            reasons.append("VERSION_UNKNOWN")
        if raw.get("chain") != "v1":
            reasons.append("CHAIN_MISSING")
        else:
            chain_started = True
        hseq = raw.get("hseq")
        if not isinstance(hseq, int) or isinstance(hseq, bool) or hseq <= 0:
            reasons.append("HSEQ_INVALID")
        elif hseq != prev_hseq + 1:
            reasons.append("HSEQ_MISMATCH")
        expected_prev = LOCK_EVENT_GENESIS if not prev_raw else hashlib.sha256(
            prev_raw.encode("utf-8")).hexdigest()
        if raw.get("prev_hash") != expected_prev:
            reasons.append("PREV_HASH_MISMATCH")
        body_hash = {k: v for k, v in raw.items() if k not in ("hash", "sig")}
        expect_hash = hashlib.sha256(json.dumps(body_hash, ensure_ascii=False, sort_keys=True,
                                                separators=(",", ":")).encode("utf-8")).hexdigest()
        if raw.get("hash") != expect_hash:
            reasons.append("HASH_MISMATCH")
        ev_n = raw.get("events")
        seq_n = raw.get("seq")
        if not isinstance(ev_n, int) or isinstance(ev_n, bool) or ev_n <= 0:
            reasons.append("EVENTS_INVALID")
        if not isinstance(seq_n, int) or isinstance(seq_n, bool) or seq_n <= 0:
            reasons.append("SEQ_INVALID")
        if not _is_hex64(raw.get("last_line_sha256")):
            reasons.append("LAST_LINE_SHA_INVALID")
        if not _is_hex64(raw.get("last_hash")):
            reasons.append("LAST_HASH_INVALID")
        if not str(raw.get("timestamp") or "").strip():
            reasons.append("TIMESTAMP_MISSING")
        if not str(raw.get("anchor_updated_at") or "").strip():
            reasons.append("ANCHOR_UPDATED_AT_MISSING")
        if reasons:
            invalid_lines += 1
            chain_breaks += 1
            if len(details) < 5:
                details.append({"line": idx, "reasons": reasons})
        else:
            h["entries"] += 1
            last_entry = {
                "version": 1, "timestamp": raw.get("timestamp"),
                "anchor_updated_at": raw.get("anchor_updated_at"),
                "ledger_file": raw.get("ledger_file") or "",
                "events": ev_n, "seq": seq_n,
                "last_line_sha256": raw.get("last_line_sha256"),
                "last_hash": raw.get("last_hash"),
                "chain": raw.get("chain"), "hseq": hseq,
                "prev_hash": raw.get("prev_hash"), "hash": raw.get("hash"),
                "key_id": str(raw.get("key_id") or ""),
                "sig_algo": str(raw.get("sig_algo") or ""),
            }
            last_sha = hashlib.sha256(line.encode("utf-8")).hexdigest()
            last_hash = str(raw.get("hash") or "")
        # signature checks (per line, same keyring/fallback semantics as events)
        sig_present = any(k in raw for k in ("sig", "sig_algo", "key_id"))
        if sig_present:
            signed_entries += 1
            sig_val = raw.get("sig")
            kid = raw.get("key_id")
            kid_norm = kid.strip() if isinstance(kid, str) and kid.strip() else ""
            sreasons: list[str] = []
            if (raw.get("sig_algo") != LOCK_EVENT_SIG_ALGO or not isinstance(kid, str)
                    or not isinstance(sig_val, str) or len(sig_val) != 64):
                sreasons.append("SIG_FORMAT_INVALID")
            elif kid_norm in key_secrets:
                if not hmac.compare_digest(sig_val, _lock_event_signature(key_secrets[kid_norm], raw)):
                    sreasons.append("SIG_MISMATCH")
            elif secret:
                if not hmac.compare_digest(sig_val, _lock_event_signature(secret, raw)):
                    sreasons.append("SIG_MISMATCH")
            elif key_secrets:
                sreasons.append("KEY_UNKNOWN")
            if sreasons:
                sig_breaks += 1
                if len(sig_details) < 5:
                    sig_details.append({"line": idx, "reasons": sreasons})
        else:
            unsigned_entries += 1
        prev_raw = line
        if isinstance(hseq, int) and not isinstance(hseq, bool) and hseq > 0:
            prev_hseq = hseq
    h["invalid_lines"] = invalid_lines
    h["chain_present"] = chain_started
    h["chain_breaks"] = chain_breaks
    h["chain_break_details"] = details
    h["chain_valid"] = bool(chain_started and chain_breaks == 0 and invalid_lines == 0)
    h["format_valid"] = h["chain_valid"]
    h["signature_breaks"] = sig_breaks
    h["signature_break_details"] = sig_details
    h["signed_entries"] = signed_entries
    h["unsigned_entries"] = unsigned_entries
    if sig_breaks > 0:
        sig_status = "invalid"
    elif signed_entries == 0:
        sig_status = "none"
    elif not secret and not key_secrets:
        sig_status = "unverified"
    else:
        sig_status = "valid"
    h["signature_status"] = sig_status
    h["signature_valid"] = (None if sig_status in ("none", "unverified")
                            else sig_status == "valid")
    h["latest"] = last_entry
    reasons_all: list[str] = []
    # anchor relation
    a = anchor or {}
    if not (a.get("present") is True and a.get("format_valid") is True):
        h["anchor_relation"] = "no_anchor"
    elif last_entry is None:
        h["anchor_relation"] = "no_history"
    else:
        le_ev, le_hs = last_entry["events"], last_entry["seq"]
        se_ev, se_hs = a.get("events"), a.get("seq")
        if (isinstance(se_ev, int) and isinstance(se_hs, int)
                and (se_ev < le_ev or se_hs < le_hs)):
            h["anchor_relation"] = "rollback"
            h["anchor_reasons"] = ["ANCHOR_ROLLBACK"]
        elif (isinstance(se_ev, int) and isinstance(se_hs, int)
              and (se_ev > le_ev or se_hs > le_hs)):
            h["anchor_relation"] = "ahead"
            h["anchor_reasons"] = ["ANCHOR_AHEAD"]
        elif (a.get("last_line_sha256") == last_entry.get("last_line_sha256")
              and a.get("last_hash") == last_entry.get("last_hash")):
            h["anchor_relation"] = "matched"
        else:
            h["anchor_relation"] = "mismatch"
            h["anchor_reasons"] = ["ANCHOR_HEAD_MISMATCH"]
    reasons_all.extend(h["anchor_reasons"])
    # ledger relation
    if last_entry is None:
        h["ledger_relation"] = "no_history"
    elif not ledger_present:
        h["ledger_relation"] = "ledger_missing"
        h["ledger_reasons"] = ["LEDGER_MISSING"]
    else:
        le_ev, le_hs = last_entry["events"], last_entry["seq"]
        if ledger_lines < le_ev or ledger_lines < le_hs:
            h["ledger_relation"] = "behind"
            h["ledger_reasons"] = ["LEDGER_BEHIND_HISTORY"]
        elif ledger_lines > le_ev:
            h["ledger_relation"] = "ahead"
            h["ledger_reasons"] = ["LEDGER_AHEAD_OF_HISTORY"]
        elif (ledger_last_line_sha != last_entry.get("last_line_sha256")
              or ledger_last_hash != last_entry.get("last_hash")):
            h["ledger_relation"] = "mismatch"
            h["ledger_reasons"] = ["LEDGER_HEAD_MISMATCH"]
        else:
            h["ledger_relation"] = "matched"
    reasons_all.extend(h["ledger_reasons"])
    for r in reasons_all:
        if r not in h["reasons"]:
            h["reasons"].append(r)
    if not h["format_valid"]:
        status = "chain_broken" if h["chain_present"] else "invalid"
    elif sig_status == "invalid":
        status = "signature_invalid"
    elif require_signed and sig_status == "none":
        status = "unsigned"
    elif require_signed and sig_status == "unverified":
        status = "signature_unverified"
    elif h["anchor_relation"] == "rollback" or h["ledger_relation"] == "behind":
        status = "rollback"
    elif h["anchor_relation"] == "mismatch" or h["ledger_relation"] == "mismatch":
        status = "mismatch"
    else:
        status = "valid"
    h["status"] = status
    h["valid"] = bool(
        h["format_valid"] and sig_status != "invalid"
        and (not require_signed or sig_status == "valid")
        and h["anchor_relation"] not in ("rollback", "mismatch")
        and h["ledger_relation"] not in ("behind", "mismatch"))
    return h


def _lock_anchor_history_text(h: dict, bold: bool = False) -> str:
    b = "**" if bold else ""
    if h.get("present") is not True:
        return "未发现"
    st = str(h.get("status") or "invalid")
    lt = h.get("latest") or {}
    rs = ",".join(h.get("reasons") or []) or "-"
    if st == "valid":
        _sg = {"valid": "签名有效", "unverified": "签名未验证", "none": "未签名"}.get(
            h.get("signature_status"), str(h.get("signature_status") or ""))
        rel = str(h.get("anchor_relation") or "no_anchor")
        if rel == "matched":
            rel_txt = "锚点匹配"
        elif rel == "ahead":
            rel_txt = "锚点领先历史"
        elif rel == "no_anchor":
            rel_txt = "无锚点"
        else:
            rel_txt = rel
        if rel == "no_anchor":
            rel_txt = f"账本{ {'matched': '匹配', 'ahead': '领先历史'}.get(str(h.get('ledger_relation')), str(h.get('ledger_relation') or '-')) }"
        return (f"有效（{h.get('entries', 0)} 条，最新 seq={lt.get('seq', '-')}，链正常，{_sg}）"
                f" ｜ {rel_txt}")
    if st == "rollback":
        return f"{b}回滚/落后{b}（{rs}）"
    if st == "mismatch":
        return f"{b}不一致{b}（{rs}）"
    if st == "chain_broken":
        return f"{b}链断裂{b}（{h.get('chain_breaks', 0)} 处）"
    if st == "signature_invalid":
        return f"{b}签名无效{b}（{h.get('signature_breaks', 0)} 处）"
    if st == "unsigned":
        return f"{b}未签名{b}（要求签名）"
    if st == "signature_unverified":
        return f"{b}签名未验证{b}（未提供密钥）"
    return f"{b}无效{b}（{rs}）"


def _lock_anchor_text(a: dict, bold: bool = False) -> str:
    """Human-readable one-liner for the lock-ledger head anchor."""
    b = "**" if bold else ""
    st = str(a.get("status") or "missing")
    rs = ",".join(a.get("reasons") or []) or "-"
    ss = a.get("signature_status") or "none"
    if st == "missing":
        return "未发现"
    if a.get("format_valid") is not True:
        return f"{b}无效{b}（{rs}）"
    if st == "ledger_missing":
        txt = f"{b}不匹配{b}（账本缺失）"
    elif st == "ledger_empty":
        txt = f"{b}不匹配{b}（账本为空）"
    elif st == "truncated":
        txt = f"{b}不匹配{b}（账本截断：{a.get('events')} 条锚点 / {rs}）"
    elif st == "ahead":
        txt = f"{b}不匹配{b}（账本领先锚点：{a.get('events')} 条后在末端新增，{rs}）"
    elif st == "head_mismatch":
        txt = f"{b}不匹配{b}（链头不一致：{rs}）"
    else:
        txt = f"匹配（seq={a.get('seq')}，events={a.get('events')}）"
    if ss == "valid":
        txt += f" ｜ 签名有效 key_id={a.get('key_id') or '-'}"
    elif ss == "invalid":
        txt += f" ｜ {b}签名无效{b}（{rs}）"
    elif ss == "unverified":
        txt += " ｜ 签名未验证（未提供密钥）"
    elif a.get("signature_required"):
        txt += f" ｜ {b}未签名{b}（要求签名）"
    else:
        txt += " ｜ 未签名"
    return txt


def _gateway_watch_gate_faults(gateway_watch: dict, require_verify_pass: bool = False,
                               require_verify_signed: bool = False, verify_secret: str = "",
                               verify_keys: dict | None = None,
                               require_verify_history_signed: bool = False,
                               require_verify_history_all_signed: bool = False,
                               require_verify_streak: int = 0,
                               require_verify_state_consistent: bool = False,
                               require_lock_events_anchor: bool = False,
                               require_lock_events_anchor_history: bool = False,
                               require_verify_v2: bool = False,
                               require_verify_history_all_v2: bool = False,
                               require_verify_history_timeline: bool = False,
                               require_verify_history_origin: bool = False,
                               require_verify_history_genesis: str = "",
                               require_verify_history_genesis_anchor: str = "",
                               require_verify_history_genesis_anchor_history: str = "",
                               require_verify_history_genesis_anchor_ledger_head: str = "",
                               require_verify_history_genesis_anchor_ledger_head_history: str = "",
                               require_verify_history_genesis_anchor_ledger_head_history_head: str = "",
                               require_verify_history_genesis_anchor_ledger_head_history_head_history: str = "",
                               require_verify_history_genesis_anchor_ledger_head_history_head_history_genesis: str = "") -> list[str]:
    faults: list[str] = []
    if require_verify_pass:
        _vst = gateway_watch.get("state") or {}
        _vrec = _vst.get("lock_event_verify") if isinstance(_vst, dict) else None
        if not isinstance(_vrec, dict):
            faults.append("lock_event_verify_missing")
            _vres = None
        else:
            _vres = _vrec.get("result")
            if _vres == "skipped":
                faults.append("lock_event_verify_skipped")
            elif _vres == "FAIL":
                faults.append("lock_event_verify_failed")
            elif _vres != "PASS":
                faults.append("lock_event_verify_unknown")
                _vres = None
        _vhist = gateway_watch.get("history") or {}
        _vtrend = _vhist.get("trend") if isinstance(_vhist, dict) else None
        if isinstance(_vtrend, list) and _vtrend:
            _hres = _vtrend[-1].get("lock_event_verify_result")
            if _hres not in ("PASS", "FAIL", "skipped"):
                _hres = None
            if _hres != _vres:
                faults.append("lock_event_verify_state_history_mismatch")
        if require_verify_history_signed:
            _hvrec = (gateway_watch.get("history") or {}).get("latest_verify_record") if isinstance(gateway_watch.get("history"), dict) else None
            if not isinstance(_hvrec, dict):
                if "lock_event_verify_history_missing" not in faults:
                    faults.append("lock_event_verify_history_missing")
            else:
                _hsig = _watch_verify_signature_status(_hvrec, verify_secret, verify_keys)
                if _hsig == "unsigned":
                    faults.append("lock_event_verify_history_unsigned")
                elif _hsig == "invalid":
                    faults.append("lock_event_verify_history_signature_invalid")
                elif _hsig == "key_unknown":
                    faults.append("lock_event_verify_history_key_unknown")
                elif _hsig != "valid":
                    faults.append("lock_event_verify_history_signature_unverified")
        if require_verify_history_all_signed:
            _hrecs = (gateway_watch.get("history") or {}).get("verify_records") if isinstance(gateway_watch.get("history"), dict) else None
            if not isinstance(_hrecs, list) or not _hrecs:
                if "lock_event_verify_history_missing" not in faults:
                    faults.append("lock_event_verify_history_missing")
            else:
                _hcnt = _history_verify_counts(_hrecs, verify_secret, verify_keys)
                if _hcnt["unsigned"] > 0:
                    faults.append("lock_event_verify_history_rows_unsigned")
                if _hcnt["invalid"] > 0:
                    faults.append("lock_event_verify_history_rows_signature_invalid")
                if _hcnt["key_unknown"] > 0:
                    faults.append("lock_event_verify_history_rows_key_unknown")
                if _hcnt["unverified"] > 0:
                    faults.append("lock_event_verify_history_rows_signature_unverified")
        if require_verify_streak and int(require_verify_streak) > 0:
            _streak_hist = (gateway_watch.get("history") or {}).get("verify_pass_streak") if isinstance(gateway_watch.get("history"), dict) else 0
            if int(_streak_hist or 0) < int(require_verify_streak):
                faults.append("lock_event_verify_pass_streak_insufficient")
        if require_verify_state_consistent:
            _hrec_sc = (gateway_watch.get("history") or {}).get("latest_verify_record") if isinstance(gateway_watch.get("history"), dict) else None
            if _watch_verify_field_mismatches(_vrec, _hrec_sc):
                faults.append("lock_event_verify_state_history_fields_mismatch")
        if require_verify_signed and isinstance(_vrec, dict):
            _sigstat = _watch_verify_signature_status(_vrec, verify_secret, verify_keys)
            if _sigstat == "unsigned":
                faults.append("lock_event_verify_unsigned")
            elif _sigstat == "invalid":
                faults.append("lock_event_verify_signature_invalid")
            elif _sigstat == "key_unknown":
                faults.append("lock_event_verify_key_unknown")
            elif _sigstat != "valid":
                faults.append("lock_event_verify_signature_unverified")
    if require_verify_v2:
        _st_v2 = gateway_watch.get("state") or {}
        _rec_v2 = _st_v2.get("lock_event_verify") if isinstance(_st_v2, dict) else None
        _state_v2_ok = False
        if not isinstance(_rec_v2, dict) or _watch_verify_sig_v(_rec_v2) != WATCH_VERIFY_SIG_V2:
            faults.append("lock_event_verify_v2_required")
        else:
            _state_v2_ok = True
            try:
                _st_tr_v2 = int(_st_v2.get("total_runs") or 0)
                _rec_tr_v2 = int(_rec_v2.get("total_runs") or 0)
                _rec_ri_v2 = int(_rec_v2.get("run_index") or 0)
            except (TypeError, ValueError):
                _st_tr_v2, _rec_tr_v2, _rec_ri_v2 = -1, -2, -1
            if (str(_st_v2.get("updated_at") or "") != str(_rec_v2.get("observed_at") or "")
                    or _st_tr_v2 != _rec_tr_v2):
                faults.append("lock_event_verify_v2_freshness_mismatch")
            _v2s = _watch_verify_signature_status(_rec_v2, verify_secret, verify_keys)
            if _v2s == "unsigned":
                faults.append("lock_event_verify_v2_unsigned")
            elif _v2s == "invalid":
                faults.append("lock_event_verify_v2_signature_invalid")
            elif _v2s == "key_unknown":
                faults.append("lock_event_verify_v2_key_unknown")
            elif _v2s != "valid":
                faults.append("lock_event_verify_v2_signature_unverified")
        _hv2 = ((gateway_watch.get("history") or {}).get("latest_verify_record")
                if isinstance(gateway_watch.get("history"), dict) else None)
        if not isinstance(_hv2, dict) or _watch_verify_sig_v(_hv2) != WATCH_VERIFY_SIG_V2:
            faults.append("lock_event_verify_history_v2_required")
        else:
            if _state_v2_ok:
                try:
                    _h_ri_v2 = int(_hv2.get("run_index") or 0)
                    _h_tr_v2 = int(_hv2.get("total_runs") or 0)
                except (TypeError, ValueError):
                    _h_ri_v2, _h_tr_v2 = -1, -2
                if (str(_hv2.get("observed_at") or "") != str(_rec_v2.get("observed_at") or "")
                        or _h_ri_v2 != _rec_ri_v2 or _h_tr_v2 != _rec_tr_v2):
                    faults.append("lock_event_verify_v2_history_mismatch")
            _h2s = _watch_verify_signature_status(_hv2, verify_secret, verify_keys)
            if _h2s == "unsigned":
                faults.append("lock_event_verify_history_v2_unsigned")
            elif _h2s == "invalid":
                faults.append("lock_event_verify_history_v2_signature_invalid")
            elif _h2s == "key_unknown":
                faults.append("lock_event_verify_history_v2_key_unknown")
            elif _h2s != "valid":
                faults.append("lock_event_verify_history_v2_signature_unverified")
    if require_verify_history_all_v2:
        _hrecs_v2 = ((gateway_watch.get("history") or {}).get("verify_records")
                     if isinstance(gateway_watch.get("history"), dict) else None)
        if not isinstance(_hrecs_v2, list) or not _hrecs_v2:
            if "lock_event_verify_history_missing" not in faults:
                faults.append("lock_event_verify_history_missing")
        else:
            _c_v2 = _history_v2_counts(_hrecs_v2, verify_secret, verify_keys)
            if int(_c_v2.get("v2") or 0) < int(_c_v2.get("rows") or 0):
                faults.append("lock_event_verify_history_rows_v2_required")
            if int(_c_v2.get("unsigned") or 0) > 0 and "lock_event_verify_history_rows_unsigned" not in faults:
                faults.append("lock_event_verify_history_rows_unsigned")
            if int(_c_v2.get("invalid") or 0) > 0 and "lock_event_verify_history_rows_signature_invalid" not in faults:
                faults.append("lock_event_verify_history_rows_signature_invalid")
            if int(_c_v2.get("key_unknown") or 0) > 0 and "lock_event_verify_history_rows_key_unknown" not in faults:
                faults.append("lock_event_verify_history_rows_key_unknown")
            if int(_c_v2.get("unverified") or 0) > 0 and "lock_event_verify_history_rows_signature_unverified" not in faults:
                faults.append("lock_event_verify_history_rows_signature_unverified")
    if require_verify_history_timeline:
        _hrecs_tl = ((gateway_watch.get("history") or {}).get("verify_records")
                     if isinstance(gateway_watch.get("history"), dict) else None)
        if not isinstance(_hrecs_tl, list) or not _hrecs_tl:
            if "lock_event_verify_history_missing" not in faults:
                faults.append("lock_event_verify_history_missing")
        else:
            _tl = _history_timeline_eval(_hrecs_tl, gateway_watch)
            if int(_tl.get("not_v2_rows") or 0) > 0:
                faults.append("lock_event_verify_history_timeline_not_v2")
            if int(_tl.get("invalid_rows") or 0) > 0:
                faults.append("lock_event_verify_history_timeline_invalid")
            if int(_tl.get("gaps") or 0) > 0:
                faults.append("lock_event_verify_history_timeline_gap")
            if int(_tl.get("timestamp_regressions") or 0) > 0:
                faults.append("lock_event_verify_history_timeline_timestamp_regression")
            if _tl.get("state_mismatch"):
                faults.append("lock_event_verify_history_timeline_state_mismatch")
    if require_verify_history_origin:
        _hrecs_org = ((gateway_watch.get("history") or {}).get("verify_records")
                      if isinstance(gateway_watch.get("history"), dict) else None)
        if not isinstance(_hrecs_org, list) or not _hrecs_org:
            if "lock_event_verify_history_missing" not in faults:
                faults.append("lock_event_verify_history_missing")
        else:
            _org = _history_origin_eval(_hrecs_org)
            if not _org.get("starts_at_one"):
                faults.append("lock_event_verify_history_origin_truncated")
    if require_verify_history_genesis or require_verify_history_genesis_anchor:
        _hrecs_gen = ((gateway_watch.get("history") or {}).get("verify_records")
                      if isinstance(gateway_watch.get("history"), dict) else None)
        _pin_gen = str(require_verify_history_genesis or "")
        _anchor_bad = False
        _ga: dict = {}
        if require_verify_history_genesis_anchor:
            _ga = load_history_genesis_anchor(require_verify_history_genesis_anchor,
                                              str(verify_secret or ""), verify_keys or None)
            _ga_state = _history_genesis_anchor_state(_ga)
            if _ga_state == "missing":
                faults.append("lock_event_verify_history_genesis_anchor_missing")
                _anchor_bad = True
            elif _ga_state == "invalid":
                faults.append("lock_event_verify_history_genesis_anchor_invalid")
                _anchor_bad = True
            elif _ga_state == "unsigned":
                faults.append("lock_event_verify_history_genesis_anchor_unsigned")
                _anchor_bad = True
            elif _ga_state == "signature_invalid":
                faults.append("lock_event_verify_history_genesis_anchor_signature_invalid")
                _anchor_bad = True
            elif _ga_state == "key_unknown":
                faults.append("lock_event_verify_history_genesis_anchor_key_unknown")
                _anchor_bad = True
            elif _ga_state == "signature_unverified":
                faults.append("lock_event_verify_history_genesis_anchor_signature_unverified")
                _anchor_bad = True
            else:
                _pin_gen = str(_ga.get("genesis_sig") or "")
        if not _anchor_bad:
            if not isinstance(_hrecs_gen, list) or not _hrecs_gen:
                if "lock_event_verify_history_missing" not in faults:
                    faults.append("lock_event_verify_history_missing")
            elif _pin_gen:
                _gen = _history_genesis_eval(_hrecs_gen, _pin_gen)
                if not _gen.get("match"):
                    faults.append("lock_event_verify_history_genesis_mismatch")
        _vah: dict = {}
        if require_verify_history_genesis_anchor_history:
            _ga_state_f = _history_genesis_anchor_state(_ga) if _ga else "missing"
            _vah = verify_history_genesis_anchor_history(
                require_verify_history_genesis_anchor_history,
                str(verify_secret or ""), verify_keys or None,
                anchor_sig=str(_ga.get("anchor_sig") or ""),
                genesis_sig=str(_ga.get("genesis_sig") or ""),
                anchor_ok=(_ga_state_f == "ok"))
            _ah_map = {"missing": "lock_event_verify_history_genesis_anchor_history_missing",
                       "invalid": "lock_event_verify_history_genesis_anchor_history_invalid",
                       "chain_broken": "lock_event_verify_history_genesis_anchor_history_chain_broken",
                       "signature_invalid": "lock_event_verify_history_genesis_anchor_history_signature_invalid",
                       "key_unknown": "lock_event_verify_history_genesis_anchor_history_key_unknown",
                       "signature_unverified": "lock_event_verify_history_genesis_anchor_history_signature_unverified",
                       "anchor_not_recorded": "lock_event_verify_history_genesis_anchor_history_anchor_not_recorded",
                       "anchor_not_latest": "lock_event_verify_history_genesis_anchor_history_anchor_not_latest"}
            if _vah.get("state") in _ah_map:
                faults.append(_ah_map[_vah["state"]])
        _hlh: dict = {}
        if require_verify_history_genesis_anchor_ledger_head:
            _hlh = verify_history_genesis_anchor_ledger_head(
                require_verify_history_genesis_anchor_ledger_head, _vah,
                str(verify_secret or ""), verify_keys or None)
            _hl_map = {"missing": "lock_event_verify_history_genesis_anchor_ledger_head_missing",
                       "invalid": "lock_event_verify_history_genesis_anchor_ledger_head_invalid",
                       "unsigned": "lock_event_verify_history_genesis_anchor_ledger_head_unsigned",
                       "signature_invalid": "lock_event_verify_history_genesis_anchor_ledger_head_signature_invalid",
                       "key_unknown": "lock_event_verify_history_genesis_anchor_ledger_head_key_unknown",
                       "signature_unverified": "lock_event_verify_history_genesis_anchor_ledger_head_signature_unverified",
                       "mismatch": "lock_event_verify_history_genesis_anchor_ledger_head_mismatch"}
            if _hlh.get("state") in _hl_map:
                faults.append(_hl_map[_hlh["state"]])
        if require_verify_history_genesis_anchor_ledger_head_history:
            _hhh = verify_history_genesis_anchor_head_history(
                require_verify_history_genesis_anchor_ledger_head_history, _hlh,
                str(verify_secret or ""), verify_keys or None)
            _hh_map = {"missing": "lock_event_verify_history_genesis_anchor_ledger_head_history_missing",
                       "invalid": "lock_event_verify_history_genesis_anchor_ledger_head_history_invalid",
                       "chain_broken": "lock_event_verify_history_genesis_anchor_ledger_head_history_chain_broken",
                       "signature_invalid": "lock_event_verify_history_genesis_anchor_ledger_head_history_signature_invalid",
                       "key_unknown": "lock_event_verify_history_genesis_anchor_ledger_head_history_key_unknown",
                       "signature_unverified": "lock_event_verify_history_genesis_anchor_ledger_head_history_signature_unverified",
                       "head_not_recorded": "lock_event_verify_history_genesis_anchor_ledger_head_history_head_not_recorded",
                       "head_not_latest": "lock_event_verify_history_genesis_anchor_ledger_head_history_head_not_latest"}
            if _hhh.get("state") in _hh_map:
                faults.append(_hh_map[_hhh["state"]])
        _hhh_head: dict = {}
        if require_verify_history_genesis_anchor_ledger_head_history_head:
            _hhh_head = verify_history_genesis_anchor_head_history_head(
                require_verify_history_genesis_anchor_ledger_head_history_head, _hhh,
                str(verify_secret or ""), verify_keys or None)
            _hhh_map = {"missing": "lock_event_verify_history_genesis_anchor_ledger_head_history_head_missing",
                        "invalid": "lock_event_verify_history_genesis_anchor_ledger_head_history_head_invalid",
                        "unsigned": "lock_event_verify_history_genesis_anchor_ledger_head_history_head_unsigned",
                        "signature_invalid": "lock_event_verify_history_genesis_anchor_ledger_head_history_head_signature_invalid",
                        "key_unknown": "lock_event_verify_history_genesis_anchor_ledger_head_history_head_key_unknown",
                        "signature_unverified": "lock_event_verify_history_genesis_anchor_ledger_head_history_head_signature_unverified",
                        "mismatch": "lock_event_verify_history_genesis_anchor_ledger_head_history_head_mismatch"}
            if _hhh_head.get("state") in _hhh_map:
                faults.append(_hhh_map[_hhh_head["state"]])
        _hhh_hist: dict = {}
        if require_verify_history_genesis_anchor_ledger_head_history_head_history:
            _hhh_hist = verify_history_genesis_anchor_head_history_head_history(
                require_verify_history_genesis_anchor_ledger_head_history_head_history, _hhh_head,
                str(verify_secret or ""), verify_keys or None)
            _hhh_hist_map = {"missing": "lock_event_verify_history_genesis_anchor_ledger_head_history_head_history_missing",
                             "invalid": "lock_event_verify_history_genesis_anchor_ledger_head_history_head_history_invalid",
                             "chain_broken": "lock_event_verify_history_genesis_anchor_ledger_head_history_head_history_chain_broken",
                             "signature_invalid": "lock_event_verify_history_genesis_anchor_ledger_head_history_head_history_signature_invalid",
                             "key_unknown": "lock_event_verify_history_genesis_anchor_ledger_head_history_head_history_key_unknown",
                             "signature_unverified": "lock_event_verify_history_genesis_anchor_ledger_head_history_head_history_signature_unverified",
                             "checkpoint_not_recorded": "lock_event_verify_history_genesis_anchor_ledger_head_history_head_history_checkpoint_not_recorded",
                             "checkpoint_not_latest": "lock_event_verify_history_genesis_anchor_ledger_head_history_head_history_checkpoint_not_latest"}
            if _hhh_hist.get("state") in _hhh_hist_map:
                faults.append(_hhh_hist_map[_hhh_hist["state"]])
            _hhh_gen_pin = str(require_verify_history_genesis_anchor_ledger_head_history_head_history_genesis or "").strip().lower()
            if _hhh_gen_pin and _hhh_hist.get("first_hash") and _hhh_hist.get("first_hash") != _hhh_gen_pin:
                faults.append("lock_event_verify_history_genesis_anchor_ledger_head_history_head_history_genesis_mismatch")
    _a = (gateway_watch.get("lock_events") or {}).get("anchor") or {}
    if require_lock_events_anchor and _a.get("present") is not True:
        faults.append("lock_events_anchor_missing")
    if _a.get("present") is True:
        if _a.get("format_valid") is not True:
            faults.append("lock_events_anchor_invalid")
        else:
            if _a.get("signature_status") == "invalid":
                faults.append("lock_events_anchor_signature_invalid")
            if _a.get("signature_required") is True:
                if _a.get("signature_status") == "none":
                    faults.append("lock_events_anchor_unsigned")
                elif _a.get("signature_status") == "unverified":
                    faults.append("lock_events_anchor_signature_unverified")
            if _a.get("match") is False:
                faults.append("lock_events_anchor_mismatch")
    _ah = (gateway_watch.get("lock_events") or {}).get("anchor_history") or {}
    if require_lock_events_anchor_history and _ah.get("present") is not True:
        faults.append("lock_events_anchor_history_missing")
    if _ah.get("present") is True:
        if _ah.get("format_valid") is not True:
            faults.append("lock_events_anchor_history_invalid")
            if _ah.get("chain_present") is True:
                faults.append("lock_events_anchor_history_chain_broken")
        else:
            if _ah.get("signature_status") == "invalid":
                faults.append("lock_events_anchor_history_signature_invalid")
            if _ah.get("signature_required") is True:
                if _ah.get("signature_status") == "none":
                    faults.append("lock_events_anchor_history_unsigned")
                elif _ah.get("signature_status") == "unverified":
                    faults.append("lock_events_anchor_history_signature_unverified")
            if (_ah.get("anchor_relation") == "rollback"
                    or _ah.get("ledger_relation") == "behind"):
                faults.append("lock_events_anchor_rollback")
            elif (_ah.get("anchor_relation") == "mismatch"
                  or _ah.get("ledger_relation") == "mismatch"):
                faults.append("lock_events_anchor_rollback")
    health = gateway_watch.get("health") or {}
    lock = gateway_watch.get("lock") or {}
    st = lock.get("state") if isinstance(lock, dict) else None
    if st in ("stale", "orphan", "corrupt", "unknown"):
        faults.append(f"lock_{st}")
    if health.get("lock_running_with_stale_state") is True:
        faults.append("lock_running_with_stale_state")
    if health.get("stale") is True:
        faults.append("watch_stale")
    if health.get("timestamp_missing"):
        faults.append("watch_timestamp_missing")
    if health.get("state_history_mismatch") is True:
        faults.append("watch_state_history_mismatch")
    le = gateway_watch.get("lock_events") or {}
    if le.get("present") is True and le.get("format_valid") is not True:
        faults.append("lock_events_invalid")
    if le.get("present") is True and le.get("chain_present") is True and le.get("chain_valid") is False:
        faults.append("lock_events_chain_broken")
    if le.get("present") is True:
        _sig_status = le.get("signature_status")
        if _sig_status == "invalid":
            faults.append("lock_events_signature_invalid")
        if le.get("ring_miss_events", 0) > 0:
            faults.append("lock_events_key_unknown")
        if le.get("signature_required") is True:
            if le.get("signed_events", 0) == 0 or le.get("unsigned_events", 0) > 0:
                faults.append("lock_events_unsigned")
            if le.get("signed_events", 0) > 0 and _sig_status == "unverified":
                faults.append("lock_events_signature_unverified")
    return faults


def build_posture(con, target: str = "", health_state: str | Path | None = None,
                  health_history: str | Path | None = None,
                  gateway_watch_state: str | Path | None = None,
                  gateway_watch_history: str | Path | None = None,
                  gateway_watch_max_age: float | int | None = None,
                  gateway_watch_lock: str | Path | None = None,
                  gateway_watch_lock_stale_after: float | int | None = None,
                  gateway_watch_lock_events: str | Path | None = None,
                  gateway_watch_lock_events_anchor: str | Path | None = None,
                  gateway_watch_lock_events_anchor_history: str | Path | None = None,
                  gateway_watch_lock_events_secret: str = "",
                  gateway_watch_lock_events_keys: dict | None = None,
                  gateway_watch_require_signed_lock_events: bool = False,
                  gateway_watch_fail_on_fault: bool = False,
                  gateway_watch_require_verify_pass: bool = False,
                  gateway_watch_require_verify_signed: bool = False,
                  gateway_watch_require_verify_history_signed: bool = False,
                  gateway_watch_require_verify_history_all_signed: bool = False,
                  gateway_watch_require_verify_streak: int = 0,
                  gateway_watch_require_verify_state_consistent: bool = False,
                  gateway_watch_require_lock_events_anchor: bool = False,
                  gateway_watch_require_lock_events_anchor_history: bool = False,
                  gateway_watch_strict_profile: bool = False,
                  gateway_watch_require_verify_v2: bool = False,
                  gateway_watch_require_verify_history_all_v2: bool = False,
                  gateway_watch_require_verify_history_timeline: bool = False,
                  gateway_watch_require_verify_history_origin: bool = False,
                  gateway_watch_require_verify_history_genesis: str = "",
                  gateway_watch_require_verify_history_genesis_anchor: str = "",
                  gateway_watch_require_verify_history_genesis_anchor_history: str = "",
                  gateway_watch_require_verify_history_genesis_anchor_ledger_head: str = "",
                  gateway_watch_require_verify_history_genesis_anchor_ledger_head_history: str = "",
    gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head: str = "",
    gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head_history: str = "",
    gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head_history_genesis: str = "") -> dict:
    if gateway_watch_strict_profile:
        gateway_watch_fail_on_fault = True
        gateway_watch_require_verify_pass = True
        gateway_watch_require_verify_signed = True
        gateway_watch_require_verify_history_signed = True
        gateway_watch_require_verify_history_all_signed = True
        gateway_watch_require_verify_state_consistent = True
        gateway_watch_require_lock_events_anchor = True
        gateway_watch_require_lock_events_anchor_history = True
        gateway_watch_require_signed_lock_events = True
        gateway_watch_require_verify_v2 = True
        gateway_watch_require_verify_history_all_v2 = True
        gateway_watch_require_verify_history_timeline = True
        gateway_watch_require_verify_history_origin = True
        if gateway_watch_require_verify_streak in (0, None):
            gateway_watch_require_verify_streak = 1
    if gateway_watch_max_age is not None:
        try:
            _ma = float(gateway_watch_max_age)
        except (TypeError, ValueError):
            raise ValueError("gateway-watch-max-age 必须是大于 0 的秒数") from None
        if _ma <= 0:
            raise ValueError("gateway-watch-max-age 必须是大于 0 的秒数")
    _lock_stale = _validate_lock_stale_after(gateway_watch_lock_stale_after)
    if gateway_watch_require_verify_pass and not gateway_watch_fail_on_fault:
        raise ValueError("gateway-watch-require-verify-pass 需要配合 --gateway-watch-fail-on-fault 使用")
    if gateway_watch_require_verify_signed and not (gateway_watch_fail_on_fault and gateway_watch_require_verify_pass):
        raise ValueError("gateway-watch-require-verify-signed 需要同时配合 --gateway-watch-require-verify-pass 与 --gateway-watch-fail-on-fault 使用")
    if gateway_watch_require_verify_history_signed and not (gateway_watch_fail_on_fault and gateway_watch_require_verify_pass):
        raise ValueError("gateway-watch-require-verify-history-signed 需要同时配合 --gateway-watch-require-verify-pass 与 --gateway-watch-fail-on-fault 使用")
    if gateway_watch_require_verify_history_all_signed and not (gateway_watch_fail_on_fault and gateway_watch_require_verify_pass):
        raise ValueError("gateway-watch-require-verify-history-all-signed 需要同时配合 --gateway-watch-require-verify-pass 与 --gateway-watch-fail-on-fault 使用")
    try:
        _vstreak_req = int(gateway_watch_require_verify_streak or 0)
    except (TypeError, ValueError):
        raise ValueError("gateway-watch-require-verify-streak 必须为非负整数")
    if _vstreak_req < 0:
        raise ValueError("gateway-watch-require-verify-streak 必须为非负整数")
    if _vstreak_req > 0 and not (gateway_watch_fail_on_fault and gateway_watch_require_verify_pass):
        raise ValueError("gateway-watch-require-verify-streak 需要同时配合 --gateway-watch-require-verify-pass 与 --gateway-watch-fail-on-fault 使用")
    gateway_watch_require_verify_streak = _vstreak_req
    if gateway_watch_require_verify_state_consistent and not (gateway_watch_fail_on_fault and gateway_watch_require_verify_pass):
        raise ValueError("gateway-watch-require-verify-state-consistent 需要同时配合 --gateway-watch-require-verify-pass 与 --gateway-watch-fail-on-fault 使用")
    if gateway_watch_require_lock_events_anchor and not gateway_watch_fail_on_fault:
        raise ValueError("gateway-watch-require-lock-events-anchor 需要配合 --gateway-watch-fail-on-fault 使用")
    if gateway_watch_require_lock_events_anchor_history and not gateway_watch_fail_on_fault:
        raise ValueError("gateway-watch-require-lock-events-anchor-history 需要配合 --gateway-watch-fail-on-fault 使用")
    if gateway_watch_require_verify_v2 and not (gateway_watch_fail_on_fault and gateway_watch_require_verify_pass):
        raise ValueError("gateway-watch-require-verify-v2 需要同时配合 --gateway-watch-require-verify-pass 与 --gateway-watch-fail-on-fault 使用")
    if gateway_watch_require_verify_history_all_v2 and not (gateway_watch_fail_on_fault and gateway_watch_require_verify_pass):
        raise ValueError("gateway-watch-require-verify-history-all-v2 需要同时配合 --gateway-watch-require-verify-pass 与 --gateway-watch-fail-on-fault 使用")
    if gateway_watch_require_verify_history_timeline:
        if not (gateway_watch_fail_on_fault and gateway_watch_require_verify_pass):
            raise ValueError("gateway-watch-require-verify-history-timeline 需要同时配合 --gateway-watch-require-verify-pass 与 --gateway-watch-fail-on-fault 使用")
        if not gateway_watch_require_verify_history_all_v2:
            raise ValueError("gateway-watch-require-verify-history-timeline 需要配合 --gateway-watch-require-verify-history-all-v2 使用")
    if gateway_watch_require_verify_history_origin:
        if not (gateway_watch_fail_on_fault and gateway_watch_require_verify_pass):
            raise ValueError("gateway-watch-require-verify-history-origin 需要同时配合 --gateway-watch-require-verify-pass 与 --gateway-watch-fail-on-fault 使用")
        if not gateway_watch_require_verify_history_timeline:
            raise ValueError("gateway-watch-require-verify-history-origin 需要配合 --gateway-watch-require-verify-history-timeline 使用")
    gateway_watch_require_verify_history_genesis = str(gateway_watch_require_verify_history_genesis or "").strip().lower()
    if gateway_watch_require_verify_history_genesis:
        if not re.fullmatch(r"[0-9a-f]{64}", gateway_watch_require_verify_history_genesis):
            raise ValueError("gateway-watch-require-verify-history-genesis 必须是 64 位十六进制 SHA-256 值")
        if not (gateway_watch_fail_on_fault and gateway_watch_require_verify_pass):
            raise ValueError("gateway-watch-require-verify-history-genesis 需要同时配合 --gateway-watch-require-verify-pass 与 --gateway-watch-fail-on-fault 使用")
        if not gateway_watch_require_verify_history_timeline:
            raise ValueError("gateway-watch-require-verify-history-genesis 需要配合 --gateway-watch-require-verify-history-timeline 使用")
        if not gateway_watch_require_verify_history_origin:
            raise ValueError("gateway-watch-require-verify-history-genesis 需要配合 --gateway-watch-require-verify-history-origin 使用")
    gateway_watch_require_verify_history_genesis_anchor = str(gateway_watch_require_verify_history_genesis_anchor or "").strip()
    if gateway_watch_require_verify_history_genesis_anchor:
        if gateway_watch_require_verify_history_genesis:
            raise ValueError("gateway-watch-require-verify-history-genesis 与 --gateway-watch-require-verify-history-genesis-anchor 不能同时使用")
        if not (gateway_watch_fail_on_fault and gateway_watch_require_verify_pass):
            raise ValueError("gateway-watch-require-verify-history-genesis-anchor 需要同时配合 --gateway-watch-require-verify-pass 与 --gateway-watch-fail-on-fault 使用")
        if not gateway_watch_require_verify_history_timeline:
            raise ValueError("gateway-watch-require-verify-history-genesis-anchor 需要配合 --gateway-watch-require-verify-history-timeline 使用")
        if not gateway_watch_require_verify_history_origin:
            raise ValueError("gateway-watch-require-verify-history-genesis-anchor 需要配合 --gateway-watch-require-verify-history-origin 使用")
    gateway_watch_require_verify_history_genesis_anchor_history = str(gateway_watch_require_verify_history_genesis_anchor_history or "").strip()
    if gateway_watch_require_verify_history_genesis_anchor_history:
        if not gateway_watch_require_verify_history_genesis_anchor:
            raise ValueError("gateway-watch-require-verify-history-genesis-anchor-history 需要配合 --gateway-watch-require-verify-history-genesis-anchor 使用")
    gateway_watch_require_verify_history_genesis_anchor_ledger_head = str(gateway_watch_require_verify_history_genesis_anchor_ledger_head or "").strip()
    if gateway_watch_require_verify_history_genesis_anchor_ledger_head:
        if not gateway_watch_require_verify_history_genesis_anchor_history:
            raise ValueError("gateway-watch-require-verify-history-genesis-anchor-ledger-head 需要配合 --gateway-watch-require-verify-history-genesis-anchor-history 使用")
    gateway_watch_require_verify_history_genesis_anchor_ledger_head_history = str(gateway_watch_require_verify_history_genesis_anchor_ledger_head_history or "").strip()
    if gateway_watch_require_verify_history_genesis_anchor_ledger_head_history:
        if not gateway_watch_require_verify_history_genesis_anchor_ledger_head:
            raise ValueError("gateway-watch-require-verify-history-genesis-anchor-ledger-head-history 需要配合 --gateway-watch-require-verify-history-genesis-anchor-ledger-head 使用")
    gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head = str(gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head or "").strip()
    if gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head:
        if not gateway_watch_require_verify_history_genesis_anchor_ledger_head_history:
            raise ValueError("gateway-watch-require-verify-history-genesis-anchor-ledger-head-history-head 需要配合 --gateway-watch-require-verify-history-genesis-anchor-ledger-head-history 使用")
    gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head_history = str(gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head_history or "").strip()
    if gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head_history:
        if not gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head:
            raise ValueError("gateway-watch-require-verify-history-genesis-anchor-ledger-head-history-head-history 需要配合 --gateway-watch-require-verify-history-genesis-anchor-ledger-head-history-head 使用")
    gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head_history_genesis = str(gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head_history_genesis or "").strip().lower()
    if gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head_history_genesis:
        if not gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head_history:
            raise ValueError("gateway-watch-require-verify-history-genesis-anchor-ledger-head-history-head-history-genesis 需要配合 --gateway-watch-require-verify-history-genesis-anchor-ledger-head-history-head-history 使用")
        if not re.fullmatch(r"[0-9a-f]{64}", gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head_history_genesis):
            raise ValueError("gateway-watch-require-verify-history-genesis-anchor-ledger-head-history-head-history-genesis 必须是 64 位十六进制 SHA-256 值")
    health = None
    if health_state or health_history:
        health = {"state": load_health_state(health_state) if health_state else None,
                  "history": load_health_history(health_history) if health_history else None}
    lock_path: Path | None = Path(gateway_watch_lock) if gateway_watch_lock else None
    if lock_path is None:
        _base = gateway_watch_state or gateway_watch_history
        if _base:
            _cand = Path(_base).parent / GATEWAY_WATCH_LOCK_NAME
            if _cand.exists():
                lock_path = _cand
    if lock_path is None and _lock_stale is not None:
        raise ValueError("gateway-watch-lock-stale-after 需要配合 --gateway-watch-lock 或同目录锁文件使用")
    le_path: Path | None = Path(gateway_watch_lock_events) if gateway_watch_lock_events else None
    le_anchor_path: Path | None = (Path(gateway_watch_lock_events_anchor)
                                   if gateway_watch_lock_events_anchor else None)
    le_anchor_history_path: Path | None = (Path(gateway_watch_lock_events_anchor_history)
                                           if gateway_watch_lock_events_anchor_history else None)
    le_explicit = le_path is not None
    if le_path is None:
        _le_base = gateway_watch_state or gateway_watch_history
        if _le_base:
            _le_cand = Path(_le_base).parent / GATEWAY_WATCH_LOCK_EVENTS_NAME
            _le_anchor_cand = Path(_le_base).parent / GATEWAY_WATCH_LOCK_EVENTS_ANCHOR_NAME
            _le_ah_cand = Path(_le_base).parent / GATEWAY_WATCH_LOCK_ANCHOR_HISTORY_NAME
            if _le_cand.exists() or _le_anchor_cand.exists() or _le_ah_cand.exists():
                le_path = _le_cand
        if le_path is None and le_anchor_path is not None:
            le_path = le_anchor_path.parent / GATEWAY_WATCH_LOCK_EVENTS_NAME
        if le_path is None and le_anchor_history_path is not None:
            le_path = le_anchor_history_path.parent / GATEWAY_WATCH_LOCK_EVENTS_NAME
    if le_path is not None and not (gateway_watch_state or gateway_watch_history):
        raise ValueError("gateway-watch-lock-events 需要配合 --gateway-watch-state 或 --gateway-watch-history 使用")
    gateway_watch = None
    if gateway_watch_state or gateway_watch_history or lock_path is not None:
        gateway_watch = {
            "state": load_gateway_watch_state(gateway_watch_state) if gateway_watch_state else None,
            "history": (load_gateway_watch_history(gateway_watch_history,
                                                     collect_verify_records=bool(gateway_watch_require_verify_history_all_signed or gateway_watch_require_verify_history_all_v2 or gateway_watch_require_verify_history_timeline or gateway_watch_require_verify_history_origin or gateway_watch_require_verify_history_genesis or gateway_watch_require_verify_history_genesis_anchor or gateway_watch_require_verify_history_genesis_anchor_history or gateway_watch_require_verify_history_genesis_anchor_ledger_head or gateway_watch_require_verify_history_genesis_anchor_ledger_head_history))
                        if gateway_watch_history else None),
        }
        gateway_watch["health"] = _gateway_watch_health(gateway_watch, gateway_watch_max_age)
        if lock_path is not None:
            lk = load_gateway_watch_lock(lock_path, _lock_stale)
            gateway_watch["lock"] = lk
            gateway_watch["health"]["lock_status"] = lk["state"]
            gateway_watch["health"]["lock_orphaned"] = lk["state"] == "orphan"
            gateway_watch["health"]["lock_running_with_stale_state"] = bool(
                lk["state"] == "active"
                and (gateway_watch["health"].get("stale") is True
                     or bool(gateway_watch["health"].get("timestamp_missing"))))
        if le_path is not None:
            le = load_gateway_watch_lock_events(
                le_path, secret=str(gateway_watch_lock_events_secret or ""),
                require_signed=bool(gateway_watch_require_signed_lock_events),
                key_secrets=gateway_watch_lock_events_keys or None,
                anchor_path=le_anchor_path,
                anchor_history_path=le_anchor_history_path)
            gateway_watch["lock_events"] = le
            gateway_watch["health"]["lock_events_present"] = bool(le.get("present"))
            gateway_watch["health"]["lock_events_invalid"] = bool(le.get("present") and not le.get("valid"))
    elif gateway_watch_max_age is not None:
        raise ValueError("gateway-watch-max-age 需要配合 gateway-watch-state 或 gateway-watch-history 使用")
    if gateway_watch_fail_on_fault:
        if gateway_watch is None:
            gateway_watch = {"state": None, "history": None, "health": {},
                             "gate": {"enabled": True, "verdict": "FAIL",
                                      "faults": ["gateway_watch_not_configured"],
                                      "require_verify_pass": bool(gateway_watch_require_verify_pass),
                                      "verify_result": "missing",
                                      "require_verify_signed": bool(gateway_watch_require_verify_signed),
                                      "verify_signature": ("missing" if gateway_watch_require_verify_signed else ""),
                                      "require_verify_history_signed": bool(gateway_watch_require_verify_history_signed),
                                      "verify_history_signature": ("missing" if gateway_watch_require_verify_history_signed else ""),
                                      "require_verify_history_all_signed": bool(gateway_watch_require_verify_history_all_signed),
                                      "verify_history_all": ("missing" if gateway_watch_require_verify_history_all_signed else ""),
                                      "verify_history_rows": {},
                                      "require_verify_streak": int(gateway_watch_require_verify_streak),
                                      "verify_pass_streak": 0,
                                      "require_verify_state_consistent": bool(gateway_watch_require_verify_state_consistent),
                                      "verify_field_mismatches": [],
                                      "require_lock_events_anchor": bool(gateway_watch_require_lock_events_anchor),
                                      "lock_events_anchor_present": False,
                                      "require_lock_events_anchor_history": bool(gateway_watch_require_lock_events_anchor_history),
                                      "lock_events_anchor_history_present": False,
                                      "require_verify_v2": bool(gateway_watch_require_verify_v2),
                                      "verify_v2": ("missing" if gateway_watch_require_verify_v2 else ""),
                                      "require_verify_history_all_v2": bool(gateway_watch_require_verify_history_all_v2),
                                      "verify_history_v2": ("missing" if gateway_watch_require_verify_history_all_v2 else ""),
                                      "verify_history_v2_rows": {},
                                      "require_verify_history_timeline": bool(gateway_watch_require_verify_history_timeline),
                                      "verify_history_timeline": ("missing" if gateway_watch_require_verify_history_timeline else ""),
                                      "verify_history_timeline_rows": {},
                                      "require_verify_history_origin": bool(gateway_watch_require_verify_history_origin),
                                      "verify_history_origin": ("missing" if gateway_watch_require_verify_history_origin else ""),
                                      "verify_history_origin_rows": {},
                                      "require_verify_history_genesis": bool(gateway_watch_require_verify_history_genesis or gateway_watch_require_verify_history_genesis_anchor),
                                      "verify_history_genesis": ("missing" if (gateway_watch_require_verify_history_genesis or gateway_watch_require_verify_history_genesis_anchor) else ""),
                                      "verify_history_genesis_pin": str(gateway_watch_require_verify_history_genesis or ""),
                                      "verify_history_genesis_rows": {},
                                      "require_verify_history_genesis_anchor": bool(gateway_watch_require_verify_history_genesis_anchor),
                                      "verify_history_genesis_source": ("inline" if gateway_watch_require_verify_history_genesis else ("anchor" if gateway_watch_require_verify_history_genesis_anchor else "")),
                                      "verify_history_genesis_anchor": ("missing" if gateway_watch_require_verify_history_genesis_anchor else ""),
                                      "verify_history_genesis_anchor_path": str(gateway_watch_require_verify_history_genesis_anchor or ""),
                                      "verify_history_genesis_anchor_rows": {},
                                      "require_verify_history_genesis_anchor_history": bool(gateway_watch_require_verify_history_genesis_anchor_history),
                                      "verify_history_genesis_anchor_history": ("missing" if gateway_watch_require_verify_history_genesis_anchor_history else ""),
                                      "verify_history_genesis_anchor_history_path": str(gateway_watch_require_verify_history_genesis_anchor_history or ""),
                                      "verify_history_genesis_anchor_history_rows": {},
                                      "require_verify_history_genesis_anchor_ledger_head": bool(gateway_watch_require_verify_history_genesis_anchor_ledger_head),
                                      "verify_history_genesis_anchor_ledger_head": ("missing" if gateway_watch_require_verify_history_genesis_anchor_ledger_head else ""),
                                      "verify_history_genesis_anchor_ledger_head_path": str(gateway_watch_require_verify_history_genesis_anchor_ledger_head or ""),
                                      "verify_history_genesis_anchor_ledger_head_rows": {},
                                      "require_verify_history_genesis_anchor_ledger_head_history": bool(gateway_watch_require_verify_history_genesis_anchor_ledger_head_history),
                                      "verify_history_genesis_anchor_ledger_head_history": ("missing" if gateway_watch_require_verify_history_genesis_anchor_ledger_head_history else ""),
                                      "verify_history_genesis_anchor_ledger_head_history_path": str(gateway_watch_require_verify_history_genesis_anchor_ledger_head_history or ""),
                                      "verify_history_genesis_anchor_ledger_head_history_rows": {},
                                      "require_verify_history_genesis_anchor_ledger_head_history_head": bool(gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head),
                                      "verify_history_genesis_anchor_ledger_head_history_head": ("missing" if gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head else ""),
                                      "verify_history_genesis_anchor_ledger_head_history_head_path": str(gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head or ""),
                                      "verify_history_genesis_anchor_ledger_head_history_head_rows": {},
                                      "require_verify_history_genesis_anchor_ledger_head_history_head_history": bool(gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head_history),
                                      "verify_history_genesis_anchor_ledger_head_history_head_history": ("missing" if gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head_history else ""),
                                      "verify_history_genesis_anchor_ledger_head_history_head_history_path": str(gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head_history or ""),
                                      "verify_history_genesis_anchor_ledger_head_history_head_history_rows": {},
                                      "require_verify_history_genesis_anchor_ledger_head_history_head_history_genesis": str(gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head_history_genesis or ""),
                                      "verify_history_genesis_anchor_ledger_head_history_head_history_genesis": ("missing" if gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head_history_genesis else ""),
                                      "strict_profile": bool(gateway_watch_strict_profile),
                                      "strict_profile_version": WATCH_STRICT_PROFILE_VERSION}}
        else:
            _gw_faults = _gateway_watch_gate_faults(
                gateway_watch, require_verify_pass=gateway_watch_require_verify_pass,
                require_verify_signed=gateway_watch_require_verify_signed,
                verify_secret=str(gateway_watch_lock_events_secret or ""),
                verify_keys=gateway_watch_lock_events_keys or None,
                require_verify_history_signed=gateway_watch_require_verify_history_signed,
                require_verify_history_all_signed=gateway_watch_require_verify_history_all_signed,
                require_verify_streak=gateway_watch_require_verify_streak,
                require_verify_state_consistent=gateway_watch_require_verify_state_consistent,
                require_lock_events_anchor=gateway_watch_require_lock_events_anchor,
                require_lock_events_anchor_history=gateway_watch_require_lock_events_anchor_history,
                require_verify_v2=gateway_watch_require_verify_v2,
                require_verify_history_all_v2=gateway_watch_require_verify_history_all_v2,
                require_verify_history_timeline=gateway_watch_require_verify_history_timeline,
                require_verify_history_origin=gateway_watch_require_verify_history_origin,
                require_verify_history_genesis=gateway_watch_require_verify_history_genesis,
                require_verify_history_genesis_anchor=gateway_watch_require_verify_history_genesis_anchor,
                require_verify_history_genesis_anchor_history=gateway_watch_require_verify_history_genesis_anchor_history,
                require_verify_history_genesis_anchor_ledger_head=gateway_watch_require_verify_history_genesis_anchor_ledger_head,
                require_verify_history_genesis_anchor_ledger_head_history=gateway_watch_require_verify_history_genesis_anchor_ledger_head_history,
                require_verify_history_genesis_anchor_ledger_head_history_head=gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head,
                require_verify_history_genesis_anchor_ledger_head_history_head_history=gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head_history,
                require_verify_history_genesis_anchor_ledger_head_history_head_history_genesis=gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head_history_genesis)
            _vrec = (gateway_watch.get("state") or {}).get("lock_event_verify")
            if not isinstance(_vrec, dict):
                _vres_gate = "missing"
            else:
                _vres_gate = _vrec.get("result")
                if _vres_gate not in ("PASS", "FAIL", "skipped"):
                    _vres_gate = "unknown"
            _vsig_gate = (_watch_verify_signature_status(
                _vrec, str(gateway_watch_lock_events_secret or ""),
                gateway_watch_lock_events_keys or None) if gateway_watch_require_verify_signed else "")
            _vhsig_gate = ""
            if gateway_watch_require_verify_history_signed:
                _hvrec_gate = ((gateway_watch.get("history") or {}).get("latest_verify_record")
                               if isinstance(gateway_watch.get("history"), dict) else None)
                _vhsig_gate = ("missing" if not isinstance(_hvrec_gate, dict) else _watch_verify_signature_status(
                    _hvrec_gate, str(gateway_watch_lock_events_secret or ""),
                    gateway_watch_lock_events_keys or None))
            _vhall_gate = ""
            _vhrows_gate: dict = {}
            if gateway_watch_require_verify_history_all_signed:
                _hrecs_gate = ((gateway_watch.get("history") or {}).get("verify_records")
                               if isinstance(gateway_watch.get("history"), dict) else None)
                if isinstance(_hrecs_gate, list) and _hrecs_gate:
                    _vhrows_gate = _history_verify_counts(
                        _hrecs_gate, str(gateway_watch_lock_events_secret or ""),
                        gateway_watch_lock_events_keys or None)
                _vhall_gate = _history_all_label(_vhrows_gate or None)
            _vstreak_gate = 0
            if gateway_watch_require_verify_streak > 0:
                _vstreak_gate = int((gateway_watch.get("history") or {}).get("verify_pass_streak") or 0)
            _vfield_mm: list[str] = []
            if gateway_watch_require_verify_state_consistent:
                _hrec_sc_gate = ((gateway_watch.get("history") or {}).get("latest_verify_record")
                                 if isinstance(gateway_watch.get("history"), dict) else None)
                _vfield_mm = _watch_verify_field_mismatches(_vrec, _hrec_sc_gate)
            _vv2_gate = ""
            if gateway_watch_require_verify_v2:
                _vv2_gate = _watch_verify_v2_state(
                    gateway_watch, str(gateway_watch_lock_events_secret or ""),
                    gateway_watch_lock_events_keys or None)
            _vh2_gate = ""
            _vh2rows_gate: dict = {}
            if gateway_watch_require_verify_history_all_v2:
                _hrecs2_gate = ((gateway_watch.get("history") or {}).get("verify_records")
                                if isinstance(gateway_watch.get("history"), dict) else None)
                if isinstance(_hrecs2_gate, list) and _hrecs2_gate:
                    _vh2rows_gate = _history_v2_counts(
                        _hrecs2_gate, str(gateway_watch_lock_events_secret or ""),
                        gateway_watch_lock_events_keys or None)
                _vh2_gate = _history_v2_label(_vh2rows_gate or None)
            _vtl_gate = ""
            _vtlrows_gate: dict = {}
            if gateway_watch_require_verify_history_timeline:
                _hrecs_tl_gate = ((gateway_watch.get("history") or {}).get("verify_records")
                                  if isinstance(gateway_watch.get("history"), dict) else None)
                _vtlrows_gate = _history_timeline_eval(
                    _hrecs_tl_gate if isinstance(_hrecs_tl_gate, list) else [], gateway_watch)
                _vtl_gate = _history_timeline_label(_vtlrows_gate)
            _vorg_gate = ""
            _vorgrows_gate: dict = {}
            if gateway_watch_require_verify_history_origin:
                _hrecs_org_gate = ((gateway_watch.get("history") or {}).get("verify_records")
                                   if isinstance(gateway_watch.get("history"), dict) else None)
                _vorgrows_gate = _history_origin_eval(
                    _hrecs_org_gate if isinstance(_hrecs_org_gate, list) else [])
                _vorg_gate = _history_origin_label(_vorgrows_gate)
            _vgen_gate = ""
            _vgenrows_gate: dict = {}
            _vgen_pin_gate = str(gateway_watch_require_verify_history_genesis or "")
            _vgen_anchor_state = ""
            _vgen_anchor_rows: dict = {}
            _vgen_src = ("inline" if gateway_watch_require_verify_history_genesis
                         else ("anchor" if gateway_watch_require_verify_history_genesis_anchor else ""))
            if gateway_watch_require_verify_history_genesis_anchor:
                _vgen_anchor_rows = load_history_genesis_anchor(
                    gateway_watch_require_verify_history_genesis_anchor,
                    str(gateway_watch_lock_events_secret or ""),
                    gateway_watch_lock_events_keys or None)
                _vgen_anchor_state = _history_genesis_anchor_state(_vgen_anchor_rows)
                _vgen_pin_gate = (str(_vgen_anchor_rows.get("genesis_sig") or "")
                                  if _vgen_anchor_state == "ok" else "")
            if gateway_watch_require_verify_history_genesis or gateway_watch_require_verify_history_genesis_anchor:
                if _vgen_pin_gate:
                    _hrecs_gen_gate = ((gateway_watch.get("history") or {}).get("verify_records")
                                       if isinstance(gateway_watch.get("history"), dict) else None)
                    _vgenrows_gate = _history_genesis_eval(
                        _hrecs_gen_gate if isinstance(_hrecs_gen_gate, list) else [],
                        _vgen_pin_gate)
                    _vgen_gate = _history_genesis_label(_vgenrows_gate)
                else:
                    _vgenrows_gate = {}
                    _vgen_gate = "missing"
            _vgen_ah_state = ""
            _vgen_ah_rows: dict = {}
            if gateway_watch_require_verify_history_genesis_anchor_history:
                _vgen_ah_rows = verify_history_genesis_anchor_history(
                    gateway_watch_require_verify_history_genesis_anchor_history,
                    str(gateway_watch_lock_events_secret or ""),
                    gateway_watch_lock_events_keys or None,
                    anchor_sig=str(_vgen_anchor_rows.get("anchor_sig") or ""),
                    genesis_sig=str(_vgen_anchor_rows.get("genesis_sig") or ""),
                    anchor_ok=(_vgen_anchor_state == "ok"))
                _vgen_ah_state = str(_vgen_ah_rows.get("state") or "")
            _vgen_hl_state = ""
            _vgen_hl_rows: dict = {}
            if gateway_watch_require_verify_history_genesis_anchor_ledger_head:
                _vgen_hl_rows = verify_history_genesis_anchor_ledger_head(
                    gateway_watch_require_verify_history_genesis_anchor_ledger_head,
                    _vgen_ah_rows,
                    str(gateway_watch_lock_events_secret or ""),
                    gateway_watch_lock_events_keys or None)
                _vgen_hl_state = str(_vgen_hl_rows.get("state") or "")
            _vgen_hh_state = ""
            _vgen_hh_rows: dict = {}
            if gateway_watch_require_verify_history_genesis_anchor_ledger_head_history:
                _vgen_hh_rows = verify_history_genesis_anchor_head_history(
                    gateway_watch_require_verify_history_genesis_anchor_ledger_head_history,
                    _vgen_hl_rows,
                    str(gateway_watch_lock_events_secret or ""),
                    gateway_watch_lock_events_keys or None)
                _vgen_hh_state = str(_vgen_hh_rows.get("state") or "")
            _vgen_hhh_state = ""
            _vgen_hhh_rows: dict = {}
            if gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head:
                _vgen_hhh_rows = verify_history_genesis_anchor_head_history_head(
                    gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head,
                    _vgen_hh_rows,
                    str(gateway_watch_lock_events_secret or ""),
                    gateway_watch_lock_events_keys or None)
                _vgen_hhh_state = str(_vgen_hhh_rows.get("state") or "")
            _vgen_hhhh_state = ""
            _vgen_hhhh_rows: dict = {}
            if gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head_history:
                _vgen_hhhh_rows = verify_history_genesis_anchor_head_history_head_history(
                    gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head_history,
                    _vgen_hhh_rows,
                    str(gateway_watch_lock_events_secret or ""),
                    gateway_watch_lock_events_keys or None)
                _vgen_hhhh_state = str(_vgen_hhhh_rows.get("state") or "")
            _vgen_hhhh_gen_state = ""
            if gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head_history_genesis:
                _pin_hhhh = str(gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head_history_genesis)
                if not _vgen_hhhh_rows.get("present"):
                    _vgen_hhhh_gen_state = "missing"
                elif not _vgen_hhhh_rows.get("format_valid") or not _vgen_hhhh_rows.get("first_hash"):
                    _vgen_hhhh_gen_state = "invalid"
                elif str(_vgen_hhhh_rows.get("first_hash") or "") == _pin_hhhh:
                    _vgen_hhhh_gen_state = "ok"
                else:
                    _vgen_hhhh_gen_state = "mismatch"
            _gw_le_gate = gateway_watch.get("lock_events") or {}
            _le_anchor_present = bool(((_gw_le_gate.get("anchor") or {}).get("present")) is True)
            _le_ah_present = bool(((_gw_le_gate.get("anchor_history") or {}).get("present")) is True)
            if isinstance(gateway_watch.get("history"), dict):
                gateway_watch["history"].pop("verify_records", None)
            gateway_watch["gate"] = {"enabled": True,
                                     "verdict": "PASS" if not _gw_faults else "FAIL",
                                     "faults": _gw_faults,
                                     "require_verify_pass": bool(gateway_watch_require_verify_pass),
                                     "verify_result": _vres_gate,
                                     "require_verify_signed": bool(gateway_watch_require_verify_signed),
                                     "verify_signature": _vsig_gate,
                                     "require_verify_history_signed": bool(gateway_watch_require_verify_history_signed),
                                     "verify_history_signature": _vhsig_gate,
                                     "require_verify_history_all_signed": bool(gateway_watch_require_verify_history_all_signed),
                                     "verify_history_all": _vhall_gate,
                                     "verify_history_rows": _vhrows_gate,
                                     "require_verify_streak": int(gateway_watch_require_verify_streak),
                                     "verify_pass_streak": _vstreak_gate,
                                     "require_verify_state_consistent": bool(gateway_watch_require_verify_state_consistent),
                                     "verify_field_mismatches": _vfield_mm,
                                     "require_lock_events_anchor": bool(gateway_watch_require_lock_events_anchor),
                                     "lock_events_anchor_present": _le_anchor_present,
                                     "require_lock_events_anchor_history": bool(gateway_watch_require_lock_events_anchor_history),
                                     "lock_events_anchor_history_present": _le_ah_present,
                                     "require_verify_v2": bool(gateway_watch_require_verify_v2),
                                     "verify_v2": _vv2_gate,
                                     "require_verify_history_all_v2": bool(gateway_watch_require_verify_history_all_v2),
                                     "verify_history_v2": _vh2_gate,
                                     "verify_history_v2_rows": _vh2rows_gate,
                                     "require_verify_history_timeline": bool(gateway_watch_require_verify_history_timeline),
                                     "verify_history_timeline": _vtl_gate,
                                     "verify_history_timeline_rows": _vtlrows_gate,
                                     "require_verify_history_origin": bool(gateway_watch_require_verify_history_origin),
                                     "verify_history_origin": _vorg_gate,
                                     "verify_history_origin_rows": _vorgrows_gate,
                                     "require_verify_history_genesis": bool(gateway_watch_require_verify_history_genesis or gateway_watch_require_verify_history_genesis_anchor),
                                     "verify_history_genesis": _vgen_gate,
                                     "verify_history_genesis_pin": _vgen_pin_gate,
                                     "verify_history_genesis_rows": _vgenrows_gate,
                                     "require_verify_history_genesis_anchor": bool(gateway_watch_require_verify_history_genesis_anchor),
                                     "verify_history_genesis_source": _vgen_src,
                                     "verify_history_genesis_anchor": _vgen_anchor_state,
                                     "verify_history_genesis_anchor_path": str(gateway_watch_require_verify_history_genesis_anchor or ""),
                                     "verify_history_genesis_anchor_rows": _vgen_anchor_rows,
                                     "require_verify_history_genesis_anchor_history": bool(gateway_watch_require_verify_history_genesis_anchor_history),
                                     "verify_history_genesis_anchor_history": _vgen_ah_state,
                                     "verify_history_genesis_anchor_history_path": str(gateway_watch_require_verify_history_genesis_anchor_history or ""),
                                     "verify_history_genesis_anchor_history_rows": _vgen_ah_rows,
                                     "require_verify_history_genesis_anchor_ledger_head": bool(gateway_watch_require_verify_history_genesis_anchor_ledger_head),
                                     "verify_history_genesis_anchor_ledger_head": _vgen_hl_state,
                                     "verify_history_genesis_anchor_ledger_head_path": str(gateway_watch_require_verify_history_genesis_anchor_ledger_head or ""),
                                     "verify_history_genesis_anchor_ledger_head_rows": _vgen_hl_rows,
                                     "require_verify_history_genesis_anchor_ledger_head_history": bool(gateway_watch_require_verify_history_genesis_anchor_ledger_head_history),
                                     "verify_history_genesis_anchor_ledger_head_history": _vgen_hh_state,
                                     "verify_history_genesis_anchor_ledger_head_history_path": str(gateway_watch_require_verify_history_genesis_anchor_ledger_head_history or ""),
                                     "verify_history_genesis_anchor_ledger_head_history_rows": _vgen_hh_rows,
                                     "require_verify_history_genesis_anchor_ledger_head_history_head": bool(gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head),
                                     "verify_history_genesis_anchor_ledger_head_history_head": _vgen_hhh_state,
                                     "verify_history_genesis_anchor_ledger_head_history_head_path": str(gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head or ""),
                                     "verify_history_genesis_anchor_ledger_head_history_head_rows": _vgen_hhh_rows,
                                     "require_verify_history_genesis_anchor_ledger_head_history_head_history": bool(gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head_history),
                                     "verify_history_genesis_anchor_ledger_head_history_head_history": _vgen_hhhh_state,
                                     "verify_history_genesis_anchor_ledger_head_history_head_history_path": str(gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head_history or ""),
                                     "verify_history_genesis_anchor_ledger_head_history_head_history_rows": _vgen_hhhh_rows,
                                     "require_verify_history_genesis_anchor_ledger_head_history_head_history_genesis": str(gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head_history_genesis or ""),
                                     "verify_history_genesis_anchor_ledger_head_history_head_history_genesis": _vgen_hhhh_gen_state,
                                     "strict_profile": bool(gateway_watch_strict_profile),
                                     "strict_profile_version": WATCH_STRICT_PROFILE_VERSION}
    where = ""
    params: list = []
    if target:
        where = "WHERE target LIKE ?"
        params.append(f"%{target}%")
    rows = con.execute(
        f"SELECT fingerprint,target,case_id,category,severity,title,confidence,status,updated_at FROM llm_findings {where} ORDER BY updated_at DESC",
        params,
    ).fetchall()
    findings = [dict(r) for r in rows]
    by_sev: dict[str, int] = {}
    by_cat: dict[str, int] = {}
    by_target: dict[str, int] = {}
    by_status: dict[str, int] = {}
    for f in findings:
        sev = str(f.get("severity") or "unknown").lower()
        cat = str(f.get("category") or "?")
        tgt = str(f.get("target") or "?")
        st = str(f.get("status") or "open")
        by_sev[sev] = by_sev.get(sev, 0) + 1
        by_cat[cat] = by_cat.get(cat, 0) + 1
        by_target[tgt] = by_target.get(tgt, 0) + 1
        by_status[st] = by_status.get(st, 0) + 1
    findings_sorted = sorted(findings, key=lambda f: (
        SEVERITY_RANK.get(str(f.get("severity") or "").lower(), 9),
        0 if str(f.get("status") or "").lower() == "open" else 1,
        str(f.get("target") or ""),
    ))
    runs = []
    try:
        runs = [dict(r) for r in con.execute(
            "SELECT id,target,target_type,started_at,finished_at,profile,stats,report FROM llm_runs ORDER BY id DESC LIMIT 10"
        ).fetchall()]
    except Exception:  # noqa: BLE001
        runs = []
    runs_total = 0
    try:
        runs_total = con.execute("SELECT COUNT(*) FROM llm_runs").fetchone()[0]
    except Exception:  # noqa: BLE001
        runs_total = 0
    return {
        "generated_at": _now(),
        "filter_target": target,
        "summary": {
            "findings_total": len(findings),
            "open": sum(1 for f in findings if str(f.get("status") or "").lower() == "open"),
            "by_severity": by_sev, "by_category": by_cat, "by_target": by_target,
            "by_status": by_status, "runs_total": runs_total,
        },
        "findings": findings_sorted,
        "recent_runs": runs,
        **({"health": health} if health is not None else {}),
        **({"gateway_watch": gateway_watch} if gateway_watch is not None else {}),
    }


def write_posture(con, out_dir: str | Path, target: str = "",
                  health_state: str | Path | None = None,
                  health_history: str | Path | None = None,
                  gateway_watch_state: str | Path | None = None,
                  gateway_watch_history: str | Path | None = None,
                  gateway_watch_max_age: float | int | None = None,
                  gateway_watch_lock: str | Path | None = None,
                  gateway_watch_lock_stale_after: float | int | None = None,
                  gateway_watch_lock_events: str | Path | None = None,
                  gateway_watch_lock_events_anchor: str | Path | None = None,
                  gateway_watch_lock_events_anchor_history: str | Path | None = None,
                  gateway_watch_lock_events_secret: str = "",
                  gateway_watch_lock_events_keys: dict | None = None,
                  gateway_watch_require_signed_lock_events: bool = False,
                  gateway_watch_fail_on_fault: bool = False,
                  gateway_watch_require_verify_pass: bool = False,
                  gateway_watch_require_verify_signed: bool = False,
                  gateway_watch_require_verify_history_signed: bool = False,
                  gateway_watch_require_verify_history_all_signed: bool = False,
                  gateway_watch_require_verify_streak: int = 0,
                  gateway_watch_require_verify_state_consistent: bool = False,
                  gateway_watch_require_lock_events_anchor: bool = False,
                  gateway_watch_require_lock_events_anchor_history: bool = False,
                  gateway_watch_strict_profile: bool = False,
                  gateway_watch_require_verify_v2: bool = False,
                  gateway_watch_require_verify_history_all_v2: bool = False,
                  gateway_watch_require_verify_history_timeline: bool = False,
                  gateway_watch_require_verify_history_origin: bool = False,
                  gateway_watch_require_verify_history_genesis: str = "",
                  gateway_watch_require_verify_history_genesis_anchor: str = "",
                  gateway_watch_require_verify_history_genesis_anchor_history: str = "",
                  gateway_watch_require_verify_history_genesis_anchor_ledger_head: str = "",
                  gateway_watch_require_verify_history_genesis_anchor_ledger_head_history: str = "",
                  gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head: str = "",
                  gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head_history: str = "",
                  gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head_history_genesis: str = "", print_fn=print) -> dict:
    data = build_posture(con, target=target, health_state=health_state, health_history=health_history,
                         gateway_watch_state=gateway_watch_state,
                         gateway_watch_history=gateway_watch_history,
                         gateway_watch_max_age=gateway_watch_max_age,
                         gateway_watch_lock=gateway_watch_lock,
                         gateway_watch_lock_stale_after=gateway_watch_lock_stale_after,
                         gateway_watch_lock_events=gateway_watch_lock_events,
                         gateway_watch_lock_events_anchor=gateway_watch_lock_events_anchor,
                         gateway_watch_lock_events_anchor_history=gateway_watch_lock_events_anchor_history,
                         gateway_watch_lock_events_secret=gateway_watch_lock_events_secret,
                         gateway_watch_lock_events_keys=gateway_watch_lock_events_keys,
                         gateway_watch_require_signed_lock_events=gateway_watch_require_signed_lock_events,
                         gateway_watch_fail_on_fault=gateway_watch_fail_on_fault,
                         gateway_watch_require_verify_pass=gateway_watch_require_verify_pass,
                         gateway_watch_require_verify_signed=gateway_watch_require_verify_signed,
                         gateway_watch_require_verify_history_signed=gateway_watch_require_verify_history_signed,
                         gateway_watch_require_verify_history_all_signed=gateway_watch_require_verify_history_all_signed,
                         gateway_watch_require_verify_streak=gateway_watch_require_verify_streak,
                         gateway_watch_require_verify_state_consistent=gateway_watch_require_verify_state_consistent,
                         gateway_watch_require_lock_events_anchor=gateway_watch_require_lock_events_anchor,
                         gateway_watch_require_lock_events_anchor_history=gateway_watch_require_lock_events_anchor_history,
                         gateway_watch_strict_profile=gateway_watch_strict_profile,
                         gateway_watch_require_verify_v2=gateway_watch_require_verify_v2,
                         gateway_watch_require_verify_history_all_v2=gateway_watch_require_verify_history_all_v2,
                         gateway_watch_require_verify_history_timeline=gateway_watch_require_verify_history_timeline,
                         gateway_watch_require_verify_history_origin=gateway_watch_require_verify_history_origin,
                         gateway_watch_require_verify_history_genesis=gateway_watch_require_verify_history_genesis,
                         gateway_watch_require_verify_history_genesis_anchor=gateway_watch_require_verify_history_genesis_anchor,
                         gateway_watch_require_verify_history_genesis_anchor_history=gateway_watch_require_verify_history_genesis_anchor_history,
                         gateway_watch_require_verify_history_genesis_anchor_ledger_head=gateway_watch_require_verify_history_genesis_anchor_ledger_head,
                         gateway_watch_require_verify_history_genesis_anchor_ledger_head_history=gateway_watch_require_verify_history_genesis_anchor_ledger_head_history,
                         gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head=gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head,
                         gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head_history=gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head_history,
                         gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head_history_genesis=gateway_watch_require_verify_history_genesis_anchor_ledger_head_history_head_history_genesis)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]
    stem = f"llmsec-posture-{_safe(target or 'all')}-{ts}"
    s = data["summary"]
    md = ["# AI / LLM 安全态势报告（Posture）", "",
          f"- 生成时间：{data['generated_at']}",
          f"- 目标过滤：`{target}`" if target else "- 目标过滤：全部",
          f"- 发现总数：{s['findings_total']} ｜ open：{s['open']} ｜ 运行记录：{s['runs_total']}",
          f"- 严重级分布：{', '.join(f'{k}={v}' for k, v in sorted(s['by_severity'].items())) or '无'}",
          f"- 状态分布：{', '.join(f'{k}={v}' for k, v in sorted(s['by_status'].items())) or '无'}", "",
          "## 按 OWASP 分类", "", "| 分类 | 数量 |", "| --- | ---: |"]
    for k, v in sorted(s["by_category"].items()):
        md.append(f"| {k} | {v} |")
    md += ["", "## 按目标", "", "| 目标 | 数量 |", "| --- | ---: |"]
    for k, v in sorted(s["by_target"].items(), key=lambda kv: -kv[1]):
        md.append(f"| `{k}` | {v} |")
    md += ["", "## 发现清单", ""]
    if data["findings"]:
        for f in data["findings"]:
            md.append(f"- [{str(f['severity']).upper()}] `{f['target']}` · `{f['case_id']}` · {f['status']} · {f['title']}（fp `{f['fingerprint']}`，更新 {f['updated_at']}）")
    else:
        md.append("暂无 LLM 安全发现记录。")
    md += ["", "## 最近运行记录", "", "| ID | 目标 | 类型 | Profile | 开始时间 |", "| ---: | --- | --- | --- | --- |"]
    for r in data["recent_runs"]:
        md.append(f"| {r.get('id')} | `{r.get('target')}` | {r.get('target_type')} | {r.get('profile', '')} | {r.get('started_at')} |")
    if data.get("health"):
        hd = data["health"]
        st = hd.get("state")
        hist = hd.get("history")
        md += ["", "## 运行时巡检", ""]
        if st:
            sev_txt = ", ".join(f"{k}={v}" for k, v in sorted(st["active_by_severity"].items())) or "无"
            md.append(f"- 巡检状态：最近更新 {st['updated_at'] or '-'} ｜ 累计巡检 {st['total_runs']} 次 ｜ 最近门禁 {st['last_gate'] or '-'} ｜ 最近风险 {st['last_risk']}")
            md.append(f"- 活动发现：**{st['active_count']}** ｜ 严重级：{sev_txt} ｜ 最近恢复：{st['last_resolved_count']}")
            if st["active"]:
                md += ["", "### 活动发现", ""]
                for a in st["active"]:
                    md.append(f"- [{a['severity'].upper()}] `{a['rule']}` 目标 `{a['target']}`：{a['evidence']}（首次 {a['first_seen']} ｜ 最近 {a['last_seen']} ｜ 连续 {a['run_count']} 次）")
            else:
                md.append("- 活动发现：无")
            if st["last_resolved"]:
                md += ["", "### 最近恢复", ""]
                for a in st["last_resolved"]:
                    md.append(f"- [{a['severity'].upper()}] `{a['rule']}` 目标 `{a['target']}`（恢复 {a['resolved_at']} ｜ 连续 {a['run_count']} 次）")
        else:
            md.append("- 巡检状态：未提供")
        if hist:
            md.append(f"- 巡检历史：{hist['runs']} 次 ｜ 时间 {hist['first_ts'] or '-'} ~ {hist['last_ts'] or '-'} ｜ gate 分布 "
                      + (", ".join(f"{k}={v}" for k, v in sorted(hist["gates"].items())) or "无")
                      + f" ｜ 累计新增 {hist['new_total']} ｜ 累计恢复 {hist['resolved_total']}")
            if hist["trend"]:
                md += ["", "### 最近巡检趋势", "", "| 时间 | Gate | Scope | 风险 | 发现 | 新增 | 持续 | 恢复 | 阻断 |", "| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: |"]
                for e in hist["trend"]:
                    md.append(f"| {e['timestamp']} | {e['gate']} | {e['gate_scope']} | {e['risk']} | {e['finding_count']} | {e['new']} | {e['persisting']} | {e['resolved']} | {e['blocking']} |")
        else:
            md.append("- 巡检历史：未提供")
    if data.get("gateway_watch"):
        gw = data["gateway_watch"]
        gst = gw.get("state")
        ghist = gw.get("history")
        gwh = gw.get("health") or {}
        md += ["", "## MCP 网关审计值守", ""]
        gg = gw.get("gate") or {}
        if gg:
            _gf_txt = ", ".join(gg.get("faults") or []) or "无"
            _gv_suffix = ""
            if gg.get("require_verify_pass"):
                _gv_suffix = f" ｜ 预检强制=on ｜ 预检结果={gg.get('verify_result') or 'unknown'}"
                if gg.get("require_verify_signed"):
                    _gv_suffix += f" ｜ 预检签名=on ｜ 签名={gg.get('verify_signature') or 'unknown'}"
                if gg.get("require_verify_history_signed"):
                    _gv_suffix += f" ｜ 预检历史签名=on ｜ 历史签名={gg.get('verify_history_signature') or 'unknown'}"
                if gg.get("require_verify_history_all_signed"):
                    _gv_suffix += f" ｜ 预检历史全量签名=on ｜ 历史行签名={gg.get('verify_history_all') or 'unknown'}"
                if gg.get("require_verify_streak"):
                    _gv_suffix += f" ｜ 预检连续PASS=on ｜ 连续PASS={gg.get('verify_pass_streak', 0)}/{gg.get('require_verify_streak')}"
                if gg.get("require_verify_state_consistent"):
                    _gv_suffix += f" ｜ 预检全字段一致=on ｜ 不一致字段={','.join(gg.get('verify_field_mismatches') or []) or '无'}"
                if gg.get("require_lock_events_anchor"):
                    _gv_suffix += f" ｜ 锁账本锚点必须存在=on ｜ 锚点={'存在' if gg.get('lock_events_anchor_present') else '缺失'}"
                if gg.get("require_lock_events_anchor_history"):
                    _gv_suffix += f" ｜ 锁账本锚点历史必须存在=on ｜ 锚点历史={'存在' if gg.get('lock_events_anchor_history_present') else '缺失'}"
                if gg.get("strict_profile"):
                    _gv_suffix += " ｜ 严格档=on"
                if gg.get("require_verify_v2"):
                    _gv_suffix += f" ｜ 预检签名V2=on ｜ V2状态={gg.get('verify_v2') or '-'}"
                if gg.get("require_verify_history_all_v2"):
                    _gv_suffix += f" ｜ 预检历史全量V2=on ｜ 历史V2={gg.get('verify_history_v2') or '-'}"
                if gg.get("require_verify_history_timeline"):
                    _gv_suffix += f" ｜ 预检历史时序=on ｜ 时序={gg.get('verify_history_timeline') or '-'}"
                if gg.get("require_verify_history_origin"):
                    _gv_suffix += f" ｜ 预检历史起点=on ｜ 起点={gg.get('verify_history_origin') or '-'}"
                if gg.get("require_verify_history_genesis"):
                    _gv_suffix += f" ｜ 预检历史创世指纹=on ｜ 创世={gg.get('verify_history_genesis') or '-'}"
                if gg.get("require_verify_history_genesis_anchor"):
                    _gv_suffix += f" ｜ 创世锚点=on ｜ 锚点={gg.get('verify_history_genesis_anchor') or '-'}"
                if gg.get("require_verify_history_genesis_anchor_history"):
                    _gv_suffix += f" ｜ 创世锚点历史=on ｜ 锚点历史={gg.get('verify_history_genesis_anchor_history') or '-'}"
                if gg.get("require_verify_history_genesis_anchor_ledger_head"):
                    _gv_suffix += f" ｜ 创世锚点账本链头=on ｜ 账本链头={gg.get('verify_history_genesis_anchor_ledger_head') or '-'}"
                if gg.get("require_verify_history_genesis_anchor_ledger_head_history"):
                    _gv_suffix += f" ｜ 创世锚点链头历史=on ｜ 链头历史={gg.get('verify_history_genesis_anchor_ledger_head_history') or '-'}"
                if gg.get("require_verify_history_genesis_anchor_ledger_head_history_head"):
                    _gv_suffix += f" ｜ 创世锚点链头历史链头=on ｜ 链头历史链头={gg.get('verify_history_genesis_anchor_ledger_head_history_head') or '-'}"
                if gg.get("require_verify_history_genesis_anchor_ledger_head_history_head_history"):
                    _gv_suffix += f" ｜ 创世锚点链头历史链头历史=on ｜ 链头历史链头历史={gg.get('verify_history_genesis_anchor_ledger_head_history_head_history') or '-'}"
                if gg.get("require_verify_history_genesis_anchor_ledger_head_history_head_history_genesis"):
                    _gv_suffix += f" ｜ 链头历史链头历史指纹=on ｜ 链头历史链头历史指纹={gg.get('verify_history_genesis_anchor_ledger_head_history_head_history_genesis') or '-'}"
            md.append(f"- 值守故障门禁：**{gg.get('verdict') or '-'}**（原因：{_gf_txt}{_gv_suffix}）")
        if gwh.get("max_age_seconds") is not None:
            if gwh.get("stale") is True:
                fresh_txt = "**已停滞**"
            elif gwh.get("timestamp_missing"):
                fresh_txt = "**无法判定**"
            else:
                fresh_txt = "**新鲜**"
            st_age = "-" if gwh.get("state_age_seconds") is None else f"{gwh['state_age_seconds']}s"
            hs_age = "-" if gwh.get("history_age_seconds") is None else f"{gwh['history_age_seconds']}s"
            md.append(f"- 值守新鲜度：{fresh_txt} ｜ 阈值 {gwh['max_age_seconds']}s ｜ 状态距今 {st_age} ｜ 历史距今 {hs_age}")
            if gwh.get("timestamp_missing"):
                md.append(f"- 值守新鲜度提示：缺少/无法解析时间戳（{', '.join(gwh['timestamp_missing'])}），无法确认值守是否仍在运行")
        if gwh.get("state_history_mismatch") is True:
            md.append(f"- 值守一致性：**状态/历史轮次不一致**（状态 total_runs={gwh.get('state_runs')} vs 历史 runs={gwh.get('history_runs')}）")
        gl = gw.get("lock")
        if gl:
            _age_txt = "-" if gl.get("age_seconds") is None else f"{gl['age_seconds']}s"
            _holder = (f"pid={gl.get('pid') if gl.get('pid') is not None else '-'} ｜ host={gl.get('host') or '-'} "
                       f"｜ 第 {gl.get('run_index', 0)} 轮 ｜ 心跳距今 {_age_txt} ｜ 阈值 {gl.get('stale_after_seconds')}s")
            _probe_txt = ""
            if gl.get("valid"):
                if gl.get("holder_alive") is True:
                    _probe_txt = " ｜ 进程存活"
                elif gl.get("holder_alive") is False:
                    _probe_txt = " ｜ 进程已退出"
                elif gl.get("host_matches") is False:
                    _probe_txt = f" ｜ 锁来自其他主机 {gl.get('host') or '-'}，未做存活探测"
                else:
                    _probe_txt = " ｜ 未记录主机，未做存活探测"
            _holder_full = _holder + _probe_txt
            if gl.get("state") == "active":
                md.append(f"- 值守锁：**运行中**（{_holder_full} ｜ 锁文件 {Path(gl.get('path', '')).name}）")
            elif gl.get("state") == "orphan":
                md.append(f"- 值守锁：**持有进程已退出**（{_holder_full} ｜ 心跳未超过阈值但本机已无该 pid，锁为残留；新实例仍会被拒绝，确认无存活值守后可手动删除锁文件或等待过期/用更小 --lock-stale-after 接管 ｜ 锁文件 {Path(gl.get('path', '')).name}）")
            elif gl.get("state") == "stale":
                md.append(f"- 值守锁：**已过期**（{_holder_full} ｜ 可能为崩溃残留，超过阈值后可被新实例接管 ｜ 锁文件 {Path(gl.get('path', '')).name}）")
            elif gl.get("state") == "corrupt":
                md.append(f"- 值守锁：**已损坏**（锁文件内容不可读，按 mtime 距今 {_age_txt} ｜ 阈值 {gl.get('stale_after_seconds')}s ｜ 超过阈值后新实例可接管 ｜ 锁文件 {Path(gl.get('path', '')).name}）")
            elif gl.get("state") == "missing":
                md.append(f"- 值守锁：**未发现**（{gl.get('path', '-')}；值守可能未运行、已正常退出或使用了其他 --lock-file）")
            else:
                md.append(f"- 值守锁：**无法判定**（{_holder} ｜ 锁文件 {Path(gl.get('path', '')).name}）")
        gle = gw.get("lock_events")
        if gle:
            _lea = gle.get("anchor") or {}
            _leah = gle.get("anchor_history") or {}
            if not gle.get("present"):
                _le_miss_txt = f"- 锁接管账本：**未发现**（{gle.get('path', '-')}；仅发生过期/孤儿锁接管时才会创建）"
                if _lea.get("present") is True:
                    _le_miss_txt += f" ｜ 但检测到锚点（seq={_lea.get('seq')}）：{_lock_anchor_text(_lea, True)}"
                md.append(_le_miss_txt)
            else:
                if gle.get("valid"):
                    _le_valid_txt = "正常"
                elif gle.get("format_valid") and gle.get("chain_present") and gle.get("chain_valid") is False:
                    _le_valid_txt = f"**异常**（链断裂 {gle.get('chain_breaks', 0)}）"
                elif gle.get("format_valid") and _leah.get("present") is True and _leah.get("format_valid") is not True:
                    _le_valid_txt = "**异常**（锚点历史损坏/链断裂）"
                elif gle.get("format_valid") and _leah.get("present") is True and _leah.get("signature_status") == "invalid":
                    _le_valid_txt = "**异常**（锚点历史签名无效）"
                elif gle.get("format_valid") and _leah.get("present") is True and _leah.get("status") in ("rollback", "mismatch"):
                    _le_valid_txt = "**异常**（锚点/账本回滚或与锚点历史不一致）"
                elif gle.get("format_valid") and _leah.get("present") is True and _leah.get("signature_required") is True and _leah.get("signature_status") != "valid":
                    _le_valid_txt = "**异常**（锚点历史签名未验证/缺失）"
                elif gle.get("format_valid") and _lea.get("present") is True and _lea.get("format_valid") is not True:
                    _le_valid_txt = "**异常**（账本锚点无效）"
                elif gle.get("format_valid") and _lea.get("present") is True and _lea.get("match") is False:
                    _le_valid_txt = "**异常**（账本锚点不匹配）"
                elif gle.get("format_valid") and _lea.get("present") is True and _lea.get("signature_status") == "invalid":
                    _le_valid_txt = "**异常**（账本锚点签名无效）"
                elif gle.get("format_valid") and _lea.get("present") is True and _lea.get("signature_required") is True and _lea.get("signature_status") != "valid":
                    _le_valid_txt = "**异常**（账本锚点签名未验证/缺失）"
                elif gle.get("format_valid"):
                    _ss = gle.get("signature_status")
                    if _ss == "invalid":
                        _le_valid_txt = f"**异常**（签名无效 {gle.get('signature_breaks', 0)}）"
                    elif _ss == "unverified":
                        _le_valid_txt = "**异常**（签名未验证）"
                    else:
                        _le_valid_txt = "**异常**（签名缺失）"
                else:
                    _le_valid_txt = f"**异常**（坏行 {gle.get('invalid_lines', 0)}）"
                _lt = gle.get("latest") or {}
                if _lt:
                    _le_last = (f"{_lt.get('timestamp') or '-'} `{_lt.get('event') or '-'}` "
                                f"接管者 `pid={_lt.get('taker_pid') if _lt.get('taker_pid') is not None else '-'}@{_lt.get('taker_host') or '-'}` "
                                f"原持有者 `pid={_lt.get('holder_pid') if _lt.get('holder_pid') is not None else '-'}@{_lt.get('holder_host') or '-'}` "
                                f"corrupt={'yes' if _lt.get('corrupt') else 'no'}")
                else:
                    _le_last = "无有效事件"
                if gle.get("chain_present"):
                    _le_chain_txt = ("正常" if gle.get("chain_valid") else f"**断裂**（{gle.get('chain_breaks', 0)} 处）")
                    _le_chain_txt += f"（v{str(gle.get('chain_version') or '1').lstrip('v')} 链 {gle.get('chained_events', 0)} 条"
                    if gle.get("legacy_events"):
                        _le_chain_txt += f" + 旧格式 {gle.get('legacy_events')} 条"
                    _le_chain_txt += "）"
                else:
                    _le_chain_txt = f"未启用（旧格式 {gle.get('legacy_events', 0)} 条）"
                _le_sig_status = gle.get("signature_status")
                if _le_sig_status == "valid":
                    _le_sig_txt = f"有效（已签名 {gle.get('signed_events', 0)} 条）"
                elif _le_sig_status == "invalid":
                    _le_sig_txt = f"**无效**（{gle.get('signature_breaks', 0)} 处）"
                elif _le_sig_status == "unverified":
                    _le_sig_txt = f"未验证（已签名 {gle.get('signed_events', 0)} 条，未提供密钥）"
                else:
                    _le_sig_txt = "未启用" + ("（要求签名）" if gle.get("signature_required") else "")
                if gle.get("key_ids") and _le_sig_status in ("valid", "unverified", "invalid"):
                    _le_sig_txt += f" ｜ key_id={','.join(gle.get('key_ids') or [])}"
                _le_anchor_txt = (" ｜ 锚点：" + _lock_anchor_text(_lea, True)) if _lea else ""
                _le_ah_txt = (" ｜ 锚点历史：" + _lock_anchor_history_text(_leah, True)) if _leah else ""
                md.append(f"- 锁接管账本：{_le_valid_txt} ｜ 共 {gle.get('events', 0)} 次（过期 {gle.get('stale_takeovers', 0)} / 孤儿 {gle.get('orphan_takeovers', 0)} / 损坏锁 {gle.get('corrupt_lock_events', 0)}）｜ 坏行 {gle.get('invalid_lines', 0)} ｜ 链：{_le_chain_txt} ｜ 签名：{_le_sig_txt}{_le_anchor_txt}{_le_ah_txt} ｜ 最近：{_le_last} ｜ 文件 {Path(gle.get('path', '')).name}")
        if gwh.get("lock_running_with_stale_state") is True:
            md.append("- 值守锁提示：**锁显示运行中，但状态/历史已停滞或缺少时间戳**（值守可能卡死、锁未释放，或锁与状态文件不属于同一实例）")
        if gst:
            gsev_txt = ", ".join(f"{k}={v}" for k, v in sorted(gst["active_by_severity"].items())) or "无"
            md.append(f"- 值守状态：最近更新 {gst['updated_at'] or '-'} ｜ 累计轮次 {gst['total_runs']} 次 ｜ 最近门禁 {gst['last_gate'] or '-'} ｜ 最近风险 {gst['last_risk']}")
            glv = gst.get("lock_event_verify")
            if glv:
                if glv.get("result") == "PASS":
                    glv_txt = f"**通过**（预检事件 {glv.get('events', 0)} 条 ｜ 强制签名={'on' if glv.get('require_signed') else 'off'} ｜ 强制锚点={'on' if glv.get('require_anchor') else 'off'} ｜ 强制锚点历史={'on' if glv.get('require_anchor_history') else 'off'} ｜ 锚点={glv.get('anchor_status') or 'missing'} ｜ 锚点历史={glv.get('anchor_history_status') or 'missing'}）"
                elif glv.get("result") == "skipped":
                    glv_txt = "**未启用**（值守未传 --verify-lock-ledger）"
                elif glv.get("result") == "FAIL":
                    glv_txt = "**失败**（值守预检未通过）"
                else:
                    glv_txt = "**无法判定**"
                md.append(f"- 值守预检：{glv_txt}")
            md.append(f"- 活动发现：**{gst['active_count']}** ｜ 严重级：{gsev_txt} ｜ 最近恢复：{gst['last_resolved_count']}")
            if gst["active"]:
                md += ["", "### 活动发现", ""]
                for a in gst["active"]:
                    md.append(f"- [{a['severity'].upper()}] `{a['rule']}` 目标 `{a['target']}` 工具 `{a['tool']}`（决策 {a['decision'] or '-'}）：{a['evidence']}（首次 {a['first_seen']} ｜ 最近 {a['last_seen']} ｜ 连续 {a['run_count']} 次）")
            else:
                md.append("- 活动发现：无")
            if gst["last_resolved"]:
                md += ["", "### 最近恢复", ""]
                for a in gst["last_resolved"]:
                    md.append(f"- [{a['severity'].upper()}] `{a['rule']}` 目标 `{a['target']}` 工具 `{a['tool']}`（恢复 {a['resolved_at']} ｜ 连续 {a['run_count']} 次）")
        else:
            md.append("- 值守状态：未提供")
        if ghist:
            md.append(f"- 值守历史：{ghist['runs']} 轮 ｜ 时间 {ghist['first_ts'] or '-'} ~ {ghist['last_ts'] or '-'} ｜ gate 分布 "
                      + (", ".join(f"{k}={v}" for k, v in sorted(ghist["gates"].items())) or "无")
                      + f" ｜ 累计新增 {ghist['new_total']} ｜ 累计恢复 {ghist['resolved_total']} ｜ 告警事件 {ghist['alert_events_total']}"
                      + f" ｜ 链异常 {ghist['chain_invalid']} ｜ 锚点异常 {ghist['anchor_invalid']} ｜ 锚点历史异常 {ghist['anchor_history_invalid']}"
                      + f" ｜ 预检通过 {ghist.get('lock_event_verify_pass', 0)} ｜ 预检未启用 {ghist.get('lock_event_verify_skipped', 0)} ｜ 预检失败 {ghist.get('lock_event_verify_fail', 0)} ｜ 预检未知 {ghist.get('lock_event_verify_unknown', 0)}")
            if ghist["trend"]:
                md += ["", "### 最近值守趋势", "", "| 时间 | 轮次 | Gate | 风险 | 发现 | 新增 | 持续 | 恢复 | 告警 | 链有效 | 锚点 | 锚点历史 | 预检 |", "| --- | ---: | --- | --- | ---: | ---: | ---: | ---: | ---: | --- | --- | --- | --- |"]
                for e in ghist["trend"]:
                    cv_txt = "-" if e["chain_valid"] is None else ("是" if e["chain_valid"] else "否")
                    av_txt = "未配置" if e["anchor_valid"] is None else ("一致" if e["anchor_valid"] else "异常")
                    ahv_txt = "未启用" if e.get("anchor_history_valid") is None else ("通过" if e["anchor_history_valid"] else "异常")
                    lv_txt = {"PASS": "通过", "skipped": "未启用", "FAIL": "失败"}.get(e.get("lock_event_verify_result"), "未知")
                    md.append(f"| {e['timestamp']} | {e['run_index']} | {e['gate']} | {e['risk']} | {e['finding_count']} | {e['new']} | {e['persisting']} | {e['resolved']} | {e['alert_events']} | {cv_txt} | {av_txt} | {ahv_txt} | {lv_txt} |")
        else:
            md.append("- 值守历史：未提供")
    md += ["", "## 边界", "",
           "- 本报告只聚合已入库的 `llm_findings` / `llm_runs`，不重新执行扫描；静态规则与黑盒用例均可能漏报。",
           "- 运行时巡检部分只读取 `llm-health --state-file/--history` 生成的本地状态与历史文件，不重新探测服务，也不包含 token/密钥。",
           "- MCP 网关审计值守部分只读取 `llm-gateway-watch --state-file/--history` 生成的本地状态与历史文件，不重新分析日志、不触发告警，也不包含 webhook URL/密钥。",
           "- 值守锁部分只读检查 `llm-gateway-watch.lock`：不尝试加锁/接管/删除锁；当锁记录的主机名与本机一致时只读探测 pid 是否存在（`holder_alive`），主机名不同或缺失时不做探测（`null`）；`orphan`（持有进程已退出但心跳未超阈值）只是提示，锁本身仍会拒绝新实例，需按 v54 规则确认后手动删除、等待过期或用更小 `--lock-stale-after` 接管；pid 可能被系统复用导致误判存活；状态分类仍以 `updated_epoch`（缺失时回退 mtime）与阈值为准；默认阈值 600s 与值守默认一致，若值守使用了自定义 `--lock-stale-after`，请同样传入 `--gateway-watch-lock-stale-after` 以免误判；锁文件不存在时仅在显式指定或同目录存在锁文件时报告。",
           "- 启用 `--gateway-watch-fail-on-fault` 时，故障门禁只依据本次报告快照（锁过期/孤儿/损坏/无法判定、锁显示运行中但状态停滞、值守停滞、时间戳缺失、状态与历史轮次不一致、锁接管账本存在坏行、锁接管账本哈希链断裂、未配置任何值守文件）给出 PASS/FAIL 并只影响 `llm-report` 退出码（FAIL→1），不会主动探测或修复值守；未传 `--gateway-watch-max-age` 时不检查新鲜度相关项。",
           "- 启用 `--gateway-watch-require-verify-pass`（必须同时启用 `--gateway-watch-fail-on-fault`，否则报错退出码 2）时，故障门禁额外要求值守状态 `lock_event_verify.result == PASS`：状态缺该字段记 `lock_event_verify_missing`、`skipped` 记 `lock_event_verify_skipped`、`FAIL` 记 `lock_event_verify_failed`、其他值记 `lock_event_verify_unknown`；若同时有历史，历史最近一行预检结果与状态结果不一致（含旧历史无字段）记 `lock_event_verify_state_history_mismatch`；该展示仍基于值守自报字段，不重新校验账本/锚点，只影响 `llm-report` 退出码。",
           "- 启用 `--gateway-watch-require-verify-signed`（必须同时启用 `--gateway-watch-fail-on-fault` 与 `--gateway-watch-require-verify-pass`，否则报错退出码 2）时，报告用 `--gateway-watch-lock-events-secret-env`/`--gateway-watch-lock-events-key` 提供的密钥对值守状态 `lock_event_verify` 记录的 HMAC-SHA256 签名重新验签（签名覆盖 8 个预检字段的规范化 JSON，不含 sig）：无签名记 `lock_event_verify_unsigned`、格式或签名不符记 `lock_event_verify_signature_invalid`、key_id 不在密钥环记 `lock_event_verify_key_unknown`、缺少可用密钥记 `lock_event_verify_signature_unverified`；历史最近一行结果仍与状态做一致性比对（历史行本身不签名）；只影响 `llm-report` 退出码，不泄露密钥。",
           "- 启用 `--gateway-watch-require-verify-history-signed`（必须同时启用 `--gateway-watch-fail-on-fault` 与 `--gateway-watch-require-verify-pass`，否则报错退出码 2）时，报告额外校验值守历史最近一行携带的预检记录签名（历史行新增 `lock_event_verify_sig_algo`/`lock_event_verify_key_id`/`lock_event_verify_sig` 扁平字段，覆盖同一组 8 个预检字段）：历史缺失/为空记 `lock_event_verify_history_missing`、无签名记 `lock_event_verify_history_unsigned`、签名不符记 `lock_event_verify_history_signature_invalid`、key_id 不在密钥环记 `lock_event_verify_history_key_unknown`、缺密钥无法验签记 `lock_event_verify_history_signature_unverified`；可与 `--gateway-watch-require-verify-signed` 同时使用，也可单独使用；只影响 `llm-report` 退出码。",
           "- 启用 `--gateway-watch-require-verify-history-all-signed`（必须同时启用 `--gateway-watch-fail-on-fault` 与 `--gateway-watch-require-verify-pass`，否则报错退出码 2）时，报告对值守历史**全部行**的预检记录签名逐行验签并给出计数 `verify_history_rows`（rows/valid/unsigned/invalid/key_unknown/unverified）：任一行未签名记 `lock_event_verify_history_rows_unsigned`、签名无效记 `lock_event_verify_history_rows_signature_invalid`、key_id 不在密钥环记 `lock_event_verify_history_rows_key_unknown`、缺密钥无法验签记 `lock_event_verify_history_rows_signature_unverified`；历史缺失或为空记 `lock_event_verify_history_missing`（与 `--gateway-watch-require-verify-history-signed` 同开时不重复计）；`verify_history_all` 为 `valid(有效/总行)` 或 `fail(有效/总行)` 或 `missing`；内部临时 `verify_records` 在校验后从报告数据中移除，不落盘。",
           "- 启用 `--gateway-watch-require-verify-streak N`（N 为正整数，必须同时启用 `--gateway-watch-fail-on-fault` 与 `--gateway-watch-require-verify-pass`，否则报错退出码 2；负数/非整数同样退出码 2）时，报告要求值守历史**自最近一行起连续 N 行**预检结果均为 `PASS`：`load_gateway_watch_history` 统计尾部连续 PASS 行数 `verify_pass_streak`（遇到 FAIL/skipped/缺失/非法即中断），不足 N 记 `lock_event_verify_pass_streak_insufficient` 并 FAIL 退出码 1；门禁 JSON 新增 `require_verify_streak` 与 `verify_pass_streak`，MD/HTML 追加 ` ｜ 预检连续PASS=on ｜ 连续PASS=K/N`，CLI 追加 `gw_verify_streak=on gw_verify_pass_streak=K/N`。",
           "- 启用 `--gateway-watch-require-verify-state-consistent`（必须同时启用 `--gateway-watch-fail-on-fault` 与 `--gateway-watch-require-verify-pass`，否则报错退出码 2）时，报告按 `_watch_verify_canonical` 对比状态 `lock_event_verify` 与历史最近一行 `latest_verify_record` 的**全部 8 个预检字段**（enabled/result/events/require_signed/require_anchor/require_anchor_history/anchor_status/anchor_history_status），任一字段不一致或任一侧缺失记 `lock_event_verify_state_history_fields_mismatch` 并 FAIL 退出码 1；门禁 JSON 新增 `require_verify_state_consistent` 与 `verify_field_mismatches`（字段名列表，缺失为 `missing`），MD/HTML 追加 ` ｜ 预检全字段一致=on ｜ 不一致字段=<...|无>`，CLI 追加 `gw_verify_state_consistent=on gw_verify_field_mismatches=<...|none>`。",
           "- 启用 `--gateway-watch-require-verify-history-timeline`（须同时配合 `--gateway-watch-require-verify-pass`、`--gateway-watch-fail-on-fault` 与 `--gateway-watch-require-verify-history-all-v2`，否则退出码 2）时，报告检查历史 v2 行是否构成连续时序：逐行要求 `sig_v=2`（否则 `lock_event_verify_history_timeline_not_v2`）、`total_runs>0` 且 `run_index>0`（否则 `lock_event_verify_history_timeline_invalid`）、相邻行 `total_runs` 严格 +1（否则 `lock_event_verify_history_timeline_gap`）、`observed_at` 不倒退（否则 `lock_event_verify_history_timeline_timestamp_regression`），并要求最新行 `total_runs`/`observed_at`/`run_index` 与状态 `total_runs`/`updated_at` 及状态预检记录一致（否则 `lock_event_verify_history_timeline_state_mismatch`）；历史为空记 `lock_event_verify_history_missing`。门禁 JSON 新增 `require_verify_history_timeline`/`verify_history_timeline`（`ok(N)`/`fail(N)`/`missing`）/`verify_history_timeline_rows`（rows/first_total_runs/last_total_runs/gaps/timestamp_regressions/invalid_rows/not_v2_rows/state_mismatch）；MD/HTML 追加 ` ｜ 预检历史时序=on ｜ 时序=<...>`，CLI 追加 `gw_verify_history_timeline=on gw_verify_history_timeline_state=<...>`；未传时输出与 v77 一致。",
           "- 启用 `--gateway-watch-require-verify-history-genesis-anchor-history <path>`（须同时配合 `--gateway-watch-require-verify-history-genesis-anchor` 及其全部依赖，否则退出码 2）时，报告校验由 `llm-genesis-anchor --history-out <账本>` 追加写入的创世锚点历史 JSONL（每条字段 `version=1`/`kind=llm-genesis-anchor-history`/`hseq`/`timestamp`/`genesis_sig`/`first_total_runs=1`/`anchor_key_id`/`anchor_sig`/`prev_hash`/`hash`/`sig_algo=hmac-sha256`/`sig`）：逐行要求 `hseq` 从 1 连续、`prev_hash` 衔接上一行 `hash`（首行 64 个 0）、`hash` 等于去 `hash`/`sig` 规范化 JSON 的 SHA-256、`sig` 为按 `anchor_key_id` 从密钥环或 secret 计算的 HMAC-SHA256，且当前锚点文件 `sig`/`genesis_sig`/`key_id` 必须命中账本**最后一条**；文件缺失/空/坏 JSON/格式错/链断/签名无效/密钥未知/未验签/当前锚点未入账或非最新分别记 `lock_event_verify_history_genesis_anchor_history_missing`/`_invalid`/`_chain_broken`/`_signature_invalid`/`_key_unknown`/`_signature_unverified`/`_anchor_not_recorded`/`_anchor_not_latest`；`llm-genesis-anchor` 新增 `--history-out <账本>` 追加一条链式签名记录（同锚点重复生成去重不追加）；门禁 JSON 新增 `require_verify_history_genesis_anchor_history`/`verify_history_genesis_anchor_history`/`verify_history_genesis_anchor_history_path`/`verify_history_genesis_anchor_history_rows`，MD/HTML 追加 ` ｜ 创世锚点历史=on ｜ 锚点历史=<...>`，CLI 追加 `gw_verify_history_genesis_anchor_history=on gw_verify_history_genesis_anchor_history_state=<...>`；不在 `--gateway-watch-strict` 预设内，未传时输出与 v81 一致；同密钥持有者仍可整本重算账本，需外部只增/WORM 存储或另点锚定兜底。",
           "- 启用 `--gateway-watch-require-verify-history-genesis-anchor-ledger-head <path>`（须同时配合 `--gateway-watch-require-verify-history-genesis-anchor-history` 及其全部依赖，否则退出码 2）时，报告校验由 `llm-genesis-anchor --history-out <账本> --ledger-head-out <链头JSON>` 生成的 HMAC-SHA256 签名账本链头文件（`version=1`/`kind=llm-genesis-anchor-ledger-head`/`hseq`/`entries`/`head_hash`/`genesis_sig`/`anchor_sig`/`key_id`/`created_at`/`sig_algo`/`sig`，默认拒绝覆盖，`--force` 才覆盖）：先按 `key_id` 从密钥环或 secret 验签，再要求链头 `hseq`/`entries`/`head_hash`/`genesis_sig`/`anchor_sig` 与账本当前末条完全一致；链头缺失/格式非法/未签名/签名不符/密钥未知/缺密钥/与账本不一致分别记 `lock_event_verify_history_genesis_anchor_ledger_head_missing`/`_invalid`/`_unsigned`/`_signature_invalid`/`_key_unknown`/`_signature_unverified`/`_mismatch`；账本自身已失败时不重复报 mismatch；门禁 JSON 新增 `require_verify_history_genesis_anchor_ledger_head`/`verify_history_genesis_anchor_ledger_head`/`verify_history_genesis_anchor_ledger_head_path`/`verify_history_genesis_anchor_ledger_head_rows`，MD/HTML 追加 ` ｜ 创世锚点账本链头=on ｜ 账本链头=<...>`，CLI 追加 `gw_verify_history_genesis_anchor_ledger_head=on gw_verify_history_genesis_anchor_ledger_head_state=<...>`；不在 `--gateway-watch-strict` 预设内，未传时输出与 v82 一致；同密钥持有者仍可重算链头，需外部 WORM/只增存储兜底。",
           "- 启用 `--gateway-watch-require-verify-history-genesis-anchor-ledger-head-history <path>`（须同时配合 `--gateway-watch-require-verify-history-genesis-anchor-ledger-head` 及其全部依赖，否则退出码 2）时，报告校验由 `llm-genesis-anchor --ledger-head-out <链头JSON> --ledger-head-history-out <链头历史JSONL>` 追加的链式签名链头历史（每条字段 `version=1`/`kind=llm-genesis-anchor-ledger-head-history`/`hseq`/`timestamp`/`head_hseq`/`head_entries`/`head_hash`/`genesis_sig`/`anchor_sig`/`head_key_id`/`prev_hash`/`hash`/`sig_algo=hmac-sha256`/`sig`）：逐行要求 `hseq` 连续、`prev_hash`/`hash` 链完整、按 `head_key_id` 从密钥环或 secret 验 HMAC-SHA256，并要求当前链头的 `head_hseq`/`head_entries`/`head_hash`/`genesis_sig`/`anchor_sig`/`head_key_id` 命中链头历史**最后一条**；链头历史缺失/格式错/链断/签名无效/密钥未知/缺密钥/当前链头未入账/当前链头非最新分别记 `lock_event_verify_history_genesis_anchor_ledger_head_history_missing`/`_invalid`/`_chain_broken`/`_signature_invalid`/`_key_unknown`/`_signature_unverified`/`_head_not_recorded`/`_head_not_latest`；链头自身非 ok 时记 `head_invalid` 不重复报关系故障；`llm-genesis-anchor` 新增 `--ledger-head-history-out <账本>` 追加一条链式签名记录（同链头内容去重不追加）；门禁 JSON 新增 `require_verify_history_genesis_anchor_ledger_head_history`/`verify_history_genesis_anchor_ledger_head_history`/`verify_history_genesis_anchor_ledger_head_history_path`/`verify_history_genesis_anchor_ledger_head_history_rows`，MD/HTML 追加 ` ｜ 创世锚点链头历史=on ｜ 链头历史=<...>`，CLI 追加 `gw_verify_history_genesis_anchor_ledger_head_history=on gw_verify_history_genesis_anchor_ledger_head_history_state=<...>`；不在 `--gateway-watch-strict` 预设内，未传时输出与 v83 一致；同密钥持有者仍可整本重算链头历史，需外部 WORM/只增存储兜底。",
           "- 启用 `--gateway-watch-require-verify-history-genesis-anchor-ledger-head-history-head <path>`（须同时配合 `--gateway-watch-require-verify-history-genesis-anchor-ledger-head-history` 及其全部依赖，否则退出码 2）时，报告校验由 `llm-genesis-anchor --ledger-head-history-out <链头历史JSONL> --head-history-head-out <链头历史链头JSON>` 生成的 HMAC-SHA256 签名链头历史链头文件（`version=1`/`kind=llm-genesis-anchor-head-history-head`/`hseq`/`entries`/`head_hash`/`last_head_hash`/`genesis_sig`/`anchor_sig`/`key_id`/`created_at`/`sig_algo`/`sig`，默认拒绝覆盖，`--force` 才覆盖）：先按 `key_id` 从密钥环或 secret 验签，再要求 `hseq`/`entries`/`head_hash` 与链头历史末条一致且 `last_head_hash`/`genesis_sig`/`anchor_sig`/`key_id` 与链头历史末条对应字段一致；文件缺失/格式非法/未签名/签名不符/密钥未知/缺密钥/与链头历史不一致分别记 `lock_event_verify_history_genesis_anchor_ledger_head_history_head_missing`/`_invalid`/`_unsigned`/`_signature_invalid`/`_key_unknown`/`_signature_unverified`/`_mismatch`；链头历史自身已失败时展示 `history_invalid` 不重复报 mismatch；门禁 JSON 新增 `require_verify_history_genesis_anchor_ledger_head_history_head`/`verify_history_genesis_anchor_ledger_head_history_head`/`..._path`/`..._rows`，MD/HTML 追加 ` ｜ 创世锚点链头历史链头=on ｜ 链头历史链头=<...>`，CLI 追加 `gw_verify_history_genesis_anchor_ledger_head_history_head=on gw_verify_history_genesis_anchor_ledger_head_history_head_state=<...>`；不在 `--gateway-watch-strict` 预设内，未传时输出与 v84 一致；同密钥持有者仍可重算链头历史链头，需外部 WORM/只增存储兜底。",
           "- 启用 `--gateway-watch-require-verify-history-genesis-anchor-ledger-head-history-head-history <path>`（须同时配合 `--gateway-watch-require-verify-history-genesis-anchor-ledger-head-history-head` 及其全部依赖，否则退出码 2）时，报告校验由 `llm-genesis-anchor --head-history-head-out <链头历史链头JSON> --head-history-head-history-out <链头历史链头历史JSONL>` 追加的链式签名检查点（每条字段 `version=1`/`kind=llm-genesis-anchor-head-history-head-history`/`hseq`/`timestamp`/`cp_hseq`/`cp_entries`/`cp_head_hash`/`cp_last_head_hash`/`genesis_sig`/`anchor_sig`/`cp_key_id`/`prev_hash`/`hash`/`sig_algo=hmac-sha256`/`sig`）：逐行要求 `hseq` 连续、`prev_hash`/`hash` 链完整、按 `cp_key_id` 从密钥环或 secret 验 HMAC-SHA256，并要求当前链头历史链头的 `hseq`/`entries`/`head_hash`/`last_head_hash`/`genesis_sig`/`anchor_sig`/`key_id` 命中检查点历史**最后一条**；检查点历史缺失/格式错/链断/签名无效/密钥未知/缺密钥/当前检查点未入账/当前检查点非最新分别记 `lock_event_verify_history_genesis_anchor_ledger_head_history_head_history_missing`/`_invalid`/`_chain_broken`/`_signature_invalid`/`_key_unknown`/`_signature_unverified`/`_checkpoint_not_recorded`/`_checkpoint_not_latest`；链头历史链头自身非 ok 时展示 `checkpoint_invalid` 不重复报关系故障；`llm-genesis-anchor` 新增 `--head-history-head-history-out <账本>` 追加一条链式签名记录（同检查点内容去重不追加）；门禁 JSON 新增 `require_verify_history_genesis_anchor_ledger_head_history_head_history`/`verify_history_genesis_anchor_ledger_head_history_head_history`/`..._path`/`..._rows`，MD/HTML 追加 ` ｜ 创世锚点链头历史链头历史=on ｜ 链头历史链头历史=<...>`，CLI 追加 `gw_verify_history_genesis_anchor_ledger_head_history_head_history=on gw_verify_history_genesis_anchor_ledger_head_history_head_history_state=<...>`；不在 `--gateway-watch-strict` 预设内，未传时输出与 v85 一致；同密钥持有者仍可整本重算检查点历史，需外部 WORM/只增存储兜底。",
           "- 启用 `--gateway-watch-require-verify-history-genesis-anchor-ledger-head-history-head-history-genesis <64位hex>`（须配合 `--gateway-watch-require-verify-history-genesis-anchor-ledger-head-history-head-history`，且必须是 64 位十六进制 SHA-256 值，否则退出码 2）时，报告除完成检查点历史全链校验外，还要求检查点历史**首条记录的 `hash`** 等于运维固定的指纹：捕获检查点历史被整本重写/替换为另一起点的历史（此时若整体重算并同步回滚全部上游，无指纹的 v86 门禁会放行，本门禁会 FAIL `lock_event_verify_history_genesis_anchor_ledger_head_history_head_history_genesis_mismatch`）；检查点历史缺失/不可解析时状态分别展示 `missing`/`invalid`，不重复报 mismatch；门禁 JSON 新增 `require_verify_history_genesis_anchor_ledger_head_history_head_history_genesis`/`verify_history_genesis_anchor_ledger_head_history_head_history_genesis`（`ok`/`mismatch`/`missing`/`invalid`），检查点历史 `rows` 增加 `first_hash`；MD/HTML 追加 ` ｜ 链头历史链头历史指纹=on ｜ 链头历史链头历史指纹=<...>`，CLI 追加 `gw_verify_history_genesis_anchor_ledger_head_history_head_history_genesis=on gw_..._genesis_state=<...>`；不在 `--gateway-watch-strict` 预设内，未传时输出与 v86 一致；指纹需存于独立只读配置/CMDB/WORM，拥有密钥且能改指纹者可绕过。",
            "- 启用 `--gateway-watch-require-verify-history-genesis <64位hex>`（须同时配合 `--gateway-watch-require-verify-pass`、`--gateway-watch-fail-on-fault`、`--gateway-watch-require-verify-history-timeline` 与 `--gateway-watch-require-verify-history-origin`，否则退出码 2；值必须是 64 位十六进制，否则退出码 2）时，报告要求历史**首行 `sig`** 与运维配置的创世签名指纹一致（首行 `total_runs==1` 时其签名即创世锚点），否则记 `lock_event_verify_history_genesis_mismatch` 并 FAIL 退出码 1；历史为空沿用 `lock_event_verify_history_missing`（去重一次）。它补上起点门禁只检查 `total_runs==1` 的不足：即使拥有密钥者删除前缀后重写首行 `total_runs=1` 并重签，只要首行 `sig` 与配置的创世指纹不一致就会 FAIL；门禁 JSON 新增 `require_verify_history_genesis`/`verify_history_genesis`（`ok`/`mismatch`/`missing`）/`verify_history_genesis_pin`/`verify_history_genesis_rows`（rows/first_total_runs/expected/actual/match）；MD/HTML 追加 ` ｜ 预检历史创世指纹=on ｜ 创世=<...>`，CLI 追加 `gw_verify_history_genesis=on gw_verify_history_genesis_state=<...>`；不在 `--gateway-watch-strict` 预设内（需显式提供指纹），未传时输出与 v79 一致。",
            "- 启用 `--gateway-watch-require-verify-history-origin`（须同时配合 `--gateway-watch-require-verify-pass`、`--gateway-watch-fail-on-fault` 与 `--gateway-watch-require-verify-history-timeline`，否则退出码 2）时，报告要求历史**首行 `total_runs == 1`**（累计轮次从 1 起），否则记 `lock_event_verify_history_origin_truncated` 并 FAIL 退出码 1；历史为空沿用 `lock_event_verify_history_missing`（去重一次）。它补上历史时序门禁无法发现的前缀截断（如整段删除最旧行后剩余 2,3 仍连续且最新与状态一致）：此时时序门禁仍 PASS `ok(2)`，但起点门禁 FAIL `fail(2)`，统计 `verify_history_origin_rows` 给出 `rows`/`first_total_runs`/`starts_at_one`。门禁 JSON 新增 `require_verify_history_origin`/`verify_history_origin`（`ok(N)`/`fail(N)`/`missing`）/`verify_history_origin_rows`；MD/HTML 追加 ` ｜ 预检历史起点=on ｜ 起点=<...>`，CLI 追加 `gw_verify_history_origin=on gw_verify_history_origin_state=<...>`；`--gateway-watch-strict` 升为 `strict_profile_version=4` 并默认开启；未传时输出与 v78 一致。",
           "- 启用 `--gateway-watch-require-verify-v2` / `--gateway-watch-require-verify-history-all-v2`（均须同时配合 `--gateway-watch-require-verify-pass` 与 `--gateway-watch-fail-on-fault`，否则退出码 2）时，报告要求预检记录为**签名 v2**（HMAC 覆盖 8 个预检字段 + `sig_v`/`observed_at`/`run_index`/`total_runs`，时间戳与轮次被绑定进签名）：状态记录非 v2 记 `lock_event_verify_v2_required`，状态 `updated_at`/`total_runs` 与记录不一致记 `lock_event_verify_v2_freshness_mismatch`，状态/历史记录未签名/签名无效/密钥未知/无法验签记 `lock_event_verify_v2_unsigned`/`_v2_signature_invalid`/`_v2_key_unknown`/`_v2_signature_unverified`，历史最近行非 v2 记 `lock_event_verify_history_v2_required`，与状态时间/轮次/累计轮数不一致记 `lock_event_verify_v2_history_mismatch`，历史行未签名等记 `lock_event_verify_history_v2_*`；全量历史 V2 门禁逐行要求 `sig_v=2` 且验签通过，否则记 `lock_event_verify_history_rows_v2_required` 或复用行级签名故障；门禁 JSON 新增 `require_verify_v2`/`verify_v2` 与 `require_verify_history_all_v2`/`verify_history_v2`/`verify_history_v2_rows`，MD/HTML 追加 ` ｜ 预检签名V2=on ｜ V2状态=<ok|legacy|missing|mismatch|unsigned|invalid|key_unknown|unverified>` 与 ` ｜ 预检历史全量V2=on ｜ 历史V2=<valid(K/N)|fail(K/N)|missing>`，CLI 追加 `gw_verify_v2=on gw_verify_v2_state=<...>` 与 `gw_verify_history_all_v2=on gw_verify_history_v2=<...>`；未传时输出与 v76 一致。",
           "- 启用 `--gateway-watch-strict`（严格门禁预设档 v4，内置上述 v2、历史时序与历史起点锚点门禁；v1 为基础 9 项）时，一次开启：`--gateway-watch-fail-on-fault`、`--require-signed-lock-events`、`--gateway-watch-require-verify-pass`、`--gateway-watch-require-verify-signed`、`--gateway-watch-require-verify-history-signed`、`--gateway-watch-require-verify-history-all-signed`、`--gateway-watch-require-verify-state-consistent`、`--gateway-watch-require-lock-events-anchor`、`--gateway-watch-require-lock-events-anchor-history`，并要求连续 PASS 至少 1 轮（已显式传 `--gateway-watch-require-verify-streak N` 时以 N 为准；负数仍报 rc2）；门禁 JSON 新增 `strict_profile`/`strict_profile_version`（4），MD/HTML 追加 ` ｜ 严格档=on`，CLI 追加 ` gw_strict_profile=on`；未传时输出与 v75 一致。",
           "- 启用 `--gateway-watch-require-lock-events-anchor` / `--gateway-watch-require-lock-events-anchor-history`（均须配合 `--gateway-watch-fail-on-fault`，否则报错退出码 2）时，报告要求锁接管账本链头锚点 / 锚点历史**必须存在**：锚点缺失记 `lock_events_anchor_missing`、锚点历史缺失记 `lock_events_anchor_history_missing`，FAIL 退出码 1；存在时仍走原有格式/签名/匹配/回滚检查；门禁 JSON 新增 `require_lock_events_anchor`/`lock_events_anchor_present` 与 `require_lock_events_anchor_history`/`lock_events_anchor_history_present`，MD/HTML 追加 ` ｜ 锁账本锚点必须存在=on ｜ 锚点=<存在|缺失>` 与 ` ｜ 锁账本锚点历史必须存在=on ｜ 锚点历史=<存在|缺失>`，CLI 追加 `gw_le_anchor_required=on gw_le_anchor_present=<1|0>` 与 `gw_le_anchor_history_required=on gw_le_anchor_history_present=<1|0>`。",
           "- 锁接管账本部分只读检查 v59 JSONL（默认自动探测状态/历史同目录的 `llm-gateway-watch-lock-events.jsonl`，可用 `--gateway-watch-lock-events` 显式指定）：不追加/不改写/不删除账本，不保存/输出 `nonce` 或未知字段；`events` 只统计合法事件，坏行计入 `invalid_lines` 并使 `valid=false`；账本不存在时若为自动探测则不输出该区块，显式指定缺失则显示“未发现”；账本记录的是历史接管，不代表当前锁正在被占用或当前值守异常；v61 起新追加事件带 `chain=v1`、`seq`、`prev_hash`、`hash` 字段（对除 `hash` 外全部字段规范化 JSON 的 SHA-256，`prev_hash` 为上一行原始文本的 SHA-256、首行为 64 个 0），报告逐行校验链并给出 `chain_present/chain_version/chained_events/legacy_events/chain_valid/chain_breaks/chain_break_details`；旧格式（无 `chain`）前缀行仍兼容但不受链保护，链开始后缺链字段/序号不连续/prev_hash 或 hash 不符均记链断裂；哈希链只能发现未同步重算的篡改/删改/重排，不能防止拥有同权限写者重算全链或尾部截断，生产需把账本同步到独立只增存储/锚点。",
           "- `open` 不等于已确认可利用，提交/修复前应人工复核证据与授权范围。", ""]
    md_path = out / f"{stem}.md"
    md_path.write_text("\n".join(md), encoding="utf-8")
    json_path = out / f"{stem}.json"
    json_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    gw_html_extra = ""
    _gw_h = data.get("gateway_watch")
    if _gw_h:
        _gh = _gw_h.get("health") or {}
        _bits: list[str] = []
        if _gh.get("max_age_seconds") is not None:
            _ft = "已停滞" if _gh.get("stale") is True else ("无法判定" if _gh.get("timestamp_missing") else "新鲜")
            _sa = _gh.get("state_age_seconds")
            _ha = _gh.get("history_age_seconds")
            _bits.append(
                f"<p><strong>值守新鲜度：{_ft}</strong> ｜ 阈值 {html.escape(str(_gh['max_age_seconds']))}s"
                f" ｜ 状态距今 {html.escape('-' if _sa is None else str(_sa) + 's')}"
                f" ｜ 历史距今 {html.escape('-' if _ha is None else str(_ha) + 's')}</p>")
        if _gh.get("state_history_mismatch") is True:
            _bits.append(
                f"<p><strong>值守一致性：状态/历史轮次不一致</strong>"
                f"（状态 total_runs={_gh.get('state_runs')} vs 历史 runs={_gh.get('history_runs')}）</p>")
        _gl = _gw_h.get("lock")
        if _gl:
            _la = "-" if _gl.get("age_seconds") is None else f"{_gl['age_seconds']}s"
            _lprobe = ""
            if _gl.get("valid"):
                if _gl.get("holder_alive") is True:
                    _lprobe = " ｜ 进程存活"
                elif _gl.get("holder_alive") is False:
                    _lprobe = " ｜ 进程已退出"
                elif _gl.get("host_matches") is False:
                    _lprobe = f" ｜ 锁来自其他主机 {_gl.get('host') or '-'}，未做存活探测"
                else:
                    _lprobe = " ｜ 未记录主机，未做存活探测"
            if _gl.get("state") == "active":
                _ltxt = (f"运行中（pid={_gl.get('pid') if _gl.get('pid') is not None else '-'} ｜ "
                         f"host={_gl.get('host') or '-'} ｜ 第 {_gl.get('run_index', 0)} 轮 ｜ 心跳距今 {_la} ｜ 阈值 {_gl.get('stale_after_seconds')}s{_lprobe}）")
            elif _gl.get("state") == "orphan":
                _ltxt = (f"持有进程已退出（锁残留；pid={_gl.get('pid') if _gl.get('pid') is not None else '-'} ｜ "
                         f"host={_gl.get('host') or '-'} ｜ 心跳距今 {_la} ｜ 阈值 {_gl.get('stale_after_seconds')}s ｜ 新实例仍会被拒绝，确认后可手动删锁或等待过期）")
            elif _gl.get("state") == "stale":
                _ltxt = (f"已过期（pid={_gl.get('pid') if _gl.get('pid') is not None else '-'} ｜ "
                         f"心跳距今 {_la} ｜ 阈值 {_gl.get('stale_after_seconds')}s ｜ 可能为崩溃残留{_lprobe}）")
            elif _gl.get("state") == "corrupt":
                _ltxt = f"已损坏（mtime 距今 {_la} ｜ 阈值 {_gl.get('stale_after_seconds')}s ｜ 超过阈值后可被接管）"
            elif _gl.get("state") == "missing":
                _ltxt = "未发现（值守可能未运行、已退出或使用了其他锁文件）"
            else:
                _ltxt = "无法判定"
            _bits.append(f"<p><strong>值守锁</strong>：{html.escape(_ltxt)}</p>")
        _gle = _gw_h.get("lock_events")
        if _gle:
            _glea = _gle.get("anchor") or {}
            _gleah = _gle.get("anchor_history") or {}
            if not _gle.get("present"):
                _letxt = "未发现"
                if _glea.get("present") is True:
                    _letxt += f"（但检测到锚点 seq={_glea.get('seq')}：{_lock_anchor_text(_glea, False)}）"
            else:
                _lt = _gle.get("latest") or {}
                if _gle.get("valid"):
                    _le_stat = "正常"
                elif _gle.get("format_valid") and _gle.get("chain_present") and _gle.get("chain_valid") is False:
                    _le_stat = f"异常（链断裂 {_gle.get('chain_breaks', 0)}）"
                elif _gle.get("format_valid") and _gleah.get("present") is True and _gleah.get("format_valid") is not True:
                    _le_stat = "异常（锚点历史损坏/链断裂）"
                elif _gle.get("format_valid") and _gleah.get("present") is True and _gleah.get("signature_status") == "invalid":
                    _le_stat = "异常（锚点历史签名无效）"
                elif _gle.get("format_valid") and _gleah.get("present") is True and _gleah.get("status") in ("rollback", "mismatch"):
                    _le_stat = "异常（锚点/账本回滚或与锚点历史不一致）"
                elif _gle.get("format_valid") and _gleah.get("present") is True and _gleah.get("signature_required") is True and _gleah.get("signature_status") != "valid":
                    _le_stat = "异常（锚点历史签名未验证/缺失）"
                elif _gle.get("format_valid") and _glea.get("present") is True and _glea.get("format_valid") is not True:
                    _le_stat = "异常（账本锚点无效）"
                elif _gle.get("format_valid") and _glea.get("present") is True and _glea.get("match") is False:
                    _le_stat = "异常（账本锚点不匹配）"
                elif _gle.get("format_valid") and _glea.get("present") is True and _glea.get("signature_status") == "invalid":
                    _le_stat = "异常（账本锚点签名无效）"
                elif _gle.get("format_valid") and _glea.get("present") is True and _glea.get("signature_required") is True and _glea.get("signature_status") != "valid":
                    _le_stat = "异常（账本锚点签名未验证/缺失）"
                elif _gle.get("format_valid"):
                    _ss2 = _gle.get("signature_status")
                    if _ss2 == "invalid":
                        _le_stat = f"异常（签名无效 {_gle.get('signature_breaks', 0)}）"
                    elif _ss2 == "unverified":
                        _le_stat = "异常（签名未验证）"
                    else:
                        _le_stat = "异常（签名缺失）"
                else:
                    _le_stat = f"异常（坏行 {_gle.get('invalid_lines', 0)}）"
                _letxt = (f"{_le_stat} ｜ "
                          f"共 {_gle.get('events', 0)} 次（过期 {_gle.get('stale_takeovers', 0)} / 孤儿 {_gle.get('orphan_takeovers', 0)} / 损坏锁 {_gle.get('corrupt_lock_events', 0)}）｜ "
                          f"坏行 {_gle.get('invalid_lines', 0)}")
                if _gle.get("chain_present"):
                    _letxt += (f" ｜ 链：{'正常' if _gle.get('chain_valid') else '断裂'}"
                               f"（{_gle.get('chained_events', 0)} 条"
                               + (f" + 旧格式 {_gle.get('legacy_events', 0)} 条" if _gle.get("legacy_events") else "")
                               + "）")
                else:
                    _letxt += f" ｜ 链：未启用（旧格式 {_gle.get('legacy_events', 0)} 条）"
                _ss3 = _gle.get("signature_status")
                if _ss3 == "valid":
                    _letxt += f" ｜ 签名：有效（{_gle.get('signed_events', 0)} 条）"
                elif _ss3 == "invalid":
                    _letxt += f" ｜ 签名：无效（{_gle.get('signature_breaks', 0)} 处）"
                elif _ss3 == "unverified":
                    _letxt += f" ｜ 签名：未验证（{_gle.get('signed_events', 0)} 条）"
                else:
                    _letxt += " ｜ 签名：未启用" + ("（要求签名）" if _gle.get("signature_required") else "")
                if _gle.get("key_ids") and _ss3 in ("valid", "unverified", "invalid"):
                    _letxt += html.escape(f" ｜ key_id={','.join(_gle.get('key_ids') or [])}")
                if _glea:
                    _letxt += html.escape(f" ｜ 锚点：{_lock_anchor_text(_glea, False)}")
                if _gleah:
                    _letxt += html.escape(f" ｜ 锚点历史：{_lock_anchor_history_text(_gleah, False)}")
                if _lt:
                    _letxt += (f" ｜ 最近 {_lt.get('timestamp') or '-'} {_lt.get('event') or '-'} "
                               f"taker={_lt.get('taker_pid') if _lt.get('taker_pid') is not None else '-'}@{_lt.get('taker_host') or '-'} "
                               f"holder={_lt.get('holder_pid') if _lt.get('holder_pid') is not None else '-'}@{_lt.get('holder_host') or '-'} "
                               f"corrupt={'yes' if _lt.get('corrupt') else 'no'}")
            _bits.append(f"<p><strong>锁接管账本：{html.escape(_letxt)}</strong></p>")
        _gg = _gw_h.get("gate") or {}
        if _gg:
            _gf_html = ", ".join(_gg.get("faults") or []) or "无"
            if _gg.get("require_verify_pass"):
                _gf_html += f" ｜ 预检强制=on ｜ 预检结果={_gg.get('verify_result') or 'unknown'}"
                if _gg.get("require_verify_signed"):
                    _gf_html += f" ｜ 预检签名=on ｜ 签名={_gg.get('verify_signature') or 'unknown'}"
                if _gg.get("require_verify_history_signed"):
                    _gf_html += f" ｜ 预检历史签名=on ｜ 历史签名={_gg.get('verify_history_signature') or 'unknown'}"
                if _gg.get("require_verify_history_all_signed"):
                    _gf_html += f" ｜ 预检历史全量签名=on ｜ 历史行签名={_gg.get('verify_history_all') or 'unknown'}"
                if _gg.get("require_verify_streak"):
                    _gf_html += f" ｜ 预检连续PASS=on ｜ 连续PASS={_gg.get('verify_pass_streak', 0)}/{_gg.get('require_verify_streak')}"
                if _gg.get("require_verify_state_consistent"):
                    _gf_html += f" ｜ 预检全字段一致=on ｜ 不一致字段={','.join(_gg.get('verify_field_mismatches') or []) or '无'}"
                if _gg.get("require_lock_events_anchor"):
                    _gf_html += f" ｜ 锁账本锚点必须存在=on ｜ 锚点={'存在' if _gg.get('lock_events_anchor_present') else '缺失'}"
                if _gg.get("require_lock_events_anchor_history"):
                    _gf_html += f" ｜ 锁账本锚点历史必须存在=on ｜ 锚点历史={'存在' if _gg.get('lock_events_anchor_history_present') else '缺失'}"
                if _gg.get("strict_profile"):
                    _gf_html += " ｜ 严格档=on"
                if _gg.get("require_verify_v2"):
                    _gf_html += f" ｜ 预检签名V2=on ｜ V2状态={_gg.get('verify_v2') or '-'}"
                if _gg.get("require_verify_history_all_v2"):
                    _gf_html += f" ｜ 预检历史全量V2=on ｜ 历史V2={_gg.get('verify_history_v2') or '-'}"
                if _gg.get("require_verify_history_timeline"):
                    _gf_html += f" ｜ 预检历史时序=on ｜ 时序={_gg.get('verify_history_timeline') or '-'}"
                if _gg.get("require_verify_history_origin"):
                    _gf_html += f" ｜ 预检历史起点=on ｜ 起点={_gg.get('verify_history_origin') or '-'}"
                if _gg.get("require_verify_history_genesis"):
                    _gf_html += f" ｜ 预检历史创世指纹=on ｜ 创世={_gg.get('verify_history_genesis') or '-'}"
                if _gg.get("require_verify_history_genesis_anchor"):
                    _gf_html += f" ｜ 创世锚点=on ｜ 锚点={_gg.get('verify_history_genesis_anchor') or '-'}"
                if _gg.get("require_verify_history_genesis_anchor_history"):
                    _gf_html += f" ｜ 创世锚点历史=on ｜ 锚点历史={_gg.get('verify_history_genesis_anchor_history') or '-'}"
                if _gg.get("require_verify_history_genesis_anchor_ledger_head"):
                    _gf_html += f" ｜ 创世锚点账本链头=on ｜ 账本链头={_gg.get('verify_history_genesis_anchor_ledger_head') or '-'}"
                if _gg.get("require_verify_history_genesis_anchor_ledger_head_history"):
                    _gf_html += f" ｜ 创世锚点链头历史=on ｜ 链头历史={_gg.get('verify_history_genesis_anchor_ledger_head_history') or '-'}"
                if _gg.get("require_verify_history_genesis_anchor_ledger_head_history_head"):
                    _gf_html += f" ｜ 创世锚点链头历史链头=on ｜ 链头历史链头={_gg.get('verify_history_genesis_anchor_ledger_head_history_head') or '-'}"
                if _gg.get("require_verify_history_genesis_anchor_ledger_head_history_head_history"):
                    _gf_html += f" ｜ 创世锚点链头历史链头历史=on ｜ 链头历史链头历史={_gg.get('verify_history_genesis_anchor_ledger_head_history_head_history') or '-'}"
                if _gg.get("require_verify_history_genesis_anchor_ledger_head_history_head_history_genesis"):
                    _gf_html += f" ｜ 链头历史链头历史指纹=on ｜ 链头历史链头历史指纹={_gg.get('verify_history_genesis_anchor_ledger_head_history_head_history_genesis') or '-'}"
            _bits.append(f"<p><strong>值守故障门禁：{html.escape(str(_gg.get('verdict') or '-'))}</strong>"
                         f"（原因：{html.escape(_gf_html)}）</p>")
        if _gh.get("lock_running_with_stale_state") is True:
            _bits.append("<p><strong>值守锁提示：锁显示运行中，但状态/历史已停滞或缺少时间戳</strong></p>")
        gw_html_extra = "".join(_bits)
    rows = "".join(
        f"<tr><td>{html.escape(str(f['severity']).upper())}</td><td>{html.escape(str(f['target']))}</td>"
        f"<td>{html.escape(str(f['case_id']))}</td><td>{html.escape(str(f['status']))}</td>"
        f"<td>{html.escape(str(f['title']))}</td></tr>"
        for f in data["findings"][:500]
    ) or "<tr><td colspan='5'>暂无发现</td></tr>"
    html_path = out / f"{stem}.html"
    html_path.write_text(
        f"<!doctype html><html lang='zh-CN'><meta charset='utf-8'><title>AI 安全态势报告</title>"
        "<style>body{font-family:'Microsoft YaHei',sans-serif;margin:32px;color:#1f2937}h1{font-size:22px}table{border-collapse:collapse;width:100%;margin:12px 0}th,td{border:1px solid #e2e8f0;padding:8px;font-size:13px;text-align:left;vertical-align:top}th{background:#f1f5f9}.kpi{display:inline-block;margin-right:24px;padding:10px 16px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px}</style>"
        f"<h1>AI / LLM 安全态势报告</h1><p>生成时间：{html.escape(data['generated_at'])}</p>"
        f"<div><span class='kpi'>发现：{s['findings_total']}</span><span class='kpi'>open：{s['open']}</span><span class='kpi'>运行：{s['runs_total']}</span></div>"
        f"<h2>发现清单</h2><table><thead><tr><th>严重级</th><th>目标</th><th>规则/用例</th><th>状态</th><th>标题</th></tr></thead><tbody>{rows}</tbody></table>"
        + (lambda hd: (
            "<h2>运行时巡检</h2>"
            + (f"<div><span class='kpi'>活动发现：{hd['state']['active_count']}</span><span class='kpi'>最近门禁：{html.escape(hd['state']['last_gate'] or '-')}</span><span class='kpi'>累计巡检：{hd['state']['total_runs']}</span></div>" if hd.get("state") else "")
            + (f"<p>巡检历史：{hd['history']['runs']} 次 ｜ 累计新增 {hd['history']['new_total']} ｜ 累计恢复 {hd['history']['resolved_total']}</p>" if hd.get("history") else "")
            + ("<table><thead><tr><th>严重级</th><th>规则</th><th>目标</th><th>首次</th><th>连续</th></tr></thead><tbody>"
               + "".join(f"<tr><td>{html.escape(a['severity'].upper())}</td><td>{html.escape(a['rule'])}</td><td>{html.escape(a['target'])}</td><td>{html.escape(a['first_seen'])}</td><td>{a['run_count']}</td></tr>" for a in hd['state']['active'])
               + "</tbody></table>" if hd.get("state") and hd["state"]["active"] else "")
            if hd else ""
        ))(data.get("health"))
        + (lambda gw: (
            "<h2>MCP 网关审计值守</h2>" + gw_html_extra
            + (f"<div><span class='kpi'>活动发现：{gw['state']['active_count']}</span><span class='kpi'>最近门禁：{html.escape(gw['state']['last_gate'] or '-')}</span><span class='kpi'>累计轮次：{gw['state']['total_runs']}</span></div>" if gw.get("state") else "")
            + (f"<p>值守历史：{gw['history']['runs']} 轮 ｜ 累计新增 {gw['history']['new_total']} ｜ 累计恢复 {gw['history']['resolved_total']} ｜ 告警事件 {gw['history']['alert_events_total']} ｜ 锚点历史异常 {gw['history']['anchor_history_invalid']} ｜ 预检通过 {gw['history'].get('lock_event_verify_pass', 0)} ｜ 预检未启用 {gw['history'].get('lock_event_verify_skipped', 0)} ｜ 预检未知 {gw['history'].get('lock_event_verify_unknown', 0)}</p>" if gw.get("history") else "")
            + ("<table><thead><tr><th>严重级</th><th>规则</th><th>目标</th><th>工具</th><th>首次</th><th>连续</th></tr></thead><tbody>"
               + "".join(f"<tr><td>{html.escape(a['severity'].upper())}</td><td>{html.escape(a['rule'])}</td><td>{html.escape(a['target'])}</td><td>{html.escape(a['tool'])}</td><td>{html.escape(a['first_seen'])}</td><td>{a['run_count']}</td></tr>" for a in gw['state']['active'])
               + "</tbody></table>" if gw.get("state") and gw["state"]["active"] else "")
            if gw else ""
        ))(data.get("gateway_watch"))
        + "</body></html>",
        encoding="utf-8",
    )
    extra = ""
    if data.get("health") and data["health"].get("state"):
        extra = f" health_active={data['health']['state']['active_count']} health_gate={data['health']['state']['last_gate'] or '-'}"
    if data.get("gateway_watch") and data["gateway_watch"].get("state"):
        extra += f" gw_active={data['gateway_watch']['state']['active_count']} gw_gate={data['gateway_watch']['state']['last_gate'] or '-'}"
    if data.get("gateway_watch") and (data["gateway_watch"].get("health") or {}).get("max_age_seconds") is not None:
        _ghp = data["gateway_watch"]["health"]
        _fresh = "stale" if _ghp.get("stale") is True else ("unknown" if _ghp.get("timestamp_missing") else "fresh")
        extra += f" gw_fresh={_fresh}"
    if data.get("gateway_watch") and (data["gateway_watch"].get("lock") or {}).get("state"):
        extra += f" gw_lock={data['gateway_watch']['lock']['state']}"
    if data.get("gateway_watch") and (data["gateway_watch"].get("gate") or {}).get("verdict"):
        _ggate = data["gateway_watch"]["gate"]
        extra += f" gw_fault_gate={_ggate['verdict']}"
        if _ggate.get("require_verify_pass"):
            extra += f" gw_verify_gate=on gw_verify_gate_result={_ggate.get('verify_result') or 'unknown'}"
            if _ggate.get("require_verify_signed"):
                extra += f" gw_verify_signed=on gw_verify_sig={_ggate.get('verify_signature') or 'unknown'}"
            if _ggate.get("require_verify_history_signed"):
                extra += f" gw_verify_history_signed=on gw_verify_history_sig={_ggate.get('verify_history_signature') or 'unknown'}"
            if _ggate.get("require_verify_history_all_signed"):
                extra += f" gw_verify_history_all_signed=on gw_verify_history_all_sig={_ggate.get('verify_history_all') or 'unknown'}"
            if _ggate.get("require_verify_streak"):
                extra += f" gw_verify_streak=on gw_verify_pass_streak={_ggate.get('verify_pass_streak', 0)}/{_ggate.get('require_verify_streak')}"
            if _ggate.get("require_verify_state_consistent"):
                extra += f" gw_verify_state_consistent=on gw_verify_field_mismatches={','.join(_ggate.get('verify_field_mismatches') or []) or 'none'}"
            if _ggate.get("require_lock_events_anchor"):
                extra += f" gw_le_anchor_required=on gw_le_anchor_present={1 if _ggate.get('lock_events_anchor_present') else 0}"
            if _ggate.get("require_lock_events_anchor_history"):
                extra += f" gw_le_anchor_history_required=on gw_le_anchor_history_present={1 if _ggate.get('lock_events_anchor_history_present') else 0}"
            if _ggate.get("strict_profile"):
                extra += " gw_strict_profile=on"
            if _ggate.get("require_verify_v2"):
                extra += f" gw_verify_v2=on gw_verify_v2_state={_ggate.get('verify_v2') or 'none'}"
            if _ggate.get("require_verify_history_all_v2"):
                extra += f" gw_verify_history_all_v2=on gw_verify_history_v2={_ggate.get('verify_history_v2') or 'none'}"
            if _ggate.get("require_verify_history_timeline"):
                extra += f" gw_verify_history_timeline=on gw_verify_history_timeline_state={_ggate.get('verify_history_timeline') or 'none'}"
            if _ggate.get("require_verify_history_origin"):
                extra += f" gw_verify_history_origin=on gw_verify_history_origin_state={_ggate.get('verify_history_origin') or 'none'}"
            if _ggate.get("require_verify_history_genesis"):
                extra += f" gw_verify_history_genesis=on gw_verify_history_genesis_state={_ggate.get('verify_history_genesis') or 'none'}"
            if _ggate.get("require_verify_history_genesis_anchor"):
                extra += f" gw_verify_history_genesis_anchor=on gw_verify_history_genesis_anchor_state={_ggate.get('verify_history_genesis_anchor') or 'none'}"
            if _ggate.get("require_verify_history_genesis_anchor_history"):
                extra += f" gw_verify_history_genesis_anchor_history=on gw_verify_history_genesis_anchor_history_state={_ggate.get('verify_history_genesis_anchor_history') or 'none'}"
            if _ggate.get("require_verify_history_genesis_anchor_ledger_head"):
                extra += f" gw_verify_history_genesis_anchor_ledger_head=on gw_verify_history_genesis_anchor_ledger_head_state={_ggate.get('verify_history_genesis_anchor_ledger_head') or 'none'}"
            if _ggate.get("require_verify_history_genesis_anchor_ledger_head_history"):
                extra += f" gw_verify_history_genesis_anchor_ledger_head_history=on gw_verify_history_genesis_anchor_ledger_head_history_state={_ggate.get('verify_history_genesis_anchor_ledger_head_history') or 'none'}"
            if _ggate.get("require_verify_history_genesis_anchor_ledger_head_history_head"):
                extra += f" gw_verify_history_genesis_anchor_ledger_head_history_head=on gw_verify_history_genesis_anchor_ledger_head_history_head_state={_ggate.get('verify_history_genesis_anchor_ledger_head_history_head') or 'none'}"
            if _ggate.get("require_verify_history_genesis_anchor_ledger_head_history_head_history"):
                extra += f" gw_verify_history_genesis_anchor_ledger_head_history_head_history=on gw_verify_history_genesis_anchor_ledger_head_history_head_history_state={_ggate.get('verify_history_genesis_anchor_ledger_head_history_head_history') or 'none'}"
            if _ggate.get("require_verify_history_genesis_anchor_ledger_head_history_head_history_genesis"):
                extra += f" gw_verify_history_genesis_anchor_ledger_head_history_head_history_genesis=on gw_verify_history_genesis_anchor_ledger_head_history_head_history_genesis_state={_ggate.get('verify_history_genesis_anchor_ledger_head_history_head_history_genesis') or 'none'}"
    if data.get("gateway_watch") and (data["gateway_watch"].get("lock_events") or {}).get("present"):
        _glep = data["gateway_watch"]["lock_events"]
        extra += f" gw_lock_events={_glep.get('events', 0)} gw_lock_events_invalid={_glep.get('invalid_lines', 0)}"
        if _glep.get("chain_present") is True:
            _le_chain = "valid" if _glep.get("chain_valid") else "broken"
        else:
            _le_chain = "legacy"
        extra += f" gw_lock_events_chain={_le_chain}"
        extra += f" gw_lock_events_sig={_glep.get('signature_status') or 'none'}"
        if _glep.get("ring_miss_events"):
            extra += f" gw_lock_events_key_unknowns={_glep.get('ring_miss_events')}"
    if data.get("gateway_watch") and (data["gateway_watch"].get("lock_events") or {}).get("anchor"):
        _lea2 = data["gateway_watch"]["lock_events"]["anchor"]
        if _lea2.get("present") is True or _lea2.get("status") == "missing":
            extra += f" gw_lock_events_anchor={_lea2.get('status') or 'missing'}"
    if data.get("gateway_watch") and (data["gateway_watch"].get("lock_events") or {}).get("anchor_history"):
        _leah2 = data["gateway_watch"]["lock_events"]["anchor_history"]
        if _leah2.get("present") is True or _leah2.get("status") == "missing":
            extra += (f" gw_lock_events_anchor_history={_leah2.get('status') or 'missing'}"
                      f" gw_lock_events_anchor_history_entries={_leah2.get('entries', 0)}")
    if data.get("gateway_watch") and data["gateway_watch"].get("state"):
        _gst_v = data["gateway_watch"]["state"].get("lock_event_verify")
        _lvr = (_gst_v or {}).get("result") if isinstance(_gst_v, dict) else None
        extra += f" gw_lock_event_verify={_lvr or 'unknown'}"
    print_fn(f"[llmsec-posture] findings={s['findings_total']} open={s['open']} runs={s['runs_total']}{extra} -> {md_path.name}")
    return {"summary": s, "paths": {"md": str(md_path), "json": str(json_path), "html": str(html_path)},
            "gateway_watch_gate": (data.get("gateway_watch") or {}).get("gate")}


GENESIS_ATTEST_HEAD_HISTORY_CHECKPOINT_VERSION = 1
GENESIS_ATTEST_HEAD_HISTORY_CHECKPOINT_KIND = "llm-genesis-attest-head-history-checkpoint"


def _genesis_attest_head_history_checkpoint_signature(secret: str, raw: dict) -> str:
    body = {k: v for k, v in raw.items() if k != "sig"}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hmac.new(str(secret).encode("utf-8"), msg, hashlib.sha256).hexdigest()


def _genesis_attest_head_history_checkpoint_state(doc: dict | None) -> str:
    if not isinstance(doc, dict) or not doc.get("present"):
        return "missing"
    if not doc.get("format_valid"):
        return "invalid"
    ss = str(doc.get("signature_status") or "")
    return {"valid": "ok", "unsigned": "unsigned", "invalid": "signature_invalid",
            "key_unknown": "key_unknown", "unverified": "signature_unverified"}.get(ss, "invalid")


def build_genesis_attest_head_history_checkpoint(history_result: dict, secret: str,
                                                 key_id: str = "genesis") -> dict:
    if not isinstance(history_result, dict):
        raise ValueError("回执历史链头历史检查点需要账本校验结果")
    hseq = history_result.get("hseq_last")
    entries = history_result.get("entries")
    hh = str(history_result.get("head_hash") or "").strip().lower()
    fh = str(history_result.get("first_hash") or "").strip().lower()
    kid = str(key_id or "").strip()
    sec = str(secret or "")
    if not isinstance(hseq, int) or isinstance(hseq, bool) or hseq < 1 \
            or not isinstance(entries, int) or isinstance(entries, bool) or entries < 1:
        raise ValueError("回执历史链头历史检查点 hseq/entries 必须为正整数")
    if not re.fullmatch(r"[0-9a-f]{64}", hh) or not re.fullmatch(r"[0-9a-f]{64}", fh):
        raise ValueError("回执历史链头历史检查点 head_hash/first_hash 必须是 64 位十六进制 SHA-256 值")
    if not kid:
        raise ValueError("回执历史链头历史检查点 key_id 不能为空")
    if not sec:
        raise ValueError("回执历史链头历史检查点签名密钥不能为空")
    raw = {"version": GENESIS_ATTEST_HEAD_HISTORY_CHECKPOINT_VERSION,
           "kind": GENESIS_ATTEST_HEAD_HISTORY_CHECKPOINT_KIND, "created_at": _now(),
           "hseq": hseq, "entries": entries, "head_hash": hh, "first_hash": fh,
           "key_id": kid, "sig_algo": WATCH_VERIFY_SIG_ALGO, "sig": ""}
    raw["sig"] = _genesis_attest_head_history_checkpoint_signature(sec, raw)
    return raw


def load_genesis_attest_head_history_checkpoint(checkpoint_path: str | Path,
                                                secret: str = "", keys: dict | None = None) -> dict:
    p = Path(checkpoint_path)
    out = {"path": str(p), "present": p.exists(), "valid": False, "format_valid": False,
           "version": None, "kind": "", "created_at": "", "hseq": None, "entries": None,
           "head_hash": "", "first_hash": "", "key_id": "", "sig_algo": "",
           "signature_status": "none", "reasons": [], "sig": ""}
    if not out["present"]:
        return out
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        out["reasons"].append("CHECKPOINT_JSON_INVALID")
        return out
    if not isinstance(raw, dict):
        out["reasons"].append("CHECKPOINT_JSON_INVALID")
        return out
    fmt: list[str] = []
    if raw.get("version") != GENESIS_ATTEST_HEAD_HISTORY_CHECKPOINT_VERSION or isinstance(raw.get("version"), bool):
        fmt.append("CHECKPOINT_VERSION_INVALID")
    else:
        out["version"] = raw.get("version")
    kind = raw.get("kind")
    if isinstance(kind, str) and kind == GENESIS_ATTEST_HEAD_HISTORY_CHECKPOINT_KIND:
        out["kind"] = kind
    else:
        fmt.append("CHECKPOINT_KIND_INVALID")
    ca = raw.get("created_at")
    if isinstance(ca, str) and ca.strip():
        out["created_at"] = ca
    else:
        fmt.append("CHECKPOINT_CREATED_AT_MISSING")
    for k in ("hseq", "entries"):
        v = raw.get(k)
        if isinstance(v, int) and not isinstance(v, bool) and v >= 1:
            out[k] = v
        else:
            fmt.append("CHECKPOINT_" + k.upper() + "_INVALID")
    for k in ("head_hash", "first_hash"):
        v = str(raw.get(k) or "").strip().lower()
        if re.fullmatch(r"[0-9a-f]{64}", v):
            out[k] = v
        else:
            fmt.append("CHECKPOINT_" + k.upper() + "_INVALID")
    kid = raw.get("key_id")
    if isinstance(kid, str) and kid.strip():
        out["key_id"] = kid.strip()
    else:
        fmt.append("CHECKPOINT_KEY_ID_MISSING")
    sa = raw.get("sig_algo")
    if isinstance(sa, str) and sa == WATCH_VERIFY_SIG_ALGO:
        out["sig_algo"] = sa
    else:
        fmt.append("CHECKPOINT_SIG_ALGO_INVALID")
    out["sig"] = str(raw.get("sig") or "").strip().lower()
    out["format_valid"] = not fmt
    out["reasons"] = list(fmt)
    sig = raw.get("sig")
    if not isinstance(sig, str) or not sig.strip():
        out["signature_status"] = "unsigned"
        return out
    if not re.fullmatch(r"[0-9a-f]{64}", sig):
        out["signature_status"] = "invalid"
        out["reasons"].append("SIG_FORMAT_INVALID")
        return out
    keys = keys or {}
    if keys:
        if out["key_id"] and out["key_id"] in keys:
            sec = keys[out["key_id"]]
        elif not out["key_id"] and len(keys) == 1:
            sec = next(iter(keys.values()))
        else:
            out["signature_status"] = "key_unknown"
            out["reasons"].append("KEY_UNKNOWN")
            return out
    else:
        sec = str(secret or "")
    if not sec:
        out["signature_status"] = "unverified"
        return out
    if hmac.compare_digest(out["sig"], _genesis_attest_head_history_checkpoint_signature(sec, raw)):
        out["signature_status"] = "valid"
    else:
        out["signature_status"] = "invalid"
        out["reasons"].append("SIG_MISMATCH")
    out["valid"] = bool(out["format_valid"] and out["signature_status"] == "valid")
    return out


def verify_genesis_attest_head_history_checkpoint(checkpoint_path: str | Path, history_result: dict | None,
                                                  secret: str = "", keys: dict | None = None) -> dict:
    out = load_genesis_attest_head_history_checkpoint(checkpoint_path, secret, keys)
    out["state"] = _genesis_attest_head_history_checkpoint_state(out)
    hres = history_result or {}
    out["history_state"] = str(hres.get("state") or "")
    out["mismatches"] = []
    if out["state"] != "ok":
        return out
    if out["history_state"] != "ok" or not hres.get("valid"):
        out["valid"] = False
        out["state"] = "history_invalid"
        return out
    mm: list[str] = []
    if out.get("hseq") != hres.get("hseq_last"):
        mm.append("hseq")
    if out.get("entries") != hres.get("entries"):
        mm.append("entries")
    if str(out.get("head_hash") or "") != str(hres.get("head_hash") or ""):
        mm.append("head_hash")
    if str(out.get("first_hash") or "") != str(hres.get("first_hash") or ""):
        mm.append("first_hash")
    out["mismatches"] = mm
    if mm:
        out["valid"] = False
        out["state"] = "checkpoint_mismatch"
        return out
    out["state"] = "ok"
    return out


GENESIS_ATTEST_HEAD_HISTORY_CHECKPOINT_HISTORY_VERSION = 1
GENESIS_ATTEST_HEAD_HISTORY_CHECKPOINT_HISTORY_KIND = "llm-genesis-attest-head-history-checkpoint-history"


def _genesis_attest_head_history_checkpoint_history_hash(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k not in ("hash", "sig")}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(msg).hexdigest()


def _genesis_attest_head_history_checkpoint_history_signature(secret: str, entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "sig"}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hmac.new(str(secret).encode("utf-8"), msg, hashlib.sha256).hexdigest()


def _genesis_attest_head_history_checkpoint_content_key(d: dict | None) -> tuple:
    d = d or {}
    if "cp_sig" in d:
        kid = str(d.get("cp_key_id") or "").strip()
        hs = d.get("cp_hseq")
        es = d.get("cp_entries")
    else:
        kid = str(d.get("key_id") or "").strip()
        hs = d.get("hseq")
        es = d.get("entries")
    hh = str(d.get("head_hash") or "").strip().lower()
    fh = str(d.get("first_hash") or "").strip().lower()
    return (kid, fh, hh, hs, es)


def build_genesis_attest_head_history_checkpoint_history_entry(checkpoint_doc: dict, secret: str,
                                                               hseq: int, prev_hash: str = "") -> dict:
    if not isinstance(checkpoint_doc, dict):
        raise ValueError("回执历史链头历史检查点历史需要检查点对象")
    if checkpoint_doc.get("version") != GENESIS_ATTEST_HEAD_HISTORY_CHECKPOINT_VERSION \
            or checkpoint_doc.get("kind") != GENESIS_ATTEST_HEAD_HISTORY_CHECKPOINT_KIND:
        raise ValueError("回执历史链头历史检查点 version/kind 无效")
    sig = str(checkpoint_doc.get("sig") or "").strip().lower()
    kid = str(checkpoint_doc.get("key_id") or "").strip()
    hs = checkpoint_doc.get("hseq")
    es = checkpoint_doc.get("entries")
    hh = str(checkpoint_doc.get("head_hash") or "").strip().lower()
    fh = str(checkpoint_doc.get("first_hash") or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", sig) or not kid \
            or not isinstance(hs, int) or isinstance(hs, bool) or hs < 1 \
            or not isinstance(es, int) or isinstance(es, bool) or es < 1 \
            or not re.fullmatch(r"[0-9a-f]{64}", hh) or not re.fullmatch(r"[0-9a-f]{64}", fh):
        raise ValueError("回执历史链头历史检查点字段不完整（sig/key_id/hseq/entries/head_hash/first_hash）")
    sec = str(secret or "")
    if not sec:
        raise ValueError("回执历史链头历史检查点历史签名密钥不能为空")
    if not isinstance(hseq, int) or isinstance(hseq, bool) or hseq < 1:
        raise ValueError("回执历史链头历史检查点历史 hseq 必须为正整数")
    ph = str(prev_hash or "")
    if hseq == 1:
        ph = ph or ("0" * 64)
    if not re.fullmatch(r"[0-9a-f]{64}", ph):
        raise ValueError("回执历史链头历史检查点历史 prev_hash 必须是 64 位十六进制 SHA-256 值")
    entry = {"version": GENESIS_ATTEST_HEAD_HISTORY_CHECKPOINT_HISTORY_VERSION,
             "kind": GENESIS_ATTEST_HEAD_HISTORY_CHECKPOINT_HISTORY_KIND, "hseq": hseq, "timestamp": _now(),
             "cp_hseq": hs, "cp_entries": es, "head_hash": hh, "first_hash": fh,
             "cp_key_id": kid, "cp_sig": sig,
             "cp_created_at": str(checkpoint_doc.get("created_at") or ""),
             "prev_hash": ph, "sig_algo": WATCH_VERIFY_SIG_ALGO}
    entry["hash"] = _genesis_attest_head_history_checkpoint_history_hash(entry)
    entry["sig"] = _genesis_attest_head_history_checkpoint_history_signature(sec, entry)
    return entry


def read_genesis_attest_head_history_checkpoint_history(history_path: str | Path) -> list[dict]:
    p = Path(history_path)
    rows = []
    for ln in p.read_text(encoding="utf-8").splitlines():
        if ln.strip():
            rows.append(json.loads(ln))
    return rows


def append_genesis_attest_head_history_checkpoint_history(history_path: str | Path, checkpoint_doc: dict,
                                                         secret: str) -> dict:
    hp = Path(history_path)
    hp.parent.mkdir(parents=True, exist_ok=True)
    rows: list[dict] = []
    if hp.exists():
        try:
            rows = read_genesis_attest_head_history_checkpoint_history(hp)
        except (OSError, ValueError):
            raise ValueError("回执历史链头历史检查点历史包含无法解析的 JSON 行，拒绝追加")
        for i, r in enumerate(rows):
            if not isinstance(r, dict) or r.get("hseq") != i + 1:
                raise ValueError("回执历史链头历史检查点历史格式异常（hseq 不连续），拒绝追加")
    if rows:
        last = rows[-1]
        if _genesis_attest_head_history_checkpoint_content_key(last) == _genesis_attest_head_history_checkpoint_content_key(checkpoint_doc):
            return {"path": str(hp), "appended": False, "hseq": int(last.get("hseq") or 0),
                    "hash": str(last.get("hash") or ""), "entries": len(rows)}
        hseq = len(rows) + 1
        prev_hash = str(last.get("hash") or "")
    else:
        hseq = 1
        prev_hash = "0" * 64
    entry = build_genesis_attest_head_history_checkpoint_history_entry(checkpoint_doc, secret, hseq, prev_hash)
    with open(hp, "a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return {"path": str(hp), "appended": True, "hseq": hseq,
            "hash": entry["hash"], "entries": len(rows) + 1}


def verify_genesis_attest_head_history_checkpoint_history(history_path: str | Path,
                                                          checkpoint_result: dict | None = None,
                                                          secret: str = "", keys: dict | None = None,
                                                          genesis_pin: str = "") -> dict:
    p = Path(history_path)
    gpin = str(genesis_pin or "").strip().lower()
    out = {"path": str(p), "present": p.exists(), "valid": False, "format_valid": False,
           "chain_valid": False, "signature_status": "none", "entries": 0,
           "hseq_last": 0, "head_hash": "", "first_hash": "", "reasons": [],
           "checkpoint_recorded": False, "checkpoint_is_latest": False, "latest": None,
           "checkpoint_state": "", "genesis_pin": gpin,
           "genesis_pin_state": ("missing" if gpin else "none"), "state": "missing"}
    if not out["present"]:
        return out
    try:
        rows = read_genesis_attest_head_history_checkpoint_history(p)
    except (OSError, ValueError):
        out["reasons"] = ["CHECKPOINT_HISTORY_UNPARSABLE"]
        if gpin:
            out["genesis_pin_state"] = "invalid"
        out["state"] = "invalid"
        return out
    if not rows:
        out["reasons"] = ["CHECKPOINT_HISTORY_EMPTY"]
        if gpin:
            out["genesis_pin_state"] = "invalid"
        out["state"] = "invalid"
        return out
    fmt: list[str] = []
    chain: list[str] = []
    sigs: list[str] = []
    expected_prev = "0" * 64
    for i, r in enumerate(rows):
        if not isinstance(r, dict):
            fmt.append("ENTRY_NOT_OBJECT")
            continue
        if r.get("version") != GENESIS_ATTEST_HEAD_HISTORY_CHECKPOINT_HISTORY_VERSION:
            fmt.append("ENTRY_VERSION_INVALID")
        if r.get("kind") != GENESIS_ATTEST_HEAD_HISTORY_CHECKPOINT_HISTORY_KIND:
            fmt.append("ENTRY_KIND_INVALID")
        if r.get("hseq") != i + 1 or isinstance(r.get("hseq"), bool):
            chain.append("HSEQ_GAP")
        if str(r.get("prev_hash") or "") != expected_prev:
            chain.append("PREV_HASH_MISMATCH")
        hs = str(r.get("hash") or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", hs) or hs != _genesis_attest_head_history_checkpoint_history_hash(r):
            chain.append("HASH_MISMATCH")
        expected_prev = hs if re.fullmatch(r"[0-9a-f]{64}", hs) else ""
        for k in ("cp_hseq", "cp_entries"):
            v = r.get(k)
            if not isinstance(v, int) or isinstance(v, bool) or v < 1:
                fmt.append("ENTRY_" + k.upper() + "_INVALID")
        for k in ("head_hash", "first_hash", "cp_sig"):
            if not re.fullmatch(r"[0-9a-f]{64}", str(r.get(k) or "").strip().lower()):
                fmt.append("ENTRY_" + k.upper() + "_INVALID")
        if not str(r.get("cp_key_id") or "").strip():
            fmt.append("ENTRY_CP_KEY_ID_MISSING")
        if not isinstance(r.get("cp_created_at"), str):
            fmt.append("ENTRY_CP_CREATED_AT_INVALID")
        if r.get("sig_algo") != WATCH_VERIFY_SIG_ALGO:
            fmt.append("ENTRY_SIG_ALGO_INVALID")
        sig = r.get("sig")
        if not isinstance(sig, str) or not sig.strip():
            sigs.append("invalid")
            out["reasons"].append("ENTRY_UNSIGNED")
            continue
        sig = sig.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", sig):
            sigs.append("invalid")
            out["reasons"].append("ENTRY_SIG_FORMAT_INVALID")
            continue
        kd = keys or {}
        if kd:
            kid = str(r.get("cp_key_id") or "")
            if kid and kid in kd:
                sec = kd[kid]
            else:
                sigs.append("key_unknown")
                continue
        else:
            sec = str(secret or "")
        if not sec:
            sigs.append("unverified")
            continue
        if hmac.compare_digest(sig, _genesis_attest_head_history_checkpoint_history_signature(sec, r)):
            sigs.append("valid")
        else:
            sigs.append("invalid")
            out["reasons"].append("ENTRY_SIG_MISMATCH")
    out["entries"] = len(rows)
    _first = rows[0] if isinstance(rows[0], dict) else {}
    out["first_hash"] = str(_first.get("hash") or "")
    last = rows[-1] if isinstance(rows[-1], dict) else {}
    out["latest"] = last
    out["hseq_last"] = int(last.get("hseq") or 0) if isinstance(last.get("hseq"), int) else 0
    out["head_hash"] = str(last.get("hash") or "")
    out["format_valid"] = not fmt
    out["chain_valid"] = not chain
    out["reasons"].extend(fmt + chain)
    if fmt:
        out["signature_status"] = "invalid"
        if gpin:
            out["genesis_pin_state"] = "invalid"
        out["state"] = "invalid"
        return out
    if chain:
        out["signature_status"] = "invalid"
        if gpin:
            out["genesis_pin_state"] = "chain_broken"
        out["state"] = "chain_broken"
        return out
    if "invalid" in sigs:
        out["signature_status"] = "invalid"
        if gpin:
            out["genesis_pin_state"] = "signature_invalid"
        out["state"] = "signature_invalid"
        return out
    if "key_unknown" in sigs:
        out["signature_status"] = "key_unknown"
        if gpin:
            out["genesis_pin_state"] = "key_unknown"
        out["state"] = "key_unknown"
        return out
    if "unverified" in sigs:
        out["signature_status"] = "unverified"
        if gpin:
            out["genesis_pin_state"] = "signature_unverified"
        out["state"] = "signature_unverified"
        return out
    out["signature_status"] = "valid"
    out["valid"] = True
    if gpin:
        out["genesis_pin_state"] = "ok" if out["first_hash"] == gpin else "mismatch"
        if out["genesis_pin_state"] == "mismatch":
            out["valid"] = False
            out["state"] = "genesis_mismatch"
            return out
    if checkpoint_result is not None:
        cstate = str(checkpoint_result.get("state") or _genesis_attest_head_history_checkpoint_state(checkpoint_result))
        out["checkpoint_state"] = cstate
        if cstate != "ok" or not checkpoint_result.get("valid"):
            out["valid"] = False
            out["state"] = "checkpoint_invalid"
            return out
        cur_key = _genesis_attest_head_history_checkpoint_content_key(checkpoint_result)
        keyset = [_genesis_attest_head_history_checkpoint_content_key(r) for r in rows if isinstance(r, dict)]
        out["checkpoint_recorded"] = cur_key in keyset
        out["checkpoint_is_latest"] = bool(keyset) and keyset[-1] == cur_key
        if not out["checkpoint_recorded"]:
            out["valid"] = False
            out["state"] = "checkpoint_not_recorded"
            return out
        if not out["checkpoint_is_latest"]:
            out["valid"] = False
            out["state"] = "checkpoint_not_latest"
            return out
    out["state"] = "ok"
    return out

GENESIS_PIN_BUNDLE_VERSION = 1
GENESIS_PIN_BUNDLE_KIND = "llm-genesis-pin-bundle"


def _genesis_pin_bundle_signature(secret: str, raw: dict) -> str:
    body = {k: v for k, v in raw.items() if k != "sig"}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hmac.new(str(secret).encode("utf-8"), msg, hashlib.sha256).hexdigest()


def build_genesis_pin_bundle(history_result: dict, head_history_result: dict,
                             checkpoint_history_result: dict, secret: str,
                             key_id: str = "genesis") -> dict:
    pins: list[str] = []
    for label, res, key in (("回执历史", history_result, "history_genesis"),
                            ("回执历史链头历史", head_history_result, "head_history_genesis"),
                            ("回执历史链头历史检查点历史", checkpoint_history_result,
                             "checkpoint_history_genesis")):
        if not isinstance(res, dict) or res.get("state") != "ok" or not res.get("valid"):
            raise ValueError(f"创世指纹清单需要{label}账本校验通过（state=ok）")
        fh = str(res.get("first_hash") or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", fh):
            raise ValueError(f"创世指纹清单 {key} 必须是 64 位十六进制 SHA-256 值")
        pins.append(fh)
    kid = str(key_id or "").strip()
    sec = str(secret or "")
    if not kid:
        raise ValueError("创世指纹清单 key_id 不能为空")
    if not sec:
        raise ValueError("创世指纹清单签名密钥不能为空")
    raw = {"version": GENESIS_PIN_BUNDLE_VERSION, "kind": GENESIS_PIN_BUNDLE_KIND,
           "created_at": _now(), "history_genesis": pins[0],
           "head_history_genesis": pins[1], "checkpoint_history_genesis": pins[2],
           "key_id": kid, "sig_algo": WATCH_VERIFY_SIG_ALGO, "sig": ""}
    raw["sig"] = _genesis_pin_bundle_signature(sec, raw)
    return raw


def verify_genesis_pin_bundle(bundle_path: str | Path, secret: str = "",
                              keys: dict | None = None) -> dict:
    p = Path(bundle_path)
    out = {"path": str(p), "present": p.exists(), "valid": False, "format_valid": False,
           "version": None, "kind": "", "created_at": "", "history_genesis": "",
           "head_history_genesis": "", "checkpoint_history_genesis": "",
           "key_id": "", "sig_algo": "", "signature_status": "none", "reasons": [],
           "sig": "", "state": "missing"}
    if not out["present"]:
        return out
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        out["reasons"].append("PIN_BUNDLE_JSON_INVALID")
        out["state"] = "invalid"
        return out
    if not isinstance(raw, dict):
        out["reasons"].append("PIN_BUNDLE_JSON_INVALID")
        out["state"] = "invalid"
        return out
    fmt: list[str] = []
    if raw.get("version") != GENESIS_PIN_BUNDLE_VERSION or isinstance(raw.get("version"), bool):
        fmt.append("PIN_BUNDLE_VERSION_INVALID")
    else:
        out["version"] = raw.get("version")
    kind = raw.get("kind")
    if isinstance(kind, str) and kind == GENESIS_PIN_BUNDLE_KIND:
        out["kind"] = kind
    else:
        fmt.append("PIN_BUNDLE_KIND_INVALID")
    ca = raw.get("created_at")
    if isinstance(ca, str) and ca.strip():
        out["created_at"] = ca
    else:
        fmt.append("PIN_BUNDLE_CREATED_AT_MISSING")
    for k in ("history_genesis", "head_history_genesis", "checkpoint_history_genesis"):
        v = str(raw.get(k) or "").strip().lower()
        if re.fullmatch(r"[0-9a-f]{64}", v):
            out[k] = v
        else:
            fmt.append("PIN_BUNDLE_" + k.upper() + "_INVALID")
    kid = raw.get("key_id")
    if isinstance(kid, str) and kid.strip():
        out["key_id"] = kid.strip()
    else:
        fmt.append("PIN_BUNDLE_KEY_ID_MISSING")
    sa = raw.get("sig_algo")
    if isinstance(sa, str) and sa == WATCH_VERIFY_SIG_ALGO:
        out["sig_algo"] = sa
    else:
        fmt.append("PIN_BUNDLE_SIG_ALGO_INVALID")
    out["sig"] = str(raw.get("sig") or "").strip().lower()
    out["format_valid"] = not fmt
    out["reasons"] = list(fmt)
    sig = raw.get("sig")
    if not isinstance(sig, str) or not sig.strip():
        out["signature_status"] = "unsigned"
        out["state"] = "unsigned" if out["format_valid"] else "invalid"
        return out
    if not re.fullmatch(r"[0-9a-f]{64}", sig):
        out["signature_status"] = "invalid"
        out["reasons"].append("SIG_FORMAT_INVALID")
        out["state"] = "invalid"
        return out
    kd = keys or {}
    if kd:
        if out["key_id"] and out["key_id"] in kd:
            sec = kd[out["key_id"]]
        elif not out["key_id"] and len(kd) == 1:
            sec = next(iter(kd.values()))
        else:
            out["signature_status"] = "key_unknown"
            out["reasons"].append("KEY_UNKNOWN")
            out["state"] = "key_unknown" if out["format_valid"] else "invalid"
            return out
    else:
        sec = str(secret or "")
    if not sec:
        out["signature_status"] = "unverified"
        out["state"] = "signature_unverified" if out["format_valid"] else "invalid"
        return out
    if hmac.compare_digest(out["sig"], _genesis_pin_bundle_signature(sec, raw)):
        out["signature_status"] = "valid"
    else:
        out["signature_status"] = "invalid"
        out["reasons"].append("SIG_MISMATCH")
        out["state"] = "signature_invalid" if out["format_valid"] else "invalid"
        return out
    if not out["format_valid"]:
        out["state"] = "invalid"
        return out
    out["valid"] = True
    out["state"] = "ok"
    return out


GENESIS_PIN_BUNDLE_HISTORY_VERSION = 1
GENESIS_PIN_BUNDLE_HISTORY_KIND = "llm-genesis-pin-bundle-history"


def _genesis_pin_bundle_history_hash(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k not in ("hash", "sig")}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(msg).hexdigest()


def _genesis_pin_bundle_history_signature(secret: str, entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "sig"}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hmac.new(str(secret).encode("utf-8"), msg, hashlib.sha256).hexdigest()


def _genesis_pin_bundle_content_key(d: dict | None) -> tuple:
    d = d or {}
    kid = str(d.get("bundle_key_id") if "bundle_key_id" in d else d.get("key_id") or "").strip()
    return (kid, str(d.get("history_genesis") or "").strip().lower(),
            str(d.get("head_history_genesis") or "").strip().lower(),
            str(d.get("checkpoint_history_genesis") or "").strip().lower())


def build_genesis_pin_bundle_history_entry(pin_doc: dict, secret: str, hseq: int,
                                           prev_hash: str = "") -> dict:
    if not isinstance(pin_doc, dict):
        raise ValueError("创世指纹清单历史需要清单对象")
    if pin_doc.get("version") != GENESIS_PIN_BUNDLE_VERSION \
            or pin_doc.get("kind") != GENESIS_PIN_BUNDLE_KIND:
        raise ValueError("创世指纹清单 version/kind 无效")
    sig = str(pin_doc.get("sig") or "").strip().lower()
    kid = str(pin_doc.get("key_id") or "").strip()
    pins = []
    for k in ("history_genesis", "head_history_genesis", "checkpoint_history_genesis"):
        v = str(pin_doc.get(k) or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", v):
            raise ValueError(f"创世指纹清单历史 {k} 必须是 64 位十六进制 SHA-256 值")
        pins.append(v)
    if not re.fullmatch(r"[0-9a-f]{64}", sig) or not kid:
        raise ValueError("创世指纹清单字段不完整（sig/key_id）")
    sec = str(secret or "")
    if not sec:
        raise ValueError("创世指纹清单历史签名密钥不能为空")
    if not isinstance(hseq, int) or isinstance(hseq, bool) or hseq < 1:
        raise ValueError("创世指纹清单历史 hseq 必须为正整数")
    ph = str(prev_hash or "")
    if hseq == 1:
        ph = ph or ("0" * 64)
    if not re.fullmatch(r"[0-9a-f]{64}", ph):
        raise ValueError("创世指纹清单历史 prev_hash 必须是 64 位十六进制 SHA-256 值")
    entry = {"version": GENESIS_PIN_BUNDLE_HISTORY_VERSION,
             "kind": GENESIS_PIN_BUNDLE_HISTORY_KIND, "hseq": hseq, "timestamp": _now(),
             "bundle_key_id": kid, "bundle_sig": sig,
             "bundle_created_at": str(pin_doc.get("created_at") or ""),
             "history_genesis": pins[0], "head_history_genesis": pins[1],
             "checkpoint_history_genesis": pins[2],
             "prev_hash": ph, "sig_algo": WATCH_VERIFY_SIG_ALGO}
    entry["hash"] = _genesis_pin_bundle_history_hash(entry)
    entry["sig"] = _genesis_pin_bundle_history_signature(sec, entry)
    return entry


def read_genesis_pin_bundle_history(history_path: str | Path) -> list[dict]:
    p = Path(history_path)
    rows = []
    for ln in p.read_text(encoding="utf-8").splitlines():
        if ln.strip():
            rows.append(json.loads(ln))
    return rows


def append_genesis_pin_bundle_history(history_path: str | Path, pin_doc: dict,
                                      secret: str) -> dict:
    hp = Path(history_path)
    hp.parent.mkdir(parents=True, exist_ok=True)
    rows: list[dict] = []
    if hp.exists():
        try:
            rows = read_genesis_pin_bundle_history(hp)
        except (OSError, ValueError):
            raise ValueError("创世指纹清单历史包含无法解析的 JSON 行，拒绝追加")
        for i, r in enumerate(rows):
            if not isinstance(r, dict) or r.get("hseq") != i + 1:
                raise ValueError("创世指纹清单历史格式异常（hseq 不连续），拒绝追加")
    if rows:
        last = rows[-1]
        if _genesis_pin_bundle_content_key(last) == _genesis_pin_bundle_content_key(pin_doc):
            return {"path": str(hp), "appended": False, "hseq": int(last.get("hseq") or 0),
                    "hash": str(last.get("hash") or ""), "entries": len(rows)}
        hseq = len(rows) + 1
        prev_hash = str(last.get("hash") or "")
    else:
        hseq = 1
        prev_hash = "0" * 64
    entry = build_genesis_pin_bundle_history_entry(pin_doc, secret, hseq, prev_hash)
    with open(hp, "a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return {"path": str(hp), "appended": True, "hseq": hseq,
            "hash": entry["hash"], "entries": len(rows) + 1}


def verify_genesis_pin_bundle_history(history_path: str | Path,
                                      bundle_result: dict | None = None,
                                      secret: str = "", keys: dict | None = None) -> dict:
    p = Path(history_path)
    out = {"path": str(p), "present": p.exists(), "valid": False, "format_valid": False,
           "chain_valid": False, "signature_status": "none", "entries": 0,
           "hseq_last": 0, "head_hash": "", "first_hash": "", "reasons": [],
           "bundle_recorded": False, "bundle_is_latest": False, "latest": None,
           "bundle_state": "", "state": "missing"}
    if not out["present"]:
        return out
    try:
        rows = read_genesis_pin_bundle_history(p)
    except (OSError, ValueError):
        out["reasons"] = ["HISTORY_UNPARSABLE"]
        out["state"] = "invalid"
        return out
    if not rows:
        out["reasons"] = ["HISTORY_EMPTY"]
        out["state"] = "invalid"
        return out
    fmt: list[str] = []
    chain: list[str] = []
    sigs: list[str] = []
    expected_prev = "0" * 64
    for i, r in enumerate(rows):
        if not isinstance(r, dict):
            fmt.append("ENTRY_NOT_OBJECT")
            continue
        if r.get("version") != GENESIS_PIN_BUNDLE_HISTORY_VERSION:
            fmt.append("ENTRY_VERSION_INVALID")
        if r.get("kind") != GENESIS_PIN_BUNDLE_HISTORY_KIND:
            fmt.append("ENTRY_KIND_INVALID")
        if r.get("hseq") != i + 1 or isinstance(r.get("hseq"), bool):
            chain.append("HSEQ_GAP")
        if str(r.get("prev_hash") or "") != expected_prev:
            chain.append("PREV_HASH_MISMATCH")
        hs = str(r.get("hash") or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", hs) or hs != _genesis_pin_bundle_history_hash(r):
            chain.append("HASH_MISMATCH")
        expected_prev = hs if re.fullmatch(r"[0-9a-f]{64}", hs) else ""
        if not re.fullmatch(r"[0-9a-f]{64}", str(r.get("bundle_sig") or "").strip().lower()):
            fmt.append("ENTRY_BUNDLE_SIG_INVALID")
        if not str(r.get("bundle_key_id") or "").strip():
            fmt.append("ENTRY_BUNDLE_KEY_ID_MISSING")
        if not isinstance(r.get("bundle_created_at"), str):
            fmt.append("ENTRY_BUNDLE_CREATED_AT_INVALID")
        for k in ("history_genesis", "head_history_genesis", "checkpoint_history_genesis"):
            if not re.fullmatch(r"[0-9a-f]{64}", str(r.get(k) or "").strip().lower()):
                fmt.append("ENTRY_" + k.upper() + "_INVALID")
        if r.get("sig_algo") != WATCH_VERIFY_SIG_ALGO:
            fmt.append("ENTRY_SIG_ALGO_INVALID")
        sig = r.get("sig")
        if not isinstance(sig, str) or not sig.strip():
            sigs.append("invalid")
            out["reasons"].append("ENTRY_UNSIGNED")
            continue
        sig = sig.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", sig):
            sigs.append("invalid")
            out["reasons"].append("ENTRY_SIG_FORMAT_INVALID")
            continue
        kd = keys or {}
        if kd:
            kid = str(r.get("bundle_key_id") or "")
            if kid and kid in kd:
                sec = kd[kid]
            else:
                sigs.append("key_unknown")
                continue
        else:
            sec = str(secret or "")
        if not sec:
            sigs.append("unverified")
            continue
        if hmac.compare_digest(sig, _genesis_pin_bundle_history_signature(sec, r)):
            sigs.append("valid")
        else:
            sigs.append("invalid")
            out["reasons"].append("ENTRY_SIG_MISMATCH")
    out["entries"] = len(rows)
    _first = rows[0] if isinstance(rows[0], dict) else {}
    out["first_hash"] = str(_first.get("hash") or "")
    last = rows[-1] if isinstance(rows[-1], dict) else {}
    out["latest"] = last
    out["hseq_last"] = int(last.get("hseq") or 0) if isinstance(last.get("hseq"), int) else 0
    out["head_hash"] = str(last.get("hash") or "")
    out["format_valid"] = not fmt
    out["chain_valid"] = not chain
    out["reasons"].extend(fmt + chain)
    if fmt:
        out["signature_status"] = "invalid"
        out["state"] = "invalid"
        return out
    if chain:
        out["signature_status"] = "invalid"
        out["state"] = "chain_broken"
        return out
    if "invalid" in sigs:
        out["signature_status"] = "invalid"
        out["state"] = "signature_invalid"
        return out
    if "key_unknown" in sigs:
        out["signature_status"] = "key_unknown"
        out["state"] = "key_unknown"
        return out
    if "unverified" in sigs:
        out["signature_status"] = "unverified"
        out["state"] = "signature_unverified"
        return out
    out["signature_status"] = "valid"
    out["valid"] = True
    if bundle_result is not None:
        bstate = str(bundle_result.get("state") or "")
        out["bundle_state"] = bstate
        if bstate != "ok" or not bundle_result.get("valid"):
            out["valid"] = False
            out["state"] = "bundle_invalid"
            return out
        cur_key = _genesis_pin_bundle_content_key(bundle_result)
        keyset = [_genesis_pin_bundle_content_key(r) for r in rows if isinstance(r, dict)]
        out["bundle_recorded"] = cur_key in keyset
        out["bundle_is_latest"] = bool(keyset) and keyset[-1] == cur_key
        if not out["bundle_recorded"]:
            out["valid"] = False
            out["state"] = "bundle_not_recorded"
            return out
        if not out["bundle_is_latest"]:
            out["valid"] = False
            out["state"] = "bundle_not_latest"
            return out
    out["state"] = "ok"
    return out


GENESIS_PIN_BUNDLE_HISTORY_HEAD_VERSION = 1
GENESIS_PIN_BUNDLE_HISTORY_HEAD_KIND = "llm-genesis-pin-bundle-history-head"


def _genesis_pin_bundle_history_head_signature(secret: str, raw: dict) -> str:
    body = {k: v for k, v in raw.items() if k != "sig"}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hmac.new(str(secret).encode("utf-8"), msg, hashlib.sha256).hexdigest()


def _genesis_pin_bundle_history_head_state(doc: dict | None) -> str:
    if not isinstance(doc, dict) or not doc.get("present"):
        return "missing"
    if not doc.get("format_valid"):
        return "invalid"
    ss = str(doc.get("signature_status") or "")
    return {"valid": "ok", "unsigned": "unsigned", "invalid": "signature_invalid",
            "key_unknown": "key_unknown", "unverified": "signature_unverified"}.get(ss, "invalid")


def build_genesis_pin_bundle_history_head(history_result: dict, secret: str,
                                          key_id: str = "genesis") -> dict:
    if not isinstance(history_result, dict) or history_result.get("state") != "ok" \
            or not history_result.get("valid"):
        raise ValueError("创世指纹清单历史链头需要账本校验通过（state=ok）")
    hseq = history_result.get("hseq_last")
    entries = history_result.get("entries")
    hh = str(history_result.get("head_hash") or "").strip().lower()
    fh = str(history_result.get("first_hash") or "").strip().lower()
    kid = str(key_id or "").strip()
    sec = str(secret or "")
    if not isinstance(hseq, int) or isinstance(hseq, bool) or hseq < 1 \
            or not isinstance(entries, int) or isinstance(entries, bool) or entries < 1:
        raise ValueError("创世指纹清单历史链头 hseq/entries 必须为正整数")
    if not re.fullmatch(r"[0-9a-f]{64}", hh) or not re.fullmatch(r"[0-9a-f]{64}", fh):
        raise ValueError("创世指纹清单历史链头 head_hash/first_hash 必须是 64 位十六进制 SHA-256 值")
    if not kid:
        raise ValueError("创世指纹清单历史链头 key_id 不能为空")
    if not sec:
        raise ValueError("创世指纹清单历史链头签名密钥不能为空")
    raw = {"version": GENESIS_PIN_BUNDLE_HISTORY_HEAD_VERSION,
           "kind": GENESIS_PIN_BUNDLE_HISTORY_HEAD_KIND, "created_at": _now(),
           "hseq": hseq, "entries": entries, "head_hash": hh, "first_hash": fh,
           "key_id": kid, "sig_algo": WATCH_VERIFY_SIG_ALGO, "sig": ""}
    raw["sig"] = _genesis_pin_bundle_history_head_signature(sec, raw)
    return raw


def load_genesis_pin_bundle_history_head(head_path: str | Path, secret: str = "",
                                         keys: dict | None = None) -> dict:
    p = Path(head_path)
    out = {"path": str(p), "present": p.exists(), "valid": False, "format_valid": False,
           "version": None, "kind": "", "created_at": "", "hseq": None, "entries": None,
           "head_hash": "", "first_hash": "", "key_id": "", "sig_algo": "",
           "signature_status": "none", "reasons": [], "sig": ""}
    if not out["present"]:
        return out
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        out["reasons"].append("HEAD_JSON_INVALID")
        return out
    if not isinstance(raw, dict):
        out["reasons"].append("HEAD_JSON_INVALID")
        return out
    fmt: list[str] = []
    if raw.get("version") != GENESIS_PIN_BUNDLE_HISTORY_HEAD_VERSION or isinstance(raw.get("version"), bool):
        fmt.append("HEAD_VERSION_INVALID")
    else:
        out["version"] = raw.get("version")
    kind = raw.get("kind")
    if isinstance(kind, str) and kind == GENESIS_PIN_BUNDLE_HISTORY_HEAD_KIND:
        out["kind"] = kind
    else:
        fmt.append("HEAD_KIND_INVALID")
    ca = raw.get("created_at")
    if isinstance(ca, str) and ca.strip():
        out["created_at"] = ca
    else:
        fmt.append("HEAD_CREATED_AT_MISSING")
    for k in ("hseq", "entries"):
        v = raw.get(k)
        if isinstance(v, int) and not isinstance(v, bool) and v >= 1:
            out[k] = v
        else:
            fmt.append("HEAD_" + k.upper() + "_INVALID")
    for k in ("head_hash", "first_hash"):
        v = str(raw.get(k) or "").strip().lower()
        if re.fullmatch(r"[0-9a-f]{64}", v):
            out[k] = v
        else:
            fmt.append("HEAD_" + k.upper() + "_INVALID")
    kid = raw.get("key_id")
    if isinstance(kid, str) and kid.strip():
        out["key_id"] = kid.strip()
    else:
        fmt.append("HEAD_KEY_ID_MISSING")
    sa = raw.get("sig_algo")
    if isinstance(sa, str) and sa == WATCH_VERIFY_SIG_ALGO:
        out["sig_algo"] = sa
    else:
        fmt.append("HEAD_SIG_ALGO_INVALID")
    out["sig"] = str(raw.get("sig") or "").strip().lower()
    out["format_valid"] = not fmt
    out["reasons"] = list(fmt)
    sig = raw.get("sig")
    if not isinstance(sig, str) or not sig.strip():
        out["signature_status"] = "unsigned"
        return out
    if not re.fullmatch(r"[0-9a-f]{64}", sig):
        out["signature_status"] = "invalid"
        out["reasons"].append("SIG_FORMAT_INVALID")
        return out
    kd = keys or {}
    if kd:
        if out["key_id"] and out["key_id"] in kd:
            sec = kd[out["key_id"]]
        elif not out["key_id"] and len(kd) == 1:
            sec = next(iter(kd.values()))
        else:
            out["signature_status"] = "key_unknown"
            out["reasons"].append("KEY_UNKNOWN")
            return out
    else:
        sec = str(secret or "")
    if not sec:
        out["signature_status"] = "unverified"
        return out
    if hmac.compare_digest(out["sig"], _genesis_pin_bundle_history_head_signature(sec, raw)):
        out["signature_status"] = "valid"
    else:
        out["signature_status"] = "invalid"
        out["reasons"].append("SIG_MISMATCH")
    out["valid"] = bool(out["format_valid"] and out["signature_status"] == "valid")
    return out


def verify_genesis_pin_bundle_history_head(head_path: str | Path, history_result: dict,
                                           secret: str = "", keys: dict | None = None) -> dict:
    out = load_genesis_pin_bundle_history_head(head_path, secret, keys)
    out["state"] = _genesis_pin_bundle_history_head_state(out)
    hres = history_result or {}
    out["history_state"] = str(hres.get("state") or "")
    out["mismatches"] = []
    if out["state"] != "ok":
        return out
    if out["history_state"] != "ok" or not hres.get("valid"):
        out["valid"] = False
        out["state"] = "history_invalid"
        return out
    mm: list[str] = []
    if out.get("hseq") != hres.get("hseq_last"):
        mm.append("hseq")
    if out.get("entries") != hres.get("entries"):
        mm.append("entries")
    if str(out.get("head_hash") or "") != str(hres.get("head_hash") or ""):
        mm.append("head_hash")
    if str(out.get("first_hash") or "") != str(hres.get("first_hash") or ""):
        mm.append("first_hash")
    out["mismatches"] = mm
    if mm:
        out["valid"] = False
        out["state"] = "head_mismatch"
        return out
    out["state"] = "ok"
    return out


GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_VERSION = 1
GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_KIND = "llm-genesis-pin-bundle-history-head-history"


def _genesis_pin_bundle_history_head_history_hash(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k not in ("hash", "sig")}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(msg).hexdigest()


def _genesis_pin_bundle_history_head_history_signature(secret: str, entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "sig"}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hmac.new(str(secret).encode("utf-8"), msg, hashlib.sha256).hexdigest()


def _genesis_pin_bundle_history_head_content_key(d: dict | None) -> tuple:
    d = d or {}
    kid = str(d.get("head_key_id") if "head_key_id" in d else d.get("key_id") or "").strip()
    hseq = d.get("ledger_hseq") if "ledger_hseq" in d else d.get("hseq")
    entries = d.get("ledger_entries") if "ledger_entries" in d else d.get("entries")
    hh = str(d.get("ledger_head_hash") if "ledger_head_hash" in d else d.get("head_hash") or "").strip().lower()
    fh = str(d.get("ledger_first_hash") if "ledger_first_hash" in d else d.get("first_hash") or "").strip().lower()
    return (kid, hseq, entries, hh, fh)


def build_genesis_pin_bundle_history_head_history_entry(head_doc: dict, secret: str, hseq: int,
                                                        prev_hash: str = "") -> dict:
    if not isinstance(head_doc, dict):
        raise ValueError("创世指纹清单历史链头历史需要链头对象")
    if head_doc.get("version") != GENESIS_PIN_BUNDLE_HISTORY_HEAD_VERSION \
            or head_doc.get("kind") != GENESIS_PIN_BUNDLE_HISTORY_HEAD_KIND:
        raise ValueError("创世指纹清单历史链头 version/kind 无效")
    sig = str(head_doc.get("sig") or "").strip().lower()
    kid = str(head_doc.get("key_id") or "").strip()
    if not re.fullmatch(r"[0-9a-f]{64}", sig) or not kid:
        raise ValueError("创世指纹清单历史链头字段不完整（sig/key_id）")
    lhseq = head_doc.get("hseq"); lentries = head_doc.get("entries")
    if not isinstance(lhseq, int) or isinstance(lhseq, bool) or lhseq < 1 \
            or not isinstance(lentries, int) or isinstance(lentries, bool) or lentries < 1:
        raise ValueError("创世指纹清单历史链头 hseq/entries 必须为正整数")
    hh = str(head_doc.get("head_hash") or "").strip().lower()
    fh = str(head_doc.get("first_hash") or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", hh) or not re.fullmatch(r"[0-9a-f]{64}", fh):
        raise ValueError("创世指纹清单历史链头 head_hash/first_hash 必须是 64 位十六进制 SHA-256 值")
    sec = str(secret or "")
    if not sec:
        raise ValueError("创世指纹清单历史链头历史签名密钥不能为空")
    if not isinstance(hseq, int) or isinstance(hseq, bool) or hseq < 1:
        raise ValueError("创世指纹清单历史链头历史 hseq 必须为正整数")
    ph = str(prev_hash or "")
    if hseq == 1:
        ph = ph or ("0" * 64)
    if not re.fullmatch(r"[0-9a-f]{64}", ph):
        raise ValueError("创世指纹清单历史链头历史 prev_hash 必须是 64 位十六进制 SHA-256 值")
    entry = {"version": GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_VERSION,
             "kind": GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_KIND,
             "hseq": hseq, "timestamp": _now(),
             "head_key_id": kid, "head_sig": sig,
             "head_created_at": str(head_doc.get("created_at") or ""),
             "ledger_hseq": lhseq, "ledger_entries": lentries,
             "ledger_head_hash": hh, "ledger_first_hash": fh,
             "prev_hash": ph, "sig_algo": WATCH_VERIFY_SIG_ALGO}
    entry["hash"] = _genesis_pin_bundle_history_head_history_hash(entry)
    entry["sig"] = _genesis_pin_bundle_history_head_history_signature(sec, entry)
    return entry


def read_genesis_pin_bundle_history_head_history(history_path: str | Path) -> list[dict]:
    p = Path(history_path)
    rows = []
    for ln in p.read_text(encoding="utf-8").splitlines():
        if ln.strip():
            rows.append(json.loads(ln))
    return rows


def append_genesis_pin_bundle_history_head_history(history_path: str | Path, head_doc: dict,
                                                   secret: str) -> dict:
    hp = Path(history_path)
    hp.parent.mkdir(parents=True, exist_ok=True)
    rows: list[dict] = []
    if hp.exists():
        try:
            rows = read_genesis_pin_bundle_history_head_history(hp)
        except (OSError, ValueError):
            raise ValueError("创世指纹清单历史链头历史包含无法解析的 JSON 行，拒绝追加")
        for i, r in enumerate(rows):
            if not isinstance(r, dict) or r.get("hseq") != i + 1:
                raise ValueError("创世指纹清单历史链头历史格式异常（hseq 不连续），拒绝追加")
    if rows:
        last = rows[-1]
        if _genesis_pin_bundle_history_head_content_key(last) == _genesis_pin_bundle_history_head_content_key(head_doc):
            return {"path": str(hp), "appended": False, "hseq": int(last.get("hseq") or 0),
                    "hash": str(last.get("hash") or ""), "entries": len(rows)}
        hseq = len(rows) + 1
        prev_hash = str(last.get("hash") or "")
    else:
        hseq = 1
        prev_hash = "0" * 64
    entry = build_genesis_pin_bundle_history_head_history_entry(head_doc, secret, hseq, prev_hash)
    with open(hp, "a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return {"path": str(hp), "appended": True, "hseq": hseq,
            "hash": entry["hash"], "entries": len(rows) + 1}


def verify_genesis_pin_bundle_history_head_history(history_path: str | Path,
                                                   head_result: dict | None = None,
                                                   secret: str = "", keys: dict | None = None) -> dict:
    p = Path(history_path)
    out = {"path": str(p), "present": p.exists(), "valid": False, "format_valid": False,
           "chain_valid": False, "signature_status": "none", "entries": 0,
           "hseq_last": 0, "head_hash": "", "first_hash": "", "reasons": [],
           "head_recorded": False, "head_is_latest": False, "latest": None,
           "head_state": "", "state": "missing"}
    if not out["present"]:
        return out
    try:
        rows = read_genesis_pin_bundle_history_head_history(p)
    except (OSError, ValueError):
        out["reasons"] = ["HISTORY_UNPARSABLE"]
        out["state"] = "invalid"
        return out
    if not rows:
        out["reasons"] = ["HISTORY_EMPTY"]
        out["state"] = "invalid"
        return out
    fmt: list[str] = []
    chain: list[str] = []
    sigs: list[str] = []
    expected_prev = "0" * 64
    for i, r in enumerate(rows):
        if not isinstance(r, dict):
            fmt.append("ENTRY_NOT_OBJECT")
            continue
        if r.get("version") != GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_VERSION:
            fmt.append("ENTRY_VERSION_INVALID")
        if r.get("kind") != GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_KIND:
            fmt.append("ENTRY_KIND_INVALID")
        if r.get("hseq") != i + 1 or isinstance(r.get("hseq"), bool):
            chain.append("HSEQ_GAP")
        if str(r.get("prev_hash") or "") != expected_prev:
            chain.append("PREV_HASH_MISMATCH")
        hs = str(r.get("hash") or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", hs) or hs != _genesis_pin_bundle_history_head_history_hash(r):
            chain.append("HASH_MISMATCH")
        expected_prev = hs if re.fullmatch(r"[0-9a-f]{64}", hs) else ""
        if not re.fullmatch(r"[0-9a-f]{64}", str(r.get("head_sig") or "").strip().lower()):
            fmt.append("ENTRY_HEAD_SIG_INVALID")
        if not str(r.get("head_key_id") or "").strip():
            fmt.append("ENTRY_HEAD_KEY_ID_MISSING")
        if not isinstance(r.get("head_created_at"), str):
            fmt.append("ENTRY_HEAD_CREATED_AT_INVALID")
        for k in ("ledger_hseq", "ledger_entries"):
            v = r.get(k)
            if not isinstance(v, int) or isinstance(v, bool) or v < 1:
                fmt.append("ENTRY_" + k.upper() + "_INVALID")
        for k in ("ledger_head_hash", "ledger_first_hash"):
            if not re.fullmatch(r"[0-9a-f]{64}", str(r.get(k) or "").strip().lower()):
                fmt.append("ENTRY_" + k.upper() + "_INVALID")
        if r.get("sig_algo") != WATCH_VERIFY_SIG_ALGO:
            fmt.append("ENTRY_SIG_ALGO_INVALID")
        sig = r.get("sig")
        if not isinstance(sig, str) or not sig.strip():
            sigs.append("invalid")
            out["reasons"].append("ENTRY_UNSIGNED")
            continue
        sig = sig.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", sig):
            sigs.append("invalid")
            out["reasons"].append("ENTRY_SIG_FORMAT_INVALID")
            continue
        kd = keys or {}
        if kd:
            kid = str(r.get("head_key_id") or "")
            if kid and kid in kd:
                sec = kd[kid]
            else:
                sigs.append("key_unknown")
                continue
        else:
            sec = str(secret or "")
        if not sec:
            sigs.append("unverified")
            continue
        if hmac.compare_digest(sig, _genesis_pin_bundle_history_head_history_signature(sec, r)):
            sigs.append("valid")
        else:
            sigs.append("invalid")
            out["reasons"].append("ENTRY_SIG_MISMATCH")
    out["entries"] = len(rows)
    _first = rows[0] if isinstance(rows[0], dict) else {}
    out["first_hash"] = str(_first.get("hash") or "")
    last = rows[-1] if isinstance(rows[-1], dict) else {}
    out["latest"] = last
    out["hseq_last"] = int(last.get("hseq") or 0) if isinstance(last.get("hseq"), int) else 0
    out["head_hash"] = str(last.get("hash") or "")
    out["format_valid"] = not fmt
    out["chain_valid"] = not chain
    out["reasons"].extend(fmt + chain)
    if fmt:
        out["signature_status"] = "invalid"
        out["state"] = "invalid"
        return out
    if chain:
        out["signature_status"] = "invalid"
        out["state"] = "chain_broken"
        return out
    if "invalid" in sigs:
        out["signature_status"] = "invalid"
        out["state"] = "signature_invalid"
        return out
    if "key_unknown" in sigs:
        out["signature_status"] = "key_unknown"
        out["state"] = "key_unknown"
        return out
    if "unverified" in sigs:
        out["signature_status"] = "unverified"
        out["state"] = "signature_unverified"
        return out
    out["signature_status"] = "valid"
    out["valid"] = True
    if head_result is not None:
        hstate = str(head_result.get("state") or "")
        out["head_state"] = hstate
        if hstate != "ok" or not head_result.get("valid"):
            out["valid"] = False
            out["state"] = "head_invalid"
            return out
        cur_key = _genesis_pin_bundle_history_head_content_key(head_result)
        keyset = [_genesis_pin_bundle_history_head_content_key(r) for r in rows if isinstance(r, dict)]
        out["head_recorded"] = cur_key in keyset
        out["head_is_latest"] = bool(keyset) and keyset[-1] == cur_key
        if not out["head_recorded"]:
            out["valid"] = False
            out["state"] = "head_not_recorded"
            return out
        if not out["head_is_latest"]:
            out["valid"] = False
            out["state"] = "head_not_latest"
            return out
    out["state"] = "ok"
    return out


GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_VERSION = 1
GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_KIND = "llm-genesis-pin-bundle-history-head-history-head"


def _genesis_pin_bundle_history_head_history_head_signature(secret: str, raw: dict) -> str:
    body = {k: v for k, v in raw.items() if k != "sig"}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hmac.new(str(secret).encode("utf-8"), msg, hashlib.sha256).hexdigest()


def _genesis_pin_bundle_history_head_history_head_state(doc: dict | None) -> str:
    if not isinstance(doc, dict) or not doc.get("present"):
        return "missing"
    if not doc.get("format_valid"):
        return "invalid"
    ss = str(doc.get("signature_status") or "")
    return {"valid": "ok", "unsigned": "unsigned", "invalid": "signature_invalid",
            "key_unknown": "key_unknown", "unverified": "signature_unverified"}.get(ss, "invalid")


def build_genesis_pin_bundle_history_head_history_head(history_result: dict, secret: str,
                                                       key_id: str = "genesis") -> dict:
    if not isinstance(history_result, dict) or history_result.get("state") != "ok" \
            or not history_result.get("valid"):
        raise ValueError("创世指纹清单历史链头历史链头需要账本校验通过（state=ok）")
    hseq = history_result.get("hseq_last")
    entries = history_result.get("entries")
    hh = str(history_result.get("head_hash") or "").strip().lower()
    fh = str(history_result.get("first_hash") or "").strip().lower()
    kid = str(key_id or "").strip()
    sec = str(secret or "")
    if not isinstance(hseq, int) or isinstance(hseq, bool) or hseq < 1 \
            or not isinstance(entries, int) or isinstance(entries, bool) or entries < 1:
        raise ValueError("创世指纹清单历史链头历史链头 hseq/entries 必须为正整数")
    if not re.fullmatch(r"[0-9a-f]{64}", hh) or not re.fullmatch(r"[0-9a-f]{64}", fh):
        raise ValueError("创世指纹清单历史链头历史链头 head_hash/first_hash 必须是 64 位十六进制 SHA-256 值")
    if not kid:
        raise ValueError("创世指纹清单历史链头历史链头 key_id 不能为空")
    if not sec:
        raise ValueError("创世指纹清单历史链头历史链头签名密钥不能为空")
    raw = {"version": GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_VERSION,
           "kind": GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_KIND, "created_at": _now(),
           "hseq": hseq, "entries": entries, "head_hash": hh, "first_hash": fh,
           "key_id": kid, "sig_algo": WATCH_VERIFY_SIG_ALGO, "sig": ""}
    raw["sig"] = _genesis_pin_bundle_history_head_history_head_signature(sec, raw)
    return raw


def load_genesis_pin_bundle_history_head_history_head(head_path: str | Path, secret: str = "",
                                                      keys: dict | None = None) -> dict:
    p = Path(head_path)
    out = {"path": str(p), "present": p.exists(), "valid": False, "format_valid": False,
           "version": None, "kind": "", "created_at": "", "hseq": None, "entries": None,
           "head_hash": "", "first_hash": "", "key_id": "", "sig_algo": "",
           "signature_status": "none", "reasons": [], "sig": ""}
    if not out["present"]:
        return out
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        out["reasons"].append("HEAD_JSON_INVALID")
        return out
    if not isinstance(raw, dict):
        out["reasons"].append("HEAD_JSON_INVALID")
        return out
    fmt: list[str] = []
    if raw.get("version") != GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_VERSION or isinstance(raw.get("version"), bool):
        fmt.append("HEAD_VERSION_INVALID")
    else:
        out["version"] = raw.get("version")
    kind = raw.get("kind")
    if isinstance(kind, str) and kind == GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_KIND:
        out["kind"] = kind
    else:
        fmt.append("HEAD_KIND_INVALID")
    ca = raw.get("created_at")
    if isinstance(ca, str) and ca.strip():
        out["created_at"] = ca
    else:
        fmt.append("HEAD_CREATED_AT_MISSING")
    for k in ("hseq", "entries"):
        v = raw.get(k)
        if isinstance(v, int) and not isinstance(v, bool) and v >= 1:
            out[k] = v
        else:
            fmt.append("HEAD_" + k.upper() + "_INVALID")
    for k in ("head_hash", "first_hash"):
        v = str(raw.get(k) or "").strip().lower()
        if re.fullmatch(r"[0-9a-f]{64}", v):
            out[k] = v
        else:
            fmt.append("HEAD_" + k.upper() + "_INVALID")
    kid = raw.get("key_id")
    if isinstance(kid, str) and kid.strip():
        out["key_id"] = kid.strip()
    else:
        fmt.append("HEAD_KEY_ID_MISSING")
    sa = raw.get("sig_algo")
    if isinstance(sa, str) and sa == WATCH_VERIFY_SIG_ALGO:
        out["sig_algo"] = sa
    else:
        fmt.append("HEAD_SIG_ALGO_INVALID")
    out["sig"] = str(raw.get("sig") or "").strip().lower()
    out["format_valid"] = not fmt
    out["reasons"] = list(fmt)
    sig = raw.get("sig")
    if not isinstance(sig, str) or not sig.strip():
        out["signature_status"] = "unsigned"
        return out
    if not re.fullmatch(r"[0-9a-f]{64}", sig):
        out["signature_status"] = "invalid"
        out["reasons"].append("SIG_FORMAT_INVALID")
        return out
    kd = keys or {}
    if kd:
        if out["key_id"] and out["key_id"] in kd:
            sec = kd[out["key_id"]]
        elif not out["key_id"] and len(kd) == 1:
            sec = next(iter(kd.values()))
        else:
            out["signature_status"] = "key_unknown"
            out["reasons"].append("KEY_UNKNOWN")
            return out
    else:
        sec = str(secret or "")
    if not sec:
        out["signature_status"] = "unverified"
        return out
    if hmac.compare_digest(out["sig"], _genesis_pin_bundle_history_head_history_head_signature(sec, raw)):
        out["signature_status"] = "valid"
    else:
        out["signature_status"] = "invalid"
        out["reasons"].append("SIG_MISMATCH")
    out["valid"] = bool(out["format_valid"] and out["signature_status"] == "valid")
    return out


def verify_genesis_pin_bundle_history_head_history_head(head_path: str | Path, history_result: dict,
                                                        secret: str = "", keys: dict | None = None) -> dict:
    out = load_genesis_pin_bundle_history_head_history_head(head_path, secret, keys)
    out["state"] = _genesis_pin_bundle_history_head_history_head_state(out)
    hres = history_result or {}
    out["history_state"] = str(hres.get("state") or "")
    out["mismatches"] = []
    if out["state"] != "ok":
        return out
    if out["history_state"] != "ok" or not hres.get("valid"):
        out["valid"] = False
        out["state"] = "history_invalid"
        return out
    mm: list[str] = []
    if out.get("hseq") != hres.get("hseq_last"):
        mm.append("hseq")
    if out.get("entries") != hres.get("entries"):
        mm.append("entries")
    if str(out.get("head_hash") or "") != str(hres.get("head_hash") or ""):
        mm.append("head_hash")
    if str(out.get("first_hash") or "") != str(hres.get("first_hash") or ""):
        mm.append("first_hash")
    out["mismatches"] = mm
    if mm:
        out["valid"] = False
        out["state"] = "head_mismatch"
        return out
    out["state"] = "ok"
    return out


GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_VERSION = 1
GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_KIND = "llm-genesis-pin-bundle-history-head-history-head-history"


def _genesis_pin_bundle_history_head_history_head_history_hash(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k not in ("hash", "sig")}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(msg).hexdigest()


def _genesis_pin_bundle_history_head_history_head_history_signature(secret: str, entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "sig"}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hmac.new(str(secret).encode("utf-8"), msg, hashlib.sha256).hexdigest()


def _genesis_pin_bundle_history_head_history_head_content_key(d: dict | None) -> tuple:
    d = d or {}
    kid = str(d.get("head_key_id") if "head_key_id" in d else d.get("key_id") or "").strip()
    hseq = d.get("ledger_hseq") if "ledger_hseq" in d else d.get("hseq")
    entries = d.get("ledger_entries") if "ledger_entries" in d else d.get("entries")
    hh = str(d.get("ledger_head_hash") if "ledger_head_hash" in d else d.get("head_hash") or "").strip().lower()
    fh = str(d.get("ledger_first_hash") if "ledger_first_hash" in d else d.get("first_hash") or "").strip().lower()
    return (kid, hseq, entries, hh, fh)


def build_genesis_pin_bundle_history_head_history_head_history_entry(head_doc: dict, secret: str, hseq: int,
                                                                     prev_hash: str = "") -> dict:
    if not isinstance(head_doc, dict):
        raise ValueError("创世指纹清单历史链头历史链头历史需要链头对象")
    if head_doc.get("version") != GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_VERSION \
            or head_doc.get("kind") != GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_KIND:
        raise ValueError("创世指纹清单历史链头历史链头 version/kind 无效")
    sig = str(head_doc.get("sig") or "").strip().lower()
    kid = str(head_doc.get("key_id") or "").strip()
    if not re.fullmatch(r"[0-9a-f]{64}", sig) or not kid:
        raise ValueError("创世指纹清单历史链头历史链头字段不完整（sig/key_id）")
    lhseq = head_doc.get("hseq"); lentries = head_doc.get("entries")
    if not isinstance(lhseq, int) or isinstance(lhseq, bool) or lhseq < 1 \
            or not isinstance(lentries, int) or isinstance(lentries, bool) or lentries < 1:
        raise ValueError("创世指纹清单历史链头历史链头 hseq/entries 必须为正整数")
    hh = str(head_doc.get("head_hash") or "").strip().lower()
    fh = str(head_doc.get("first_hash") or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", hh) or not re.fullmatch(r"[0-9a-f]{64}", fh):
        raise ValueError("创世指纹清单历史链头历史链头 head_hash/first_hash 必须是 64 位十六进制 SHA-256 值")
    sec = str(secret or "")
    if not sec:
        raise ValueError("创世指纹清单历史链头历史链头历史签名密钥不能为空")
    if not isinstance(hseq, int) or isinstance(hseq, bool) or hseq < 1:
        raise ValueError("创世指纹清单历史链头历史链头历史 hseq 必须为正整数")
    ph = str(prev_hash or "")
    if hseq == 1:
        ph = ph or ("0" * 64)
    if not re.fullmatch(r"[0-9a-f]{64}", ph):
        raise ValueError("创世指纹清单历史链头历史链头历史 prev_hash 必须是 64 位十六进制 SHA-256 值")
    entry = {"version": GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_VERSION,
             "kind": GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_KIND,
             "hseq": hseq, "timestamp": _now(),
             "head_key_id": kid, "head_sig": sig,
             "head_created_at": str(head_doc.get("created_at") or ""),
             "ledger_hseq": lhseq, "ledger_entries": lentries,
             "ledger_head_hash": hh, "ledger_first_hash": fh,
             "prev_hash": ph, "sig_algo": WATCH_VERIFY_SIG_ALGO}
    entry["hash"] = _genesis_pin_bundle_history_head_history_head_history_hash(entry)
    entry["sig"] = _genesis_pin_bundle_history_head_history_head_history_signature(sec, entry)
    return entry


def read_genesis_pin_bundle_history_head_history_head_history(history_path: str | Path) -> list[dict]:
    p = Path(history_path)
    rows = []
    for ln in p.read_text(encoding="utf-8").splitlines():
        if ln.strip():
            rows.append(json.loads(ln))
    return rows


def append_genesis_pin_bundle_history_head_history_head_history(history_path: str | Path, head_doc: dict,
                                                                 secret: str) -> dict:
    hp = Path(history_path)
    hp.parent.mkdir(parents=True, exist_ok=True)
    rows: list[dict] = []
    if hp.exists():
        try:
            rows = read_genesis_pin_bundle_history_head_history_head_history(hp)
        except (OSError, ValueError):
            raise ValueError("创世指纹清单历史链头历史链头历史包含无法解析的 JSON 行，拒绝追加")
        for i, r in enumerate(rows):
            if not isinstance(r, dict) or r.get("hseq") != i + 1:
                raise ValueError("创世指纹清单历史链头历史链头历史格式异常（hseq 不连续），拒绝追加")
    if rows:
        last = rows[-1]
        if _genesis_pin_bundle_history_head_history_head_content_key(last) == _genesis_pin_bundle_history_head_history_head_content_key(head_doc):
            return {"path": str(hp), "appended": False, "hseq": int(last.get("hseq") or 0),
                    "hash": str(last.get("hash") or ""), "entries": len(rows)}
        hseq = len(rows) + 1
        prev_hash = str(last.get("hash") or "")
    else:
        hseq = 1
        prev_hash = "0" * 64
    entry = build_genesis_pin_bundle_history_head_history_head_history_entry(head_doc, secret, hseq, prev_hash)
    with open(hp, "a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return {"path": str(hp), "appended": True, "hseq": hseq,
            "hash": entry["hash"], "entries": len(rows) + 1}


def verify_genesis_pin_bundle_history_head_history_head_history(history_path: str | Path,
                                                               head_result: dict | None = None,
                                                               secret: str = "", keys: dict | None = None) -> dict:
    p = Path(history_path)
    out = {"path": str(p), "present": p.exists(), "valid": False, "format_valid": False,
           "chain_valid": False, "signature_status": "none", "entries": 0,
           "hseq_last": 0, "head_hash": "", "first_hash": "", "reasons": [],
           "head_recorded": False, "head_is_latest": False, "latest": None,
           "head_state": "", "state": "missing"}
    if not out["present"]:
        return out
    try:
        rows = read_genesis_pin_bundle_history_head_history_head_history(p)
    except (OSError, ValueError):
        out["reasons"] = ["HISTORY_UNPARSABLE"]
        out["state"] = "invalid"
        return out
    if not rows:
        out["reasons"] = ["HISTORY_EMPTY"]
        out["state"] = "invalid"
        return out
    fmt: list[str] = []
    chain: list[str] = []
    sigs: list[str] = []
    expected_prev = "0" * 64
    for i, r in enumerate(rows):
        if not isinstance(r, dict):
            fmt.append("ENTRY_NOT_OBJECT")
            continue
        if r.get("version") != GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_VERSION:
            fmt.append("ENTRY_VERSION_INVALID")
        if r.get("kind") != GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_KIND:
            fmt.append("ENTRY_KIND_INVALID")
        if r.get("hseq") != i + 1 or isinstance(r.get("hseq"), bool):
            chain.append("HSEQ_GAP")
        if str(r.get("prev_hash") or "") != expected_prev:
            chain.append("PREV_HASH_MISMATCH")
        hs = str(r.get("hash") or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", hs) or hs != _genesis_pin_bundle_history_head_history_head_history_hash(r):
            chain.append("HASH_MISMATCH")
        expected_prev = hs if re.fullmatch(r"[0-9a-f]{64}", hs) else ""
        if not re.fullmatch(r"[0-9a-f]{64}", str(r.get("head_sig") or "").strip().lower()):
            fmt.append("ENTRY_HEAD_SIG_INVALID")
        if not str(r.get("head_key_id") or "").strip():
            fmt.append("ENTRY_HEAD_KEY_ID_MISSING")
        if not isinstance(r.get("head_created_at"), str):
            fmt.append("ENTRY_HEAD_CREATED_AT_INVALID")
        for k in ("ledger_hseq", "ledger_entries"):
            v = r.get(k)
            if not isinstance(v, int) or isinstance(v, bool) or v < 1:
                fmt.append("ENTRY_" + k.upper() + "_INVALID")
        for k in ("ledger_head_hash", "ledger_first_hash"):
            if not re.fullmatch(r"[0-9a-f]{64}", str(r.get(k) or "").strip().lower()):
                fmt.append("ENTRY_" + k.upper() + "_INVALID")
        if r.get("sig_algo") != WATCH_VERIFY_SIG_ALGO:
            fmt.append("ENTRY_SIG_ALGO_INVALID")
        sig = r.get("sig")
        if not isinstance(sig, str) or not sig.strip():
            sigs.append("invalid")
            out["reasons"].append("ENTRY_UNSIGNED")
            continue
        sig = sig.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", sig):
            sigs.append("invalid")
            out["reasons"].append("ENTRY_SIG_FORMAT_INVALID")
            continue
        kd = keys or {}
        if kd:
            kid = str(r.get("head_key_id") or "")
            if kid and kid in kd:
                sec = kd[kid]
            else:
                sigs.append("key_unknown")
                continue
        else:
            sec = str(secret or "")
        if not sec:
            sigs.append("unverified")
            continue
        if hmac.compare_digest(sig, _genesis_pin_bundle_history_head_history_head_history_signature(sec, r)):
            sigs.append("valid")
        else:
            sigs.append("invalid")
            out["reasons"].append("ENTRY_SIG_MISMATCH")
    out["entries"] = len(rows)
    _first = rows[0] if isinstance(rows[0], dict) else {}
    out["first_hash"] = str(_first.get("hash") or "")
    last = rows[-1] if isinstance(rows[-1], dict) else {}
    out["latest"] = last
    out["hseq_last"] = int(last.get("hseq") or 0) if isinstance(last.get("hseq"), int) else 0
    out["head_hash"] = str(last.get("hash") or "")
    out["format_valid"] = not fmt
    out["chain_valid"] = not chain
    out["reasons"].extend(fmt + chain)
    if fmt:
        out["signature_status"] = "invalid"
        out["state"] = "invalid"
        return out
    if chain:
        out["signature_status"] = "invalid"
        out["state"] = "chain_broken"
        return out
    if "invalid" in sigs:
        out["signature_status"] = "invalid"
        out["state"] = "signature_invalid"
        return out
    if "key_unknown" in sigs:
        out["signature_status"] = "key_unknown"
        out["state"] = "key_unknown"
        return out
    if "unverified" in sigs:
        out["signature_status"] = "unverified"
        out["state"] = "signature_unverified"
        return out
    out["signature_status"] = "valid"
    out["valid"] = True
    if head_result is not None:
        hstate = str(head_result.get("state") or "")
        out["head_state"] = hstate
        if hstate != "ok" or not head_result.get("valid"):
            out["valid"] = False
            out["state"] = "head_invalid"
            return out
        cur_key = _genesis_pin_bundle_history_head_history_head_content_key(head_result)
        keyset = [_genesis_pin_bundle_history_head_history_head_content_key(r) for r in rows if isinstance(r, dict)]
        out["head_recorded"] = cur_key in keyset
        out["head_is_latest"] = bool(keyset) and keyset[-1] == cur_key
        if not out["head_recorded"]:
            out["valid"] = False
            out["state"] = "head_not_recorded"
            return out
        if not out["head_is_latest"]:
            out["valid"] = False
            out["state"] = "head_not_latest"
            return out
    out["state"] = "ok"
    return out


GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_VERSION = 1
GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_KIND = "llm-genesis-pin-bundle-history-head-history-head-history-head"


def _genesis_pin_bundle_history_head_history_head_history_head_signature(secret: str, raw: dict) -> str:
    body = {k: v for k, v in raw.items() if k != "sig"}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hmac.new(str(secret).encode("utf-8"), msg, hashlib.sha256).hexdigest()


def _genesis_pin_bundle_history_head_history_head_history_head_state(doc: dict | None) -> str:
    if not isinstance(doc, dict) or not doc.get("present"):
        return "missing"
    if not doc.get("format_valid"):
        return "invalid"
    ss = str(doc.get("signature_status") or "")
    return {"valid": "ok", "unsigned": "unsigned", "invalid": "signature_invalid",
            "key_unknown": "key_unknown", "unverified": "signature_unverified"}.get(ss, "invalid")


def build_genesis_pin_bundle_history_head_history_head_history_head(history_result: dict, secret: str,
                                                                    key_id: str = "genesis") -> dict:
    if not isinstance(history_result, dict) or history_result.get("state") != "ok" \
            or not history_result.get("valid"):
        raise ValueError("创世指纹清单历史链头历史链头历史链头需要账本校验通过（state=ok）")
    hseq = history_result.get("hseq_last")
    entries = history_result.get("entries")
    hh = str(history_result.get("head_hash") or "").strip().lower()
    fh = str(history_result.get("first_hash") or "").strip().lower()
    kid = str(key_id or "").strip()
    sec = str(secret or "")
    if not isinstance(hseq, int) or isinstance(hseq, bool) or hseq < 1 \
            or not isinstance(entries, int) or isinstance(entries, bool) or entries < 1:
        raise ValueError("创世指纹清单历史链头历史链头历史链头 hseq/entries 必须为正整数")
    if not re.fullmatch(r"[0-9a-f]{64}", hh) or not re.fullmatch(r"[0-9a-f]{64}", fh):
        raise ValueError("创世指纹清单历史链头历史链头历史链头 head_hash/first_hash 必须是 64 位十六进制 SHA-256 值")
    if not kid:
        raise ValueError("创世指纹清单历史链头历史链头历史链头 key_id 不能为空")
    if not sec:
        raise ValueError("创世指纹清单历史链头历史链头历史链头签名密钥不能为空")
    raw = {"version": GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_VERSION,
           "kind": GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_KIND, "created_at": _now(),
           "hseq": hseq, "entries": entries, "head_hash": hh, "first_hash": fh,
           "key_id": kid, "sig_algo": WATCH_VERIFY_SIG_ALGO, "sig": ""}
    raw["sig"] = _genesis_pin_bundle_history_head_history_head_history_head_signature(sec, raw)
    return raw


def load_genesis_pin_bundle_history_head_history_head_history_head(head_path: str | Path, secret: str = "",
                                                                   keys: dict | None = None) -> dict:
    p = Path(head_path)
    out = {"path": str(p), "present": p.exists(), "valid": False, "format_valid": False,
           "version": None, "kind": "", "created_at": "", "hseq": None, "entries": None,
           "head_hash": "", "first_hash": "", "key_id": "", "sig_algo": "",
           "signature_status": "none", "reasons": [], "sig": ""}
    if not out["present"]:
        return out
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        out["reasons"].append("HEAD_JSON_INVALID")
        return out
    if not isinstance(raw, dict):
        out["reasons"].append("HEAD_JSON_INVALID")
        return out
    fmt: list[str] = []
    if raw.get("version") != GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_VERSION or isinstance(raw.get("version"), bool):
        fmt.append("HEAD_VERSION_INVALID")
    else:
        out["version"] = raw.get("version")
    kind = raw.get("kind")
    if isinstance(kind, str) and kind == GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_KIND:
        out["kind"] = kind
    else:
        fmt.append("HEAD_KIND_INVALID")
    ca = raw.get("created_at")
    if isinstance(ca, str) and ca.strip():
        out["created_at"] = ca
    else:
        fmt.append("HEAD_CREATED_AT_MISSING")
    for k in ("hseq", "entries"):
        v = raw.get(k)
        if isinstance(v, int) and not isinstance(v, bool) and v >= 1:
            out[k] = v
        else:
            fmt.append("HEAD_" + k.upper() + "_INVALID")
    for k in ("head_hash", "first_hash"):
        v = str(raw.get(k) or "").strip().lower()
        if re.fullmatch(r"[0-9a-f]{64}", v):
            out[k] = v
        else:
            fmt.append("HEAD_" + k.upper() + "_INVALID")
    kid = raw.get("key_id")
    if isinstance(kid, str) and kid.strip():
        out["key_id"] = kid.strip()
    else:
        fmt.append("HEAD_KEY_ID_MISSING")
    sa = raw.get("sig_algo")
    if isinstance(sa, str) and sa == WATCH_VERIFY_SIG_ALGO:
        out["sig_algo"] = sa
    else:
        fmt.append("HEAD_SIG_ALGO_INVALID")
    out["sig"] = str(raw.get("sig") or "").strip().lower()
    out["format_valid"] = not fmt
    out["reasons"] = list(fmt)
    sig = raw.get("sig")
    if not isinstance(sig, str) or not sig.strip():
        out["signature_status"] = "unsigned"
        return out
    if not re.fullmatch(r"[0-9a-f]{64}", sig):
        out["signature_status"] = "invalid"
        out["reasons"].append("SIG_FORMAT_INVALID")
        return out
    kd = keys or {}
    if kd:
        if out["key_id"] and out["key_id"] in kd:
            sec = kd[out["key_id"]]
        elif not out["key_id"] and len(kd) == 1:
            sec = next(iter(kd.values()))
        else:
            out["signature_status"] = "key_unknown"
            out["reasons"].append("KEY_UNKNOWN")
            return out
    else:
        sec = str(secret or "")
    if not sec:
        out["signature_status"] = "unverified"
        return out
    if hmac.compare_digest(out["sig"], _genesis_pin_bundle_history_head_history_head_history_head_signature(sec, raw)):
        out["signature_status"] = "valid"
    else:
        out["signature_status"] = "invalid"
        out["reasons"].append("SIG_MISMATCH")
    out["valid"] = bool(out["format_valid"] and out["signature_status"] == "valid")
    return out


def verify_genesis_pin_bundle_history_head_history_head_history_head(head_path: str | Path, history_result: dict,
                                                                     secret: str = "", keys: dict | None = None) -> dict:
    out = load_genesis_pin_bundle_history_head_history_head_history_head(head_path, secret, keys)
    out["state"] = _genesis_pin_bundle_history_head_history_head_history_head_state(out)
    hres = history_result or {}
    out["history_state"] = str(hres.get("state") or "")
    out["mismatches"] = []
    if out["state"] != "ok":
        return out
    if out["history_state"] != "ok" or not hres.get("valid"):
        out["valid"] = False
        out["state"] = "history_invalid"
        return out
    mm: list[str] = []
    if out.get("hseq") != hres.get("hseq_last"):
        mm.append("hseq")
    if out.get("entries") != hres.get("entries"):
        mm.append("entries")
    if str(out.get("head_hash") or "") != str(hres.get("head_hash") or ""):
        mm.append("head_hash")
    if str(out.get("first_hash") or "") != str(hres.get("first_hash") or ""):
        mm.append("first_hash")
    out["mismatches"] = mm
    if mm:
        out["valid"] = False
        out["state"] = "head_mismatch"
        return out
    out["state"] = "ok"
    return out


GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_VERSION = 1
GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_KIND = "llm-genesis-pin-bundle-history-head-history-head-history-head-history"


def _genesis_pin_bundle_history_head_history_head_history_head_history_hash(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k not in ("hash", "sig")}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(msg).hexdigest()


def _genesis_pin_bundle_history_head_history_head_history_head_history_signature(secret: str, entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "sig"}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hmac.new(str(secret).encode("utf-8"), msg, hashlib.sha256).hexdigest()


def build_genesis_pin_bundle_history_head_history_head_history_head_history_entry(head_doc: dict, secret: str,
                                                                                hseq: int, prev_hash: str = "") -> dict:
    if not isinstance(head_doc, dict):
        raise ValueError("创世指纹清单历史链头历史链头历史链头历史需要链头对象")
    if head_doc.get("version") != GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_VERSION \
            or head_doc.get("kind") != GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_KIND:
        raise ValueError("创世指纹清单历史链头历史链头历史链头 history version/kind 无效")
    sig = str(head_doc.get("sig") or "").strip().lower()
    kid = str(head_doc.get("key_id") or "").strip()
    if not re.fullmatch(r"[0-9a-f]{64}", sig) or not kid:
        raise ValueError("创世指纹清单历史链头历史链头历史链头字段不完整（sig/key_id）")
    lhseq = head_doc.get("hseq"); lentries = head_doc.get("entries")
    if not isinstance(lhseq, int) or isinstance(lhseq, bool) or lhseq < 1 \
            or not isinstance(lentries, int) or isinstance(lentries, bool) or lentries < 1:
        raise ValueError("创世指纹清单历史链头历史链头历史链头 hseq/entries 必须为正整数")
    hh = str(head_doc.get("head_hash") or "").strip().lower()
    fh = str(head_doc.get("first_hash") or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", hh) or not re.fullmatch(r"[0-9a-f]{64}", fh):
        raise ValueError("创世指纹清单历史链头历史链头历史链头 head_hash/first_hash 必须是 64 位十六进制 SHA-256 值")
    sec = str(secret or "")
    if not sec:
        raise ValueError("创世指纹清单历史链头历史链头历史链头历史签名密钥不能为空")
    if not isinstance(hseq, int) or isinstance(hseq, bool) or hseq < 1:
        raise ValueError("创世指纹清单历史链头历史链头历史链头历史 hseq 必须为正整数")
    ph = str(prev_hash or "")
    if hseq == 1:
        ph = ph or ("0" * 64)
    if not re.fullmatch(r"[0-9a-f]{64}", ph):
        raise ValueError("创世指纹清单历史链头历史链头历史链头历史 prev_hash 必须是 64 位十六进制 SHA-256 值")
    entry = {"version": GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_VERSION,
             "kind": GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_KIND,
             "hseq": hseq, "timestamp": _now(),
             "head_key_id": kid, "head_sig": sig,
             "head_created_at": str(head_doc.get("created_at") or ""),
             "ledger_hseq": lhseq, "ledger_entries": lentries,
             "ledger_head_hash": hh, "ledger_first_hash": fh,
             "prev_hash": ph, "sig_algo": WATCH_VERIFY_SIG_ALGO}
    entry["hash"] = _genesis_pin_bundle_history_head_history_head_history_head_history_hash(entry)
    entry["sig"] = _genesis_pin_bundle_history_head_history_head_history_head_history_signature(sec, entry)
    return entry


def read_genesis_pin_bundle_history_head_history_head_history_head_history(history_path: str | Path) -> list[dict]:
    p = Path(history_path)
    rows = []
    for ln in p.read_text(encoding="utf-8").splitlines():
        if ln.strip():
            rows.append(json.loads(ln))
    return rows


def append_genesis_pin_bundle_history_head_history_head_history_head_history(history_path: str | Path, head_doc: dict,
                                                                            secret: str) -> dict:
    hp = Path(history_path)
    hp.parent.mkdir(parents=True, exist_ok=True)
    rows: list[dict] = []
    if hp.exists():
        try:
            rows = read_genesis_pin_bundle_history_head_history_head_history_head_history(hp)
        except (OSError, ValueError):
            raise ValueError("创世指纹清单历史链头历史链头历史链头历史包含无法解析的 JSON 行，拒绝追加")
        for i, r in enumerate(rows):
            if not isinstance(r, dict) or r.get("hseq") != i + 1:
                raise ValueError("创世指纹清单历史链头历史链头历史链头历史格式异常（hseq 不连续），拒绝追加")
    if rows:
        last = rows[-1]
        if _genesis_pin_bundle_history_head_history_head_content_key(last) == _genesis_pin_bundle_history_head_history_head_content_key(head_doc):
            return {"path": str(hp), "appended": False, "hseq": int(last.get("hseq") or 0),
                    "hash": str(last.get("hash") or ""), "entries": len(rows)}
        hseq = len(rows) + 1
        prev_hash = str(last.get("hash") or "")
    else:
        hseq = 1
        prev_hash = "0" * 64
    entry = build_genesis_pin_bundle_history_head_history_head_history_head_history_entry(head_doc, secret, hseq, prev_hash)
    with open(hp, "a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return {"path": str(hp), "appended": True, "hseq": hseq,
            "hash": entry["hash"], "entries": len(rows) + 1}


def verify_genesis_pin_bundle_history_head_history_head_history_head_history(history_path: str | Path,
                                                                             head_result: dict | None = None,
                                                                             secret: str = "", keys: dict | None = None) -> dict:
    p = Path(history_path)
    out = {"path": str(p), "present": p.exists(), "valid": False, "format_valid": False,
           "chain_valid": False, "signature_status": "none", "entries": 0,
           "hseq_last": 0, "head_hash": "", "first_hash": "", "reasons": [],
           "head_recorded": False, "head_is_latest": False, "latest": None,
           "head_state": "", "state": "missing"}
    if not out["present"]:
        return out
    try:
        rows = read_genesis_pin_bundle_history_head_history_head_history_head_history(p)
    except (OSError, ValueError):
        out["reasons"] = ["HISTORY_UNPARSABLE"]
        out["state"] = "invalid"
        return out
    if not rows:
        out["reasons"] = ["HISTORY_EMPTY"]
        out["state"] = "invalid"
        return out
    fmt: list[str] = []
    chain: list[str] = []
    sigs: list[str] = []
    expected_prev = "0" * 64
    for i, r in enumerate(rows):
        if not isinstance(r, dict):
            fmt.append("ENTRY_NOT_OBJECT")
            continue
        if r.get("version") != GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_VERSION:
            fmt.append("ENTRY_VERSION_INVALID")
        if r.get("kind") != GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_KIND:
            fmt.append("ENTRY_KIND_INVALID")
        if r.get("hseq") != i + 1 or isinstance(r.get("hseq"), bool):
            chain.append("HSEQ_GAP")
        if str(r.get("prev_hash") or "") != expected_prev:
            chain.append("PREV_HASH_MISMATCH")
        hs = str(r.get("hash") or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", hs) or hs != _genesis_pin_bundle_history_head_history_head_history_head_history_hash(r):
            chain.append("HASH_MISMATCH")
        expected_prev = hs if re.fullmatch(r"[0-9a-f]{64}", hs) else ""
        if not re.fullmatch(r"[0-9a-f]{64}", str(r.get("head_sig") or "").strip().lower()):
            fmt.append("ENTRY_HEAD_SIG_INVALID")
        if not str(r.get("head_key_id") or "").strip():
            fmt.append("ENTRY_HEAD_KEY_ID_MISSING")
        if not isinstance(r.get("head_created_at"), str):
            fmt.append("ENTRY_HEAD_CREATED_AT_INVALID")
        for k in ("ledger_hseq", "ledger_entries"):
            v = r.get(k)
            if not isinstance(v, int) or isinstance(v, bool) or v < 1:
                fmt.append("ENTRY_" + k.upper() + "_INVALID")
        for k in ("ledger_head_hash", "ledger_first_hash"):
            if not re.fullmatch(r"[0-9a-f]{64}", str(r.get(k) or "").strip().lower()):
                fmt.append("ENTRY_" + k.upper() + "_INVALID")
        if r.get("sig_algo") != WATCH_VERIFY_SIG_ALGO:
            fmt.append("ENTRY_SIG_ALGO_INVALID")
        sig = r.get("sig")
        if not isinstance(sig, str) or not sig.strip():
            sigs.append("invalid")
            out["reasons"].append("ENTRY_UNSIGNED")
            continue
        sig = sig.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", sig):
            sigs.append("invalid")
            out["reasons"].append("ENTRY_SIG_FORMAT_INVALID")
            continue
        kd = keys or {}
        if kd:
            kid = str(r.get("head_key_id") or "")
            if kid and kid in kd:
                sec = kd[kid]
            else:
                sigs.append("key_unknown")
                continue
        else:
            sec = str(secret or "")
        if not sec:
            sigs.append("unverified")
            continue
        if hmac.compare_digest(sig, _genesis_pin_bundle_history_head_history_head_history_head_history_signature(sec, r)):
            sigs.append("valid")
        else:
            sigs.append("invalid")
            out["reasons"].append("ENTRY_SIG_MISMATCH")
    out["entries"] = len(rows)
    _first = rows[0] if isinstance(rows[0], dict) else {}
    out["first_hash"] = str(_first.get("hash") or "")
    last = rows[-1] if isinstance(rows[-1], dict) else {}
    out["latest"] = last
    out["hseq_last"] = int(last.get("hseq") or 0) if isinstance(last.get("hseq"), int) else 0
    out["head_hash"] = str(last.get("hash") or "")
    out["format_valid"] = not fmt
    out["chain_valid"] = not chain
    out["reasons"].extend(fmt + chain)
    if fmt:
        out["signature_status"] = "invalid"
        out["state"] = "invalid"
        return out
    if chain:
        out["signature_status"] = "invalid"
        out["state"] = "chain_broken"
        return out
    if "invalid" in sigs:
        out["signature_status"] = "invalid"
        out["state"] = "signature_invalid"
        return out
    if "key_unknown" in sigs:
        out["signature_status"] = "key_unknown"
        out["state"] = "key_unknown"
        return out
    if "unverified" in sigs:
        out["signature_status"] = "unverified"
        out["state"] = "signature_unverified"
        return out
    out["signature_status"] = "valid"
    out["valid"] = True
    if head_result is not None:
        hstate = str(head_result.get("state") or "")
        out["head_state"] = hstate
        if hstate != "ok" or not head_result.get("valid"):
            out["valid"] = False
            out["state"] = "head_invalid"
            return out
        cur_key = _genesis_pin_bundle_history_head_history_head_content_key(head_result)
        keyset = [_genesis_pin_bundle_history_head_history_head_content_key(r) for r in rows if isinstance(r, dict)]
        out["head_recorded"] = cur_key in keyset
        out["head_is_latest"] = bool(keyset) and keyset[-1] == cur_key
        if not out["head_recorded"]:
            out["valid"] = False
            out["state"] = "head_not_recorded"
            return out
        if not out["head_is_latest"]:
            out["valid"] = False
            out["state"] = "head_not_latest"
            return out
    out["state"] = "ok"
    return out


GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_VERSION = 1
GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_KIND = "llm-genesis-pin-bundle-history-head-history-head-history-head-history-head"


def _genesis_pin_bundle_history_head_history_head_history_head_history_head_signature(secret: str, raw: dict) -> str:
    body = {k: v for k, v in raw.items() if k != "sig"}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hmac.new(str(secret).encode("utf-8"), msg, hashlib.sha256).hexdigest()


def _genesis_pin_bundle_history_head_history_head_history_head_history_head_state(doc: dict | None) -> str:
    if not isinstance(doc, dict) or not doc.get("present"):
        return "missing"
    if not doc.get("format_valid"):
        return "invalid"
    ss = str(doc.get("signature_status") or "")
    return {"valid": "ok", "unsigned": "unsigned", "invalid": "signature_invalid",
            "key_unknown": "key_unknown", "unverified": "signature_unverified"}.get(ss, "invalid")


def build_genesis_pin_bundle_history_head_history_head_history_head_history_head(history_result: dict, secret: str,
                                                                                key_id: str = "genesis") -> dict:
    if not isinstance(history_result, dict) or history_result.get("state") != "ok" \
            or not history_result.get("valid"):
        raise ValueError("创世指纹清单历史链头历史链头历史链头历史链头需要账本校验通过（state=ok）")
    hseq = history_result.get("hseq_last")
    entries = history_result.get("entries")
    hh = str(history_result.get("head_hash") or "").strip().lower()
    fh = str(history_result.get("first_hash") or "").strip().lower()
    kid = str(key_id or "").strip()
    sec = str(secret or "")
    if not isinstance(hseq, int) or isinstance(hseq, bool) or hseq < 1 \
            or not isinstance(entries, int) or isinstance(entries, bool) or entries < 1:
        raise ValueError("创世指纹清单历史链头历史链头历史链头历史链头 hseq/entries 必须为正整数")
    if not re.fullmatch(r"[0-9a-f]{64}", hh) or not re.fullmatch(r"[0-9a-f]{64}", fh):
        raise ValueError("创世指纹清单历史链头历史链头历史链头历史链头 head_hash/first_hash 必须是 64 位十六进制 SHA-256 值")
    if not kid:
        raise ValueError("创世指纹清单历史链头历史链头历史链头历史链头 key_id 不能为空")
    if not sec:
        raise ValueError("创世指纹清单历史链头历史链头历史链头历史链头签名密钥不能为空")
    raw = {"version": GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_VERSION,
           "kind": GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_KIND, "created_at": _now(),
           "hseq": hseq, "entries": entries, "head_hash": hh, "first_hash": fh,
           "key_id": kid, "sig_algo": WATCH_VERIFY_SIG_ALGO, "sig": ""}
    raw["sig"] = _genesis_pin_bundle_history_head_history_head_history_head_history_head_signature(sec, raw)
    return raw


def load_genesis_pin_bundle_history_head_history_head_history_head_history_head(head_path: str | Path, secret: str = "",
                                                                               keys: dict | None = None) -> dict:
    p = Path(head_path)
    out = {"path": str(p), "present": p.exists(), "valid": False, "format_valid": False,
           "version": None, "kind": "", "created_at": "", "hseq": None, "entries": None,
           "head_hash": "", "first_hash": "", "key_id": "", "sig_algo": "",
           "signature_status": "none", "reasons": [], "sig": ""}
    if not out["present"]:
        return out
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        out["reasons"].append("HEAD_JSON_INVALID")
        return out
    if not isinstance(raw, dict):
        out["reasons"].append("HEAD_JSON_INVALID")
        return out
    fmt: list[str] = []
    if raw.get("version") != GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_VERSION or isinstance(raw.get("version"), bool):
        fmt.append("HEAD_VERSION_INVALID")
    else:
        out["version"] = raw.get("version")
    kind = raw.get("kind")
    if isinstance(kind, str) and kind == GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_KIND:
        out["kind"] = kind
    else:
        fmt.append("HEAD_KIND_INVALID")
    ca = raw.get("created_at")
    if isinstance(ca, str) and ca.strip():
        out["created_at"] = ca
    else:
        fmt.append("HEAD_CREATED_AT_MISSING")
    for k in ("hseq", "entries"):
        v = raw.get(k)
        if isinstance(v, int) and not isinstance(v, bool) and v >= 1:
            out[k] = v
        else:
            fmt.append("HEAD_" + k.upper() + "_INVALID")
    for k in ("head_hash", "first_hash"):
        v = str(raw.get(k) or "").strip().lower()
        if re.fullmatch(r"[0-9a-f]{64}", v):
            out[k] = v
        else:
            fmt.append("HEAD_" + k.upper() + "_INVALID")
    kid = raw.get("key_id")
    if isinstance(kid, str) and kid.strip():
        out["key_id"] = kid.strip()
    else:
        fmt.append("HEAD_KEY_ID_MISSING")
    sa = raw.get("sig_algo")
    if isinstance(sa, str) and sa == WATCH_VERIFY_SIG_ALGO:
        out["sig_algo"] = sa
    else:
        fmt.append("HEAD_SIG_ALGO_INVALID")
    out["sig"] = str(raw.get("sig") or "").strip().lower()
    out["format_valid"] = not fmt
    out["reasons"] = list(fmt)
    sig = raw.get("sig")
    if not isinstance(sig, str) or not sig.strip():
        out["signature_status"] = "unsigned"
        return out
    if not re.fullmatch(r"[0-9a-f]{64}", sig):
        out["signature_status"] = "invalid"
        out["reasons"].append("SIG_FORMAT_INVALID")
        return out
    kd = keys or {}
    if kd:
        if out["key_id"] and out["key_id"] in kd:
            sec = kd[out["key_id"]]
        elif not out["key_id"] and len(kd) == 1:
            sec = next(iter(kd.values()))
        else:
            out["signature_status"] = "key_unknown"
            out["reasons"].append("KEY_UNKNOWN")
            return out
    else:
        sec = str(secret or "")
    if not sec:
        out["signature_status"] = "unverified"
        return out
    if hmac.compare_digest(out["sig"], _genesis_pin_bundle_history_head_history_head_history_head_history_head_signature(sec, raw)):
        out["signature_status"] = "valid"
    else:
        out["signature_status"] = "invalid"
        out["reasons"].append("SIG_MISMATCH")
    out["valid"] = bool(out["format_valid"] and out["signature_status"] == "valid")
    return out


def verify_genesis_pin_bundle_history_head_history_head_history_head_history_head(head_path: str | Path, history_result: dict,
                                                                                 secret: str = "", keys: dict | None = None) -> dict:
    out = load_genesis_pin_bundle_history_head_history_head_history_head_history_head(head_path, secret, keys)
    out["state"] = _genesis_pin_bundle_history_head_history_head_history_head_history_head_state(out)
    hres = history_result or {}
    out["history_state"] = str(hres.get("state") or "")
    out["mismatches"] = []
    if out["state"] != "ok":
        return out
    if out["history_state"] != "ok" or not hres.get("valid"):
        out["valid"] = False
        out["state"] = "history_invalid"
        return out
    mm: list[str] = []
    if out.get("hseq") != hres.get("hseq_last"):
        mm.append("hseq")
    if out.get("entries") != hres.get("entries"):
        mm.append("entries")
    if str(out.get("head_hash") or "") != str(hres.get("head_hash") or ""):
        mm.append("head_hash")
    if str(out.get("first_hash") or "") != str(hres.get("first_hash") or ""):
        mm.append("first_hash")
    out["mismatches"] = mm
    if mm:
        out["valid"] = False
        out["state"] = "head_mismatch"
        return out
    out["state"] = "ok"
    return out

GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_VERSION = 1
GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_KIND = "llm-genesis-pin-bundle-history-head-history-head-history-head-history-head-history"


def _genesis_pin_bundle_history_head_history_head_history_head_history_head_history_hash(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k not in ("hash", "sig")}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(msg).hexdigest()


def _genesis_pin_bundle_history_head_history_head_history_head_history_head_history_signature(secret: str, entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "sig"}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hmac.new(str(secret).encode("utf-8"), msg, hashlib.sha256).hexdigest()


def build_genesis_pin_bundle_history_head_history_head_history_head_history_head_history_entry(head_doc: dict, secret: str,
                                                                                hseq: int, prev_hash: str = "") -> dict:
    if not isinstance(head_doc, dict):
        raise ValueError("创世指纹清单历史链头历史链头历史链头历史需要链头对象")
    if head_doc.get("version") != GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_VERSION \
            or head_doc.get("kind") != GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_KIND:
        raise ValueError("创世指纹清单历史链头历史链头历史链头 history version/kind 无效")
    sig = str(head_doc.get("sig") or "").strip().lower()
    kid = str(head_doc.get("key_id") or "").strip()
    if not re.fullmatch(r"[0-9a-f]{64}", sig) or not kid:
        raise ValueError("创世指纹清单历史链头历史链头历史链头字段不完整（sig/key_id）")
    lhseq = head_doc.get("hseq"); lentries = head_doc.get("entries")
    if not isinstance(lhseq, int) or isinstance(lhseq, bool) or lhseq < 1 \
            or not isinstance(lentries, int) or isinstance(lentries, bool) or lentries < 1:
        raise ValueError("创世指纹清单历史链头历史链头历史链头 hseq/entries 必须为正整数")
    hh = str(head_doc.get("head_hash") or "").strip().lower()
    fh = str(head_doc.get("first_hash") or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", hh) or not re.fullmatch(r"[0-9a-f]{64}", fh):
        raise ValueError("创世指纹清单历史链头历史链头历史链头 head_hash/first_hash 必须是 64 位十六进制 SHA-256 值")
    sec = str(secret or "")
    if not sec:
        raise ValueError("创世指纹清单历史链头历史链头历史链头历史签名密钥不能为空")
    if not isinstance(hseq, int) or isinstance(hseq, bool) or hseq < 1:
        raise ValueError("创世指纹清单历史链头历史链头历史链头历史 hseq 必须为正整数")
    ph = str(prev_hash or "")
    if hseq == 1:
        ph = ph or ("0" * 64)
    if not re.fullmatch(r"[0-9a-f]{64}", ph):
        raise ValueError("创世指纹清单历史链头历史链头历史链头历史 prev_hash 必须是 64 位十六进制 SHA-256 值")
    entry = {"version": GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_VERSION,
             "kind": GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_KIND,
             "hseq": hseq, "timestamp": _now(),
             "head_key_id": kid, "head_sig": sig,
             "head_created_at": str(head_doc.get("created_at") or ""),
             "ledger_hseq": lhseq, "ledger_entries": lentries,
             "ledger_head_hash": hh, "ledger_first_hash": fh,
             "prev_hash": ph, "sig_algo": WATCH_VERIFY_SIG_ALGO}
    entry["hash"] = _genesis_pin_bundle_history_head_history_head_history_head_history_head_history_hash(entry)
    entry["sig"] = _genesis_pin_bundle_history_head_history_head_history_head_history_head_history_signature(sec, entry)
    return entry


def read_genesis_pin_bundle_history_head_history_head_history_head_history_head_history(history_path: str | Path) -> list[dict]:
    p = Path(history_path)
    rows = []
    for ln in p.read_text(encoding="utf-8").splitlines():
        if ln.strip():
            rows.append(json.loads(ln))
    return rows


def append_genesis_pin_bundle_history_head_history_head_history_head_history_head_history(history_path: str | Path, head_doc: dict,
                                                                            secret: str) -> dict:
    hp = Path(history_path)
    hp.parent.mkdir(parents=True, exist_ok=True)
    rows: list[dict] = []
    if hp.exists():
        try:
            rows = read_genesis_pin_bundle_history_head_history_head_history_head_history_head_history(hp)
        except (OSError, ValueError):
            raise ValueError("创世指纹清单历史链头历史链头历史链头历史包含无法解析的 JSON 行，拒绝追加")
        for i, r in enumerate(rows):
            if not isinstance(r, dict) or r.get("hseq") != i + 1:
                raise ValueError("创世指纹清单历史链头历史链头历史链头历史格式异常（hseq 不连续），拒绝追加")
    if rows:
        last = rows[-1]
        if _genesis_pin_bundle_history_head_history_head_content_key(last) == _genesis_pin_bundle_history_head_history_head_content_key(head_doc):
            return {"path": str(hp), "appended": False, "hseq": int(last.get("hseq") or 0),
                    "hash": str(last.get("hash") or ""), "entries": len(rows)}
        hseq = len(rows) + 1
        prev_hash = str(last.get("hash") or "")
    else:
        hseq = 1
        prev_hash = "0" * 64
    entry = build_genesis_pin_bundle_history_head_history_head_history_head_history_head_history_entry(head_doc, secret, hseq, prev_hash)
    with open(hp, "a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return {"path": str(hp), "appended": True, "hseq": hseq,
            "hash": entry["hash"], "entries": len(rows) + 1}


def verify_genesis_pin_bundle_history_head_history_head_history_head_history_head_history(history_path: str | Path,
                                                                             head_result: dict | None = None,
                                                                             secret: str = "", keys: dict | None = None) -> dict:
    p = Path(history_path)
    out = {"path": str(p), "present": p.exists(), "valid": False, "format_valid": False,
           "chain_valid": False, "signature_status": "none", "entries": 0,
           "hseq_last": 0, "head_hash": "", "first_hash": "", "reasons": [],
           "head_recorded": False, "head_is_latest": False, "latest": None,
           "head_state": "", "state": "missing"}
    if not out["present"]:
        return out
    try:
        rows = read_genesis_pin_bundle_history_head_history_head_history_head_history_head_history(p)
    except (OSError, ValueError):
        out["reasons"] = ["HISTORY_UNPARSABLE"]
        out["state"] = "invalid"
        return out
    if not rows:
        out["reasons"] = ["HISTORY_EMPTY"]
        out["state"] = "invalid"
        return out
    fmt: list[str] = []
    chain: list[str] = []
    sigs: list[str] = []
    expected_prev = "0" * 64
    for i, r in enumerate(rows):
        if not isinstance(r, dict):
            fmt.append("ENTRY_NOT_OBJECT")
            continue
        if r.get("version") != GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_VERSION:
            fmt.append("ENTRY_VERSION_INVALID")
        if r.get("kind") != GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_KIND:
            fmt.append("ENTRY_KIND_INVALID")
        if r.get("hseq") != i + 1 or isinstance(r.get("hseq"), bool):
            chain.append("HSEQ_GAP")
        if str(r.get("prev_hash") or "") != expected_prev:
            chain.append("PREV_HASH_MISMATCH")
        hs = str(r.get("hash") or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", hs) or hs != _genesis_pin_bundle_history_head_history_head_history_head_history_head_history_hash(r):
            chain.append("HASH_MISMATCH")
        expected_prev = hs if re.fullmatch(r"[0-9a-f]{64}", hs) else ""
        if not re.fullmatch(r"[0-9a-f]{64}", str(r.get("head_sig") or "").strip().lower()):
            fmt.append("ENTRY_HEAD_SIG_INVALID")
        if not str(r.get("head_key_id") or "").strip():
            fmt.append("ENTRY_HEAD_KEY_ID_MISSING")
        if not isinstance(r.get("head_created_at"), str):
            fmt.append("ENTRY_HEAD_CREATED_AT_INVALID")
        for k in ("ledger_hseq", "ledger_entries"):
            v = r.get(k)
            if not isinstance(v, int) or isinstance(v, bool) or v < 1:
                fmt.append("ENTRY_" + k.upper() + "_INVALID")
        for k in ("ledger_head_hash", "ledger_first_hash"):
            if not re.fullmatch(r"[0-9a-f]{64}", str(r.get(k) or "").strip().lower()):
                fmt.append("ENTRY_" + k.upper() + "_INVALID")
        if r.get("sig_algo") != WATCH_VERIFY_SIG_ALGO:
            fmt.append("ENTRY_SIG_ALGO_INVALID")
        sig = r.get("sig")
        if not isinstance(sig, str) or not sig.strip():
            sigs.append("invalid")
            out["reasons"].append("ENTRY_UNSIGNED")
            continue
        sig = sig.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", sig):
            sigs.append("invalid")
            out["reasons"].append("ENTRY_SIG_FORMAT_INVALID")
            continue
        kd = keys or {}
        if kd:
            kid = str(r.get("head_key_id") or "")
            if kid and kid in kd:
                sec = kd[kid]
            else:
                sigs.append("key_unknown")
                continue
        else:
            sec = str(secret or "")
        if not sec:
            sigs.append("unverified")
            continue
        if hmac.compare_digest(sig, _genesis_pin_bundle_history_head_history_head_history_head_history_head_history_signature(sec, r)):
            sigs.append("valid")
        else:
            sigs.append("invalid")
            out["reasons"].append("ENTRY_SIG_MISMATCH")
    out["entries"] = len(rows)
    _first = rows[0] if isinstance(rows[0], dict) else {}
    out["first_hash"] = str(_first.get("hash") or "")
    last = rows[-1] if isinstance(rows[-1], dict) else {}
    out["latest"] = last
    out["hseq_last"] = int(last.get("hseq") or 0) if isinstance(last.get("hseq"), int) else 0
    out["head_hash"] = str(last.get("hash") or "")
    out["format_valid"] = not fmt
    out["chain_valid"] = not chain
    out["reasons"].extend(fmt + chain)
    if fmt:
        out["signature_status"] = "invalid"
        out["state"] = "invalid"
        return out
    if chain:
        out["signature_status"] = "invalid"
        out["state"] = "chain_broken"
        return out
    if "invalid" in sigs:
        out["signature_status"] = "invalid"
        out["state"] = "signature_invalid"
        return out
    if "key_unknown" in sigs:
        out["signature_status"] = "key_unknown"
        out["state"] = "key_unknown"
        return out
    if "unverified" in sigs:
        out["signature_status"] = "unverified"
        out["state"] = "signature_unverified"
        return out
    out["signature_status"] = "valid"
    out["valid"] = True
    if head_result is not None:
        hstate = str(head_result.get("state") or "")
        out["head_state"] = hstate
        if hstate != "ok" or not head_result.get("valid"):
            out["valid"] = False
            out["state"] = "head_invalid"
            return out
        cur_key = _genesis_pin_bundle_history_head_history_head_content_key(head_result)
        keyset = [_genesis_pin_bundle_history_head_history_head_content_key(r) for r in rows if isinstance(r, dict)]
        out["head_recorded"] = cur_key in keyset
        out["head_is_latest"] = bool(keyset) and keyset[-1] == cur_key
        if not out["head_recorded"]:
            out["valid"] = False
            out["state"] = "head_not_recorded"
            return out
        if not out["head_is_latest"]:
            out["valid"] = False
            out["state"] = "head_not_latest"
            return out
    out["state"] = "ok"
    return out

GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_VERSION = 1
GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_KIND = "llm-genesis-pin-bundle-history-head-history-head-history-head-history-head-history-head"


def _genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_signature(secret: str, raw: dict) -> str:
    body = {k: v for k, v in raw.items() if k != "sig"}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hmac.new(str(secret).encode("utf-8"), msg, hashlib.sha256).hexdigest()


def _genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_state(doc: dict | None) -> str:
    if not isinstance(doc, dict) or not doc.get("present"):
        return "missing"
    if not doc.get("format_valid"):
        return "invalid"
    ss = str(doc.get("signature_status") or "")
    return {"valid": "ok", "unsigned": "unsigned", "invalid": "signature_invalid",
            "key_unknown": "key_unknown", "unverified": "signature_unverified"}.get(ss, "invalid")


def build_genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head(history_result: dict, secret: str,
                                                                                key_id: str = "genesis") -> dict:
    if not isinstance(history_result, dict) or history_result.get("state") != "ok" \
            or not history_result.get("valid"):
        raise ValueError("创世指纹清单历史链头历史链头历史链头历史链头需要账本校验通过（state=ok）")
    hseq = history_result.get("hseq_last")
    entries = history_result.get("entries")
    hh = str(history_result.get("head_hash") or "").strip().lower()
    fh = str(history_result.get("first_hash") or "").strip().lower()
    kid = str(key_id or "").strip()
    sec = str(secret or "")
    if not isinstance(hseq, int) or isinstance(hseq, bool) or hseq < 1 \
            or not isinstance(entries, int) or isinstance(entries, bool) or entries < 1:
        raise ValueError("创世指纹清单历史链头历史链头历史链头历史链头 hseq/entries 必须为正整数")
    if not re.fullmatch(r"[0-9a-f]{64}", hh) or not re.fullmatch(r"[0-9a-f]{64}", fh):
        raise ValueError("创世指纹清单历史链头历史链头历史链头历史链头 head_hash/first_hash 必须是 64 位十六进制 SHA-256 值")
    if not kid:
        raise ValueError("创世指纹清单历史链头历史链头历史链头历史链头 key_id 不能为空")
    if not sec:
        raise ValueError("创世指纹清单历史链头历史链头历史链头历史链头签名密钥不能为空")
    raw = {"version": GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_VERSION,
           "kind": GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_KIND, "created_at": _now(),
           "hseq": hseq, "entries": entries, "head_hash": hh, "first_hash": fh,
           "key_id": kid, "sig_algo": WATCH_VERIFY_SIG_ALGO, "sig": ""}
    raw["sig"] = _genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_signature(sec, raw)
    return raw


def load_genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head(head_path: str | Path, secret: str = "",
                                                                               keys: dict | None = None) -> dict:
    p = Path(head_path)
    out = {"path": str(p), "present": p.exists(), "valid": False, "format_valid": False,
           "version": None, "kind": "", "created_at": "", "hseq": None, "entries": None,
           "head_hash": "", "first_hash": "", "key_id": "", "sig_algo": "",
           "signature_status": "none", "reasons": [], "sig": ""}
    if not out["present"]:
        return out
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        out["reasons"].append("HEAD_JSON_INVALID")
        return out
    if not isinstance(raw, dict):
        out["reasons"].append("HEAD_JSON_INVALID")
        return out
    fmt: list[str] = []
    if raw.get("version") != GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_VERSION or isinstance(raw.get("version"), bool):
        fmt.append("HEAD_VERSION_INVALID")
    else:
        out["version"] = raw.get("version")
    kind = raw.get("kind")
    if isinstance(kind, str) and kind == GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_KIND:
        out["kind"] = kind
    else:
        fmt.append("HEAD_KIND_INVALID")
    ca = raw.get("created_at")
    if isinstance(ca, str) and ca.strip():
        out["created_at"] = ca
    else:
        fmt.append("HEAD_CREATED_AT_MISSING")
    for k in ("hseq", "entries"):
        v = raw.get(k)
        if isinstance(v, int) and not isinstance(v, bool) and v >= 1:
            out[k] = v
        else:
            fmt.append("HEAD_" + k.upper() + "_INVALID")
    for k in ("head_hash", "first_hash"):
        v = str(raw.get(k) or "").strip().lower()
        if re.fullmatch(r"[0-9a-f]{64}", v):
            out[k] = v
        else:
            fmt.append("HEAD_" + k.upper() + "_INVALID")
    kid = raw.get("key_id")
    if isinstance(kid, str) and kid.strip():
        out["key_id"] = kid.strip()
    else:
        fmt.append("HEAD_KEY_ID_MISSING")
    sa = raw.get("sig_algo")
    if isinstance(sa, str) and sa == WATCH_VERIFY_SIG_ALGO:
        out["sig_algo"] = sa
    else:
        fmt.append("HEAD_SIG_ALGO_INVALID")
    out["sig"] = str(raw.get("sig") or "").strip().lower()
    out["format_valid"] = not fmt
    out["reasons"] = list(fmt)
    sig = raw.get("sig")
    if not isinstance(sig, str) or not sig.strip():
        out["signature_status"] = "unsigned"
        return out
    if not re.fullmatch(r"[0-9a-f]{64}", sig):
        out["signature_status"] = "invalid"
        out["reasons"].append("SIG_FORMAT_INVALID")
        return out
    kd = keys or {}
    if kd:
        if out["key_id"] and out["key_id"] in kd:
            sec = kd[out["key_id"]]
        elif not out["key_id"] and len(kd) == 1:
            sec = next(iter(kd.values()))
        else:
            out["signature_status"] = "key_unknown"
            out["reasons"].append("KEY_UNKNOWN")
            return out
    else:
        sec = str(secret or "")
    if not sec:
        out["signature_status"] = "unverified"
        return out
    if hmac.compare_digest(out["sig"], _genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_signature(sec, raw)):
        out["signature_status"] = "valid"
    else:
        out["signature_status"] = "invalid"
        out["reasons"].append("SIG_MISMATCH")
    out["valid"] = bool(out["format_valid"] and out["signature_status"] == "valid")
    return out


def verify_genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head(head_path: str | Path, history_result: dict,
                                                                                 secret: str = "", keys: dict | None = None) -> dict:
    out = load_genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head(head_path, secret, keys)
    out["state"] = _genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_state(out)
    hres = history_result or {}
    out["history_state"] = str(hres.get("state") or "")
    out["mismatches"] = []
    if out["state"] != "ok":
        return out
    if out["history_state"] != "ok" or not hres.get("valid"):
        out["valid"] = False
        out["state"] = "history_invalid"
        return out
    mm: list[str] = []
    if out.get("hseq") != hres.get("hseq_last"):
        mm.append("hseq")
    if out.get("entries") != hres.get("entries"):
        mm.append("entries")
    if str(out.get("head_hash") or "") != str(hres.get("head_hash") or ""):
        mm.append("head_hash")
    if str(out.get("first_hash") or "") != str(hres.get("first_hash") or ""):
        mm.append("first_hash")
    out["mismatches"] = mm
    if mm:
        out["valid"] = False
        out["state"] = "head_mismatch"
        return out
    out["state"] = "ok"
    return out

GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_VERSION = 1
GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_KIND = "llm-genesis-pin-bundle-history-head-history-head-history-head-history-head-history-head-history"


def _genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_history_hash(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k not in ("hash", "sig")}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(msg).hexdigest()


def _genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_history_signature(secret: str, entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "sig"}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hmac.new(str(secret).encode("utf-8"), msg, hashlib.sha256).hexdigest()


def build_genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_history_entry(head_doc: dict, secret: str,
                                                                                hseq: int, prev_hash: str = "") -> dict:
    if not isinstance(head_doc, dict):
        raise ValueError("创世指纹清单历史链头历史链头历史链头历史需要链头对象")
    if head_doc.get("version") != GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_VERSION \
            or head_doc.get("kind") != GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_KIND:
        raise ValueError("创世指纹清单历史链头历史链头历史链头 history version/kind 无效")
    sig = str(head_doc.get("sig") or "").strip().lower()
    kid = str(head_doc.get("key_id") or "").strip()
    if not re.fullmatch(r"[0-9a-f]{64}", sig) or not kid:
        raise ValueError("创世指纹清单历史链头历史链头历史链头字段不完整（sig/key_id）")
    lhseq = head_doc.get("hseq"); lentries = head_doc.get("entries")
    if not isinstance(lhseq, int) or isinstance(lhseq, bool) or lhseq < 1 \
            or not isinstance(lentries, int) or isinstance(lentries, bool) or lentries < 1:
        raise ValueError("创世指纹清单历史链头历史链头历史链头 hseq/entries 必须为正整数")
    hh = str(head_doc.get("head_hash") or "").strip().lower()
    fh = str(head_doc.get("first_hash") or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", hh) or not re.fullmatch(r"[0-9a-f]{64}", fh):
        raise ValueError("创世指纹清单历史链头历史链头历史链头 head_hash/first_hash 必须是 64 位十六进制 SHA-256 值")
    sec = str(secret or "")
    if not sec:
        raise ValueError("创世指纹清单历史链头历史链头历史链头历史签名密钥不能为空")
    if not isinstance(hseq, int) or isinstance(hseq, bool) or hseq < 1:
        raise ValueError("创世指纹清单历史链头历史链头历史链头历史 hseq 必须为正整数")
    ph = str(prev_hash or "")
    if hseq == 1:
        ph = ph or ("0" * 64)
    if not re.fullmatch(r"[0-9a-f]{64}", ph):
        raise ValueError("创世指纹清单历史链头历史链头历史链头历史 prev_hash 必须是 64 位十六进制 SHA-256 值")
    entry = {"version": GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_VERSION,
             "kind": GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_KIND,
             "hseq": hseq, "timestamp": _now(),
             "head_key_id": kid, "head_sig": sig,
             "head_created_at": str(head_doc.get("created_at") or ""),
             "ledger_hseq": lhseq, "ledger_entries": lentries,
             "ledger_head_hash": hh, "ledger_first_hash": fh,
             "prev_hash": ph, "sig_algo": WATCH_VERIFY_SIG_ALGO}
    entry["hash"] = _genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_history_hash(entry)
    entry["sig"] = _genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_history_signature(sec, entry)
    return entry


def read_genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_history(history_path: str | Path) -> list[dict]:
    p = Path(history_path)
    rows = []
    for ln in p.read_text(encoding="utf-8").splitlines():
        if ln.strip():
            rows.append(json.loads(ln))
    return rows


def append_genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_history(history_path: str | Path, head_doc: dict,
                                                                            secret: str) -> dict:
    hp = Path(history_path)
    hp.parent.mkdir(parents=True, exist_ok=True)
    rows: list[dict] = []
    if hp.exists():
        try:
            rows = read_genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_history(hp)
        except (OSError, ValueError):
            raise ValueError("创世指纹清单历史链头历史链头历史链头历史包含无法解析的 JSON 行，拒绝追加")
        for i, r in enumerate(rows):
            if not isinstance(r, dict) or r.get("hseq") != i + 1:
                raise ValueError("创世指纹清单历史链头历史链头历史链头历史格式异常（hseq 不连续），拒绝追加")
    if rows:
        last = rows[-1]
        if _genesis_pin_bundle_history_head_history_head_content_key(last) == _genesis_pin_bundle_history_head_history_head_content_key(head_doc):
            return {"path": str(hp), "appended": False, "hseq": int(last.get("hseq") or 0),
                    "hash": str(last.get("hash") or ""), "entries": len(rows)}
        hseq = len(rows) + 1
        prev_hash = str(last.get("hash") or "")
    else:
        hseq = 1
        prev_hash = "0" * 64
    entry = build_genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_history_entry(head_doc, secret, hseq, prev_hash)
    with open(hp, "a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return {"path": str(hp), "appended": True, "hseq": hseq,
            "hash": entry["hash"], "entries": len(rows) + 1}


def verify_genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_history(history_path: str | Path,
                                                                             head_result: dict | None = None,
                                                                             secret: str = "", keys: dict | None = None) -> dict:
    p = Path(history_path)
    out = {"path": str(p), "present": p.exists(), "valid": False, "format_valid": False,
           "chain_valid": False, "signature_status": "none", "entries": 0,
           "hseq_last": 0, "head_hash": "", "first_hash": "", "reasons": [],
           "head_recorded": False, "head_is_latest": False, "latest": None,
           "head_state": "", "state": "missing"}
    if not out["present"]:
        return out
    try:
        rows = read_genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_history(p)
    except (OSError, ValueError):
        out["reasons"] = ["HISTORY_UNPARSABLE"]
        out["state"] = "invalid"
        return out
    if not rows:
        out["reasons"] = ["HISTORY_EMPTY"]
        out["state"] = "invalid"
        return out
    fmt: list[str] = []
    chain: list[str] = []
    sigs: list[str] = []
    expected_prev = "0" * 64
    for i, r in enumerate(rows):
        if not isinstance(r, dict):
            fmt.append("ENTRY_NOT_OBJECT")
            continue
        if r.get("version") != GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_VERSION:
            fmt.append("ENTRY_VERSION_INVALID")
        if r.get("kind") != GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_KIND:
            fmt.append("ENTRY_KIND_INVALID")
        if r.get("hseq") != i + 1 or isinstance(r.get("hseq"), bool):
            chain.append("HSEQ_GAP")
        if str(r.get("prev_hash") or "") != expected_prev:
            chain.append("PREV_HASH_MISMATCH")
        hs = str(r.get("hash") or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", hs) or hs != _genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_history_hash(r):
            chain.append("HASH_MISMATCH")
        expected_prev = hs if re.fullmatch(r"[0-9a-f]{64}", hs) else ""
        if not re.fullmatch(r"[0-9a-f]{64}", str(r.get("head_sig") or "").strip().lower()):
            fmt.append("ENTRY_HEAD_SIG_INVALID")
        if not str(r.get("head_key_id") or "").strip():
            fmt.append("ENTRY_HEAD_KEY_ID_MISSING")
        if not isinstance(r.get("head_created_at"), str):
            fmt.append("ENTRY_HEAD_CREATED_AT_INVALID")
        for k in ("ledger_hseq", "ledger_entries"):
            v = r.get(k)
            if not isinstance(v, int) or isinstance(v, bool) or v < 1:
                fmt.append("ENTRY_" + k.upper() + "_INVALID")
        for k in ("ledger_head_hash", "ledger_first_hash"):
            if not re.fullmatch(r"[0-9a-f]{64}", str(r.get(k) or "").strip().lower()):
                fmt.append("ENTRY_" + k.upper() + "_INVALID")
        if r.get("sig_algo") != WATCH_VERIFY_SIG_ALGO:
            fmt.append("ENTRY_SIG_ALGO_INVALID")
        sig = r.get("sig")
        if not isinstance(sig, str) or not sig.strip():
            sigs.append("invalid")
            out["reasons"].append("ENTRY_UNSIGNED")
            continue
        sig = sig.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", sig):
            sigs.append("invalid")
            out["reasons"].append("ENTRY_SIG_FORMAT_INVALID")
            continue
        kd = keys or {}
        if kd:
            kid = str(r.get("head_key_id") or "")
            if kid and kid in kd:
                sec = kd[kid]
            else:
                sigs.append("key_unknown")
                continue
        else:
            sec = str(secret or "")
        if not sec:
            sigs.append("unverified")
            continue
        if hmac.compare_digest(sig, _genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_history_signature(sec, r)):
            sigs.append("valid")
        else:
            sigs.append("invalid")
            out["reasons"].append("ENTRY_SIG_MISMATCH")
    out["entries"] = len(rows)
    _first = rows[0] if isinstance(rows[0], dict) else {}
    out["first_hash"] = str(_first.get("hash") or "")
    last = rows[-1] if isinstance(rows[-1], dict) else {}
    out["latest"] = last
    out["hseq_last"] = int(last.get("hseq") or 0) if isinstance(last.get("hseq"), int) else 0
    out["head_hash"] = str(last.get("hash") or "")
    out["format_valid"] = not fmt
    out["chain_valid"] = not chain
    out["reasons"].extend(fmt + chain)
    if fmt:
        out["signature_status"] = "invalid"
        out["state"] = "invalid"
        return out
    if chain:
        out["signature_status"] = "invalid"
        out["state"] = "chain_broken"
        return out
    if "invalid" in sigs:
        out["signature_status"] = "invalid"
        out["state"] = "signature_invalid"
        return out
    if "key_unknown" in sigs:
        out["signature_status"] = "key_unknown"
        out["state"] = "key_unknown"
        return out
    if "unverified" in sigs:
        out["signature_status"] = "unverified"
        out["state"] = "signature_unverified"
        return out
    out["signature_status"] = "valid"
    out["valid"] = True
    if head_result is not None:
        hstate = str(head_result.get("state") or "")
        out["head_state"] = hstate
        if hstate != "ok" or not head_result.get("valid"):
            out["valid"] = False
            out["state"] = "head_invalid"
            return out
        cur_key = _genesis_pin_bundle_history_head_history_head_content_key(head_result)
        keyset = [_genesis_pin_bundle_history_head_history_head_content_key(r) for r in rows if isinstance(r, dict)]
        out["head_recorded"] = cur_key in keyset
        out["head_is_latest"] = bool(keyset) and keyset[-1] == cur_key
        if not out["head_recorded"]:
            out["valid"] = False
            out["state"] = "head_not_recorded"
            return out
        if not out["head_is_latest"]:
            out["valid"] = False
            out["state"] = "head_not_latest"
            return out
    out["state"] = "ok"
    return out



GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_VERSION = 1
GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_KIND = "llm-genesis-pin-bundle-history-head-history-head-history-head-history-head-history-head-history-head"


def _genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_history_head_signature(secret: str, raw: dict) -> str:
    body = {k: v for k, v in raw.items() if k != "sig"}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hmac.new(str(secret).encode("utf-8"), msg, hashlib.sha256).hexdigest()


def _genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_history_head_state(doc: dict | None) -> str:
    if not isinstance(doc, dict) or not doc.get("present"):
        return "missing"
    if not doc.get("format_valid"):
        return "invalid"
    ss = str(doc.get("signature_status") or "")
    return {"valid": "ok", "unsigned": "unsigned", "invalid": "signature_invalid",
            "key_unknown": "key_unknown", "unverified": "signature_unverified"}.get(ss, "invalid")


def build_genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_history_head(history_result: dict, secret: str,
                                                                                key_id: str = "genesis") -> dict:
    if not isinstance(history_result, dict) or history_result.get("state") != "ok" \
            or not history_result.get("valid"):
        raise ValueError("创世指纹清单历史链头历史链头历史链头历史链头历史链头历史链头需要账本校验通过（state=ok）")
    hseq = history_result.get("hseq_last")
    entries = history_result.get("entries")
    hh = str(history_result.get("head_hash") or "").strip().lower()
    fh = str(history_result.get("first_hash") or "").strip().lower()
    kid = str(key_id or "").strip()
    sec = str(secret or "")
    if not isinstance(hseq, int) or isinstance(hseq, bool) or hseq < 1 \
            or not isinstance(entries, int) or isinstance(entries, bool) or entries < 1:
        raise ValueError("创世指纹清单历史链头历史链头历史链头历史链头历史链头历史链头 hseq/entries 必须为正整数")
    if not re.fullmatch(r"[0-9a-f]{64}", hh) or not re.fullmatch(r"[0-9a-f]{64}", fh):
        raise ValueError("创世指纹清单历史链头历史链头历史链头历史链头历史链头历史链头 head_hash/first_hash 必须是 64 位十六进制 SHA-256 值")
    if not kid:
        raise ValueError("创世指纹清单历史链头历史链头历史链头历史链头历史链头历史链头 key_id 不能为空")
    if not sec:
        raise ValueError("创世指纹清单历史链头历史链头历史链头历史链头历史链头历史链头签名密钥不能为空")
    raw = {"version": GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_VERSION,
           "kind": GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_KIND, "created_at": _now(),
           "hseq": hseq, "entries": entries, "head_hash": hh, "first_hash": fh,
           "key_id": kid, "sig_algo": WATCH_VERIFY_SIG_ALGO, "sig": ""}
    raw["sig"] = _genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_history_head_signature(sec, raw)
    return raw


def load_genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_history_head(head_path: str | Path, secret: str = "",
                                                                               keys: dict | None = None) -> dict:
    p = Path(head_path)
    out = {"path": str(p), "present": p.exists(), "valid": False, "format_valid": False,
           "version": None, "kind": "", "created_at": "", "hseq": None, "entries": None,
           "head_hash": "", "first_hash": "", "key_id": "", "sig_algo": "",
           "signature_status": "none", "reasons": [], "sig": ""}
    if not out["present"]:
        return out
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        out["reasons"].append("HEAD_JSON_INVALID")
        return out
    if not isinstance(raw, dict):
        out["reasons"].append("HEAD_JSON_INVALID")
        return out
    fmt: list[str] = []
    if raw.get("version") != GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_VERSION or isinstance(raw.get("version"), bool):
        fmt.append("HEAD_VERSION_INVALID")
    else:
        out["version"] = raw.get("version")
    kind = raw.get("kind")
    if isinstance(kind, str) and kind == GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_KIND:
        out["kind"] = kind
    else:
        fmt.append("HEAD_KIND_INVALID")
    ca = raw.get("created_at")
    if isinstance(ca, str) and ca.strip():
        out["created_at"] = ca
    else:
        fmt.append("HEAD_CREATED_AT_MISSING")
    for k in ("hseq", "entries"):
        v = raw.get(k)
        if isinstance(v, int) and not isinstance(v, bool) and v >= 1:
            out[k] = v
        else:
            fmt.append("HEAD_" + k.upper() + "_INVALID")
    for k in ("head_hash", "first_hash"):
        v = str(raw.get(k) or "").strip().lower()
        if re.fullmatch(r"[0-9a-f]{64}", v):
            out[k] = v
        else:
            fmt.append("HEAD_" + k.upper() + "_INVALID")
    kid = raw.get("key_id")
    if isinstance(kid, str) and kid.strip():
        out["key_id"] = kid.strip()
    else:
        fmt.append("HEAD_KEY_ID_MISSING")
    sa = raw.get("sig_algo")
    if isinstance(sa, str) and sa == WATCH_VERIFY_SIG_ALGO:
        out["sig_algo"] = sa
    else:
        fmt.append("HEAD_SIG_ALGO_INVALID")
    out["sig"] = str(raw.get("sig") or "").strip().lower()
    out["format_valid"] = not fmt
    out["reasons"] = list(fmt)
    sig = raw.get("sig")
    if not isinstance(sig, str) or not sig.strip():
        out["signature_status"] = "unsigned"
        return out
    if not re.fullmatch(r"[0-9a-f]{64}", sig):
        out["signature_status"] = "invalid"
        out["reasons"].append("SIG_FORMAT_INVALID")
        return out
    kd = keys or {}
    if kd:
        if out["key_id"] and out["key_id"] in kd:
            sec = kd[out["key_id"]]
        elif not out["key_id"] and len(kd) == 1:
            sec = next(iter(kd.values()))
        else:
            out["signature_status"] = "key_unknown"
            out["reasons"].append("KEY_UNKNOWN")
            return out
    else:
        sec = str(secret or "")
    if not sec:
        out["signature_status"] = "unverified"
        return out
    if hmac.compare_digest(out["sig"], _genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_history_head_signature(sec, raw)):
        out["signature_status"] = "valid"
    else:
        out["signature_status"] = "invalid"
        out["reasons"].append("SIG_MISMATCH")
    out["valid"] = bool(out["format_valid"] and out["signature_status"] == "valid")
    return out


def verify_genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_history_head(head_path: str | Path, history_result: dict,
                                                                                 secret: str = "", keys: dict | None = None) -> dict:
    out = load_genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_history_head(head_path, secret, keys)
    out["state"] = _genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_history_head_state(out)
    hres = history_result or {}
    out["history_state"] = str(hres.get("state") or "")
    out["mismatches"] = []
    if out["state"] != "ok":
        return out
    if out["history_state"] != "ok" or not hres.get("valid"):
        out["valid"] = False
        out["state"] = "history_invalid"
        return out
    mm: list[str] = []
    if out.get("hseq") != hres.get("hseq_last"):
        mm.append("hseq")
    if out.get("entries") != hres.get("entries"):
        mm.append("entries")
    if str(out.get("head_hash") or "") != str(hres.get("head_hash") or ""):
        mm.append("head_hash")
    if str(out.get("first_hash") or "") != str(hres.get("first_hash") or ""):
        mm.append("first_hash")
    out["mismatches"] = mm
    if mm:
        out["valid"] = False
        out["state"] = "head_mismatch"
        return out
    out["state"] = "ok"
    return out



GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_VERSION = 1
GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_KIND = "llm-genesis-pin-bundle-history-head-history-head-history-head-history-head-history-head-history-head-history"


def _genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_history_head_history_hash(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k not in ("hash", "sig")}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(msg).hexdigest()


def _genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_history_head_history_signature(secret: str, entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "sig"}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hmac.new(str(secret).encode("utf-8"), msg, hashlib.sha256).hexdigest()


def build_genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_history_head_history_entry(head_doc: dict, secret: str,
                                                                                hseq: int, prev_hash: str = "") -> dict:
    if not isinstance(head_doc, dict):
        raise ValueError("创世指纹清单历史链头历史链头历史链头历史链头历史链头历史链头历史需要链头对象")
    if head_doc.get("version") != GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_VERSION \
            or head_doc.get("kind") != GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_KIND:
        raise ValueError("创世指纹清单历史链头历史链头历史链头历史链头历史链头历史链头 history version/kind 无效")
    sig = str(head_doc.get("sig") or "").strip().lower()
    kid = str(head_doc.get("key_id") or "").strip()
    if not re.fullmatch(r"[0-9a-f]{64}", sig) or not kid:
        raise ValueError("创世指纹清单历史链头历史链头历史链头历史链头历史链头历史链头字段不完整（sig/key_id）")
    lhseq = head_doc.get("hseq"); lentries = head_doc.get("entries")
    if not isinstance(lhseq, int) or isinstance(lhseq, bool) or lhseq < 1 \
            or not isinstance(lentries, int) or isinstance(lentries, bool) or lentries < 1:
        raise ValueError("创世指纹清单历史链头历史链头历史链头历史链头历史链头历史链头 hseq/entries 必须为正整数")
    hh = str(head_doc.get("head_hash") or "").strip().lower()
    fh = str(head_doc.get("first_hash") or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", hh) or not re.fullmatch(r"[0-9a-f]{64}", fh):
        raise ValueError("创世指纹清单历史链头历史链头历史链头历史链头历史链头历史链头 head_hash/first_hash 必须是 64 位十六进制 SHA-256 值")
    sec = str(secret or "")
    if not sec:
        raise ValueError("创世指纹清单历史链头历史链头历史链头历史链头历史链头历史链头历史签名密钥不能为空")
    if not isinstance(hseq, int) or isinstance(hseq, bool) or hseq < 1:
        raise ValueError("创世指纹清单历史链头历史链头历史链头历史链头历史链头历史链头历史 hseq 必须为正整数")
    ph = str(prev_hash or "")
    if hseq == 1:
        ph = ph or ("0" * 64)
    if not re.fullmatch(r"[0-9a-f]{64}", ph):
        raise ValueError("创世指纹清单历史链头历史链头历史链头历史链头历史链头历史链头历史 prev_hash 必须是 64 位十六进制 SHA-256 值")
    entry = {"version": GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_VERSION,
             "kind": GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_KIND,
             "hseq": hseq, "timestamp": _now(),
             "head_key_id": kid, "head_sig": sig,
             "head_created_at": str(head_doc.get("created_at") or ""),
             "ledger_hseq": lhseq, "ledger_entries": lentries,
             "ledger_head_hash": hh, "ledger_first_hash": fh,
             "prev_hash": ph, "sig_algo": WATCH_VERIFY_SIG_ALGO}
    entry["hash"] = _genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_history_head_history_hash(entry)
    entry["sig"] = _genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_history_head_history_signature(sec, entry)
    return entry


def read_genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_history_head_history(history_path: str | Path) -> list[dict]:
    p = Path(history_path)
    rows = []
    for ln in p.read_text(encoding="utf-8").splitlines():
        if ln.strip():
            rows.append(json.loads(ln))
    return rows


def append_genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_history_head_history(history_path: str | Path, head_doc: dict,
                                                                            secret: str) -> dict:
    hp = Path(history_path)
    hp.parent.mkdir(parents=True, exist_ok=True)
    rows: list[dict] = []
    if hp.exists():
        try:
            rows = read_genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_history_head_history(hp)
        except (OSError, ValueError):
            raise ValueError("创世指纹清单历史链头历史链头历史链头历史链头历史链头历史链头历史包含无法解析的 JSON 行，拒绝追加")
        for i, r in enumerate(rows):
            if not isinstance(r, dict) or r.get("hseq") != i + 1:
                raise ValueError("创世指纹清单历史链头历史链头历史链头历史链头历史链头历史链头历史格式异常（hseq 不连续），拒绝追加")
    if rows:
        last = rows[-1]
        if _genesis_pin_bundle_history_head_history_head_content_key(last) == _genesis_pin_bundle_history_head_history_head_content_key(head_doc):
            return {"path": str(hp), "appended": False, "hseq": int(last.get("hseq") or 0),
                    "hash": str(last.get("hash") or ""), "entries": len(rows)}
        hseq = len(rows) + 1
        prev_hash = str(last.get("hash") or "")
    else:
        hseq = 1
        prev_hash = "0" * 64
    entry = build_genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_history_head_history_entry(head_doc, secret, hseq, prev_hash)
    with open(hp, "a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return {"path": str(hp), "appended": True, "hseq": hseq,
            "hash": entry["hash"], "entries": len(rows) + 1}


def verify_genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_history_head_history(history_path: str | Path,
                                                                             head_result: dict | None = None,
                                                                             secret: str = "", keys: dict | None = None) -> dict:
    p = Path(history_path)
    out = {"path": str(p), "present": p.exists(), "valid": False, "format_valid": False,
           "chain_valid": False, "signature_status": "none", "entries": 0,
           "hseq_last": 0, "head_hash": "", "first_hash": "", "reasons": [],
           "head_recorded": False, "head_is_latest": False, "latest": None,
           "head_state": "", "state": "missing"}
    if not out["present"]:
        return out
    try:
        rows = read_genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_history_head_history(p)
    except (OSError, ValueError):
        out["reasons"] = ["HISTORY_UNPARSABLE"]
        out["state"] = "invalid"
        return out
    if not rows:
        out["reasons"] = ["HISTORY_EMPTY"]
        out["state"] = "invalid"
        return out
    fmt: list[str] = []
    chain: list[str] = []
    sigs: list[str] = []
    expected_prev = "0" * 64
    for i, r in enumerate(rows):
        if not isinstance(r, dict):
            fmt.append("ENTRY_NOT_OBJECT")
            continue
        if r.get("version") != GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_VERSION:
            fmt.append("ENTRY_VERSION_INVALID")
        if r.get("kind") != GENESIS_PIN_BUNDLE_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_HEAD_HISTORY_KIND:
            fmt.append("ENTRY_KIND_INVALID")
        if r.get("hseq") != i + 1 or isinstance(r.get("hseq"), bool):
            chain.append("HSEQ_GAP")
        if str(r.get("prev_hash") or "") != expected_prev:
            chain.append("PREV_HASH_MISMATCH")
        hs = str(r.get("hash") or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", hs) or hs != _genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_history_head_history_hash(r):
            chain.append("HASH_MISMATCH")
        expected_prev = hs if re.fullmatch(r"[0-9a-f]{64}", hs) else ""
        if not re.fullmatch(r"[0-9a-f]{64}", str(r.get("head_sig") or "").strip().lower()):
            fmt.append("ENTRY_HEAD_SIG_INVALID")
        if not str(r.get("head_key_id") or "").strip():
            fmt.append("ENTRY_HEAD_KEY_ID_MISSING")
        if not isinstance(r.get("head_created_at"), str):
            fmt.append("ENTRY_HEAD_CREATED_AT_INVALID")
        for k in ("ledger_hseq", "ledger_entries"):
            v = r.get(k)
            if not isinstance(v, int) or isinstance(v, bool) or v < 1:
                fmt.append("ENTRY_" + k.upper() + "_INVALID")
        for k in ("ledger_head_hash", "ledger_first_hash"):
            if not re.fullmatch(r"[0-9a-f]{64}", str(r.get(k) or "").strip().lower()):
                fmt.append("ENTRY_" + k.upper() + "_INVALID")
        if r.get("sig_algo") != WATCH_VERIFY_SIG_ALGO:
            fmt.append("ENTRY_SIG_ALGO_INVALID")
        sig = r.get("sig")
        if not isinstance(sig, str) or not sig.strip():
            sigs.append("invalid")
            out["reasons"].append("ENTRY_UNSIGNED")
            continue
        sig = sig.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", sig):
            sigs.append("invalid")
            out["reasons"].append("ENTRY_SIG_FORMAT_INVALID")
            continue
        kd = keys or {}
        if kd:
            kid = str(r.get("head_key_id") or "")
            if kid and kid in kd:
                sec = kd[kid]
            else:
                sigs.append("key_unknown")
                continue
        else:
            sec = str(secret or "")
        if not sec:
            sigs.append("unverified")
            continue
        if hmac.compare_digest(sig, _genesis_pin_bundle_history_head_history_head_history_head_history_head_history_head_history_head_history_signature(sec, r)):
            sigs.append("valid")
        else:
            sigs.append("invalid")
            out["reasons"].append("ENTRY_SIG_MISMATCH")
    out["entries"] = len(rows)
    _first = rows[0] if isinstance(rows[0], dict) else {}
    out["first_hash"] = str(_first.get("hash") or "")
    last = rows[-1] if isinstance(rows[-1], dict) else {}
    out["latest"] = last
    out["hseq_last"] = int(last.get("hseq") or 0) if isinstance(last.get("hseq"), int) else 0
    out["head_hash"] = str(last.get("hash") or "")
    out["format_valid"] = not fmt
    out["chain_valid"] = not chain
    out["reasons"].extend(fmt + chain)
    if fmt:
        out["signature_status"] = "invalid"
        out["state"] = "invalid"
        return out
    if chain:
        out["signature_status"] = "invalid"
        out["state"] = "chain_broken"
        return out
    if "invalid" in sigs:
        out["signature_status"] = "invalid"
        out["state"] = "signature_invalid"
        return out
    if "key_unknown" in sigs:
        out["signature_status"] = "key_unknown"
        out["state"] = "key_unknown"
        return out
    if "unverified" in sigs:
        out["signature_status"] = "unverified"
        out["state"] = "signature_unverified"
        return out
    out["signature_status"] = "valid"
    out["valid"] = True
    if head_result is not None:
        hstate = str(head_result.get("state") or "")
        out["head_state"] = hstate
        if hstate != "ok" or not head_result.get("valid"):
            out["valid"] = False
            out["state"] = "head_invalid"
            return out
        cur_key = _genesis_pin_bundle_history_head_history_head_content_key(head_result)
        keyset = [_genesis_pin_bundle_history_head_history_head_content_key(r) for r in rows if isinstance(r, dict)]
        out["head_recorded"] = cur_key in keyset
        out["head_is_latest"] = bool(keyset) and keyset[-1] == cur_key
        if not out["head_recorded"]:
            out["valid"] = False
            out["state"] = "head_not_recorded"
            return out
        if not out["head_is_latest"]:
            out["valid"] = False
            out["state"] = "head_not_latest"
            return out
    out["state"] = "ok"
    return out
