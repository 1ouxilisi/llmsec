"""Continuous MCP gateway audit-log watch + webhook alerting (v50).

`llm-gateway-watch` turns the one-shot `llm-gateway-audit` analyzer into a
production monitor:

- runs the read-only gateway audit analyzer every `interval` seconds against
  one or more gateway JSONL logs (optionally with external / HMAC-signed anchor);
- keeps a state file keyed by each finding's stable fingerprint, alerting only
  on *new* findings (and optionally *resolved* findings), so persisting blocked
  events do not re-alert every cycle;
- supports `gate_scope=new` (gate only on this cycle's new findings, default)
  or `gate_scope=all` (gate on all current findings);
- sends one aggregated webhook message per alerting cycle using the same
  Feishu / generic JSON payload and bounded retries as `llm-watch`;
- appends history / alert-attempt JSONL logs and renders an aggregated
  Markdown + JSON watch summary.

Secrets (anchor HMAC key, webhook URL/token) are never written to reports,
state, history or alert logs.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import socket
import time
from pathlib import Path

from .gateway_audit import SEVERITY_RANK, write_gateway_audit_report
from .watch import ALERT_MIN_CHOICES, _append_jsonl, _now, _ts, send_webhook

FAIL_ON_CHOICES = ("critical", "high", "medium", "low", "any", "none")
_ALERT_RANK = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_RISK_ORDER = ("critical", "high", "medium", "low")
LOCK_VERSION = 1
LOCK_EVENT_VERSION = 1
LOCK_EVENT_CHAIN = "v1"
LOCK_EVENT_GENESIS = "0" * 64
LOCK_EVENT_SIG_ALGO = "hmac-sha256"
LOCK_EVENT_ANCHOR_VERSION = 1
LOCK_EVENT_ANCHOR_NAME = "llm-gateway-watch-lock-events.anchor.json"
LOCK_EVENT_ANCHOR_HISTORY_VERSION = 1
LOCK_EVENT_ANCHOR_HISTORY_NAME = "llm-gateway-watch-lock-events.anchor-history.jsonl"


def _lock_event_chain_hash(rec: dict) -> str:
    body = {k: v for k, v in rec.items() if k not in ("hash", "sig")}
    return hashlib.sha256(json.dumps(body, ensure_ascii=False, sort_keys=True,
                                     separators=(",", ":")).encode("utf-8")).hexdigest()


def _lock_event_signature(secret: str, rec: dict) -> str:
    body = {k: v for k, v in rec.items() if k != "sig"}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


class GatewayWatchLockError(ValueError):
    """Raised when the single-instance watch lock is held by another process."""


def _describe_lock_holder(meta: dict, age: float | None) -> str:
    if not meta:
        age_txt = "未知" if age is None else f"{age}s"
        return f"（锁文件内容不可读，mtime 距今 {age_txt}）"
    parts = [f"pid={meta.get('pid', '?')}", f"host={meta.get('host', '?')}",
             f"started_at={meta.get('started_at', '?')}", f"updated_at={meta.get('updated_at', '?')}",
             f"run_index={meta.get('run_index', 0)}"]
    if age is not None:
        parts.append(f"距今={age}s")
    return "（" + " ".join(parts) + "）"


def _write_watch_lock(lock_path: Path, meta: dict) -> None:
    # In-place overwrite (single writer is enforced by the lock itself): avoids
    # Windows share-delete conflicts with concurrent readers of the lock file.
    lock_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _read_watch_lock(lock_path: Path) -> dict:
    try:
        obj = json.loads(lock_path.read_text(encoding="utf-8"))
        return obj if isinstance(obj, dict) else {}
    except (OSError, ValueError):
        return {}


def _watch_lock_age(lock_path: Path, meta: dict) -> float | None:
    epoch = meta.get("updated_epoch")
    if isinstance(epoch, (int, float)):
        base = float(epoch)
    else:
        try:
            base = lock_path.stat().st_mtime
        except OSError:
            return None
    return round(max(0.0, time.time() - base), 1)


def _acquire_watch_lock(lock_path: Path, stale_after: float, state_file: str = "",
                        run_index: int = 0, takeover_dead_pid: bool = True) -> dict:
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    nonce = f"{os.getpid()}-{time.time_ns()}"
    started = _now()
    stale_taken = False
    stale_holder = None
    orphan_taken = False
    orphan_holder = None
    cur_host = socket.gethostname()
    for _ in range(4):
        try:
            fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.close(fd)
            meta = {"version": LOCK_VERSION, "pid": os.getpid(), "host": cur_host,
                    "nonce": nonce, "started_at": started, "updated_at": started,
                    "updated_epoch": round(time.time(), 3), "run_index": int(run_index),
                    "state_file": str(state_file or "")}
            _write_watch_lock(lock_path, meta)
            return {"lock_path": str(lock_path), "nonce": nonce, "pid": os.getpid(),
                    "host": meta["host"], "started_at": started,
                    "stale_taken_over": stale_taken, "stale_holder": stale_holder,
                    "orphan_taken_over": orphan_taken, "orphan_holder": orphan_holder}
        except FileExistsError:
            cur = _read_watch_lock(lock_path)
            age = _watch_lock_age(lock_path, cur)
            if age is not None and age > stale_after:
                stale_taken = True
                stale_holder = {"pid": cur.get("pid"), "host": cur.get("host"),
                                "started_at": cur.get("started_at"),
                                "updated_at": cur.get("updated_at"),
                                "run_index": cur.get("run_index"),
                                "age_seconds": age, "corrupt": not bool(cur)}
                aside = lock_path.with_name(f"{lock_path.name}.stale-{os.getpid()}-{time.time_ns()}")
                try:
                    os.replace(lock_path, aside)
                except FileNotFoundError:
                    continue
                except OSError:
                    time.sleep(0.02)
                    continue
                try:
                    aside.unlink()
                except OSError:
                    pass
                continue
            # v57: same-host lock whose holder PID is gone can be taken over
            # immediately (no need to wait for --lock-stale-after).
            dead_holder = False
            if cur and str(cur.get("host") or "").strip().lower() == cur_host.lower():
                try:
                    from .posture import _pid_alive
                    dead_holder = _pid_alive(cur.get("pid")) is False
                except Exception:  # noqa: BLE001
                    dead_holder = False
            if dead_holder and takeover_dead_pid:
                orphan_taken = True
                orphan_holder = {"pid": cur.get("pid"), "host": cur.get("host"),
                                 "started_at": cur.get("started_at"),
                                 "updated_at": cur.get("updated_at"),
                                 "run_index": cur.get("run_index"),
                                 "age_seconds": age, "corrupt": False}
                aside = lock_path.with_name(f"{lock_path.name}.orphan-{os.getpid()}-{time.time_ns()}")
                try:
                    os.replace(lock_path, aside)
                except FileNotFoundError:
                    continue
                except OSError:
                    time.sleep(0.02)
                    continue
                try:
                    aside.unlink()
                except OSError:
                    pass
                continue
            if dead_holder and not takeover_dead_pid:
                raise GatewayWatchLockError(
                    f"值守锁被占用：{lock_path}{_describe_lock_holder(cur, age)}；"
                    f"锁持有进程已退出（pid={cur.get('pid')}），但已用 --no-lock-takeover-dead-pid 禁用立即接管；"
                    "可移除该参数、调小 --lock-stale-after 或确认后手动删除锁文件")
            raise GatewayWatchLockError(
                f"值守锁被占用：{lock_path}{_describe_lock_holder(cur, age)}；"
                "如确认旧进程已退出，可调小 --lock-stale-after 让过期锁被接管")
    raise GatewayWatchLockError(f"值守锁竞争失败：{lock_path}（多次重试仍未获得锁）")


def _verify_watch_lock(lock_path: Path, lock_info: dict) -> None:
    cur = _read_watch_lock(lock_path)
    if cur.get("nonce") != lock_info.get("nonce"):
        raise GatewayWatchLockError(
            f"值守锁丢失或已被其他进程接管：{lock_path}；停止写入以避免并发损坏状态/历史")


def _heartbeat_watch_lock(lock_path: Path, lock_info: dict, run_index: int) -> None:
    cur = _read_watch_lock(lock_path)
    if cur.get("nonce") != lock_info.get("nonce"):
        raise GatewayWatchLockError(
            f"值守锁丢失或已被其他进程接管：{lock_path}；停止写入以避免并发损坏状态/历史")
    cur["updated_at"] = _now()
    cur["updated_epoch"] = round(time.time(), 3)
    cur["run_index"] = int(run_index)
    _write_watch_lock(lock_path, cur)


def _release_watch_lock(lock_path: Path, lock_info: dict | None) -> None:
    if not lock_info:
        return
    cur = _read_watch_lock(lock_path)
    if cur.get("nonce") == lock_info.get("nonce"):
        try:
            lock_path.unlink()
        except FileNotFoundError:
            pass
        except OSError:
            pass


def _lock_event_from_info(lock_path: Path, lock_info: dict) -> dict | None:
    stale = bool(lock_info.get("stale_taken_over"))
    orphan = bool(lock_info.get("orphan_taken_over"))
    if not stale and not orphan:
        return None
    holder = lock_info.get("stale_holder") or lock_info.get("orphan_holder") or {}
    return {
        "version": LOCK_EVENT_VERSION,
        "timestamp": _now(),
        "event": "orphan_takeover" if orphan else "stale_takeover",
        "lock_file": str(lock_path),
        "taker_pid": os.getpid(),
        "taker_host": socket.gethostname(),
        "holder_pid": holder.get("pid"),
        "holder_host": holder.get("host"),
        "holder_started_at": holder.get("started_at"),
        "holder_updated_at": holder.get("updated_at"),
        "holder_run_index": holder.get("run_index"),
        "age_seconds": holder.get("age_seconds"),
        "corrupt": bool(holder.get("corrupt")),
    }


def _append_lock_event(path: Path, event: dict, secret: str = "", key_id: str = "") -> dict:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        prev_hash = LOCK_EVENT_GENESIS
        seq = 1
        needs_nl = False
        if path.exists():
            text = path.read_text(encoding="utf-8")
            lines = [x for x in text.splitlines() if x.strip()]
            if lines:
                prev_raw = lines[-1]
                prev_hash = hashlib.sha256(prev_raw.encode("utf-8")).hexdigest()
                seq = len(lines) + 1
            needs_nl = bool(text) and not text.endswith("\n")
        rec = dict(event)
        rec["chain"] = LOCK_EVENT_CHAIN
        rec["seq"] = seq
        rec["prev_hash"] = prev_hash
        if secret:
            rec["sig_algo"] = LOCK_EVENT_SIG_ALGO
            rec["key_id"] = str(key_id or "")
        rec["hash"] = _lock_event_chain_hash(rec)
        if secret:
            rec["sig"] = _lock_event_signature(secret, rec)
        raw_line = json.dumps(rec, ensure_ascii=False)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(("\n" if needs_nl else "") + raw_line + "\n")
        return {"record": rec, "raw": raw_line, "events": seq}
    except OSError as e:
        raise ValueError(f"无法写入锁接管事件日志：{path}（{type(e).__name__}: {e}）") from None


def _write_lock_event_anchor(anchor_path: Path, ledger_path: Path, appended: dict,
                             secret: str = "", key_id: str = "") -> dict:
    """Atomically pin the ledger head (seq/count/raw-line hash/chain hash), optionally HMAC-signed."""
    rec = appended.get("record") or {}
    raw_line = str(appended.get("raw") or "")
    anchor = {
        "version": LOCK_EVENT_ANCHOR_VERSION,
        "updated_at": _now(),
        "ledger_file": ledger_path.name,
        "events": int(appended.get("events") or rec.get("seq") or 0),
        "seq": int(rec.get("seq") or 0),
        "last_event": str(rec.get("event") or ""),
        "last_line_sha256": hashlib.sha256(raw_line.encode("utf-8")).hexdigest(),
        "last_hash": str(rec.get("hash") or ""),
    }
    if secret:
        anchor["sig_algo"] = LOCK_EVENT_SIG_ALGO
        anchor["key_id"] = str(key_id or "")
        anchor["sig"] = _lock_event_signature(secret, anchor)
    try:
        anchor_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = anchor_path.with_name(anchor_path.name + f".tmp-{os.getpid()}")
        tmp.write_text(json.dumps(anchor, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, anchor_path)
        return anchor
    except OSError as e:
        raise ValueError(f"无法写入锁接管账本锚点：{anchor_path}（{type(e).__name__}: {e}）") from None


def _append_lock_anchor_history(history_path: Path, anchor: dict,
                                secret: str = "", key_id: str = "") -> dict:
    """Append a hash-chained (optional HMAC-signed) snapshot of the ledger anchor."""
    try:
        history_path.parent.mkdir(parents=True, exist_ok=True)
        prev_hash = LOCK_EVENT_GENESIS
        hseq = 1
        prev_raw = ""
        needs_nl = False
        if history_path.exists():
            raw_bytes = history_path.read_bytes()
            if raw_bytes:
                needs_nl = not raw_bytes.endswith(b"\n")
                lines = [x for x in raw_bytes.decode("utf-8", errors="replace").splitlines() if x.strip()]
                if lines:
                    prev_raw = lines[-1]
                    try:
                        prev = json.loads(prev_raw)
                    except ValueError:
                        raise ValueError(f"锁接管账本锚点历史末行不是合法 JSON：{history_path}") from None
                    if not isinstance(prev, dict) or prev.get("chain") != "v1":
                        raise ValueError(f"锁接管账本锚点历史末行缺少 v1 链字段：{history_path}")
                    prev_hash = hashlib.sha256(prev_raw.encode("utf-8")).hexdigest()
                    try:
                        hseq = int(prev.get("hseq") or 0) + 1
                    except (TypeError, ValueError):
                        raise ValueError(f"锁接管账本锚点历史末行 hseq 非法：{history_path}") from None
        rec = {
            "version": LOCK_EVENT_ANCHOR_HISTORY_VERSION,
            "timestamp": _now(),
            "anchor_updated_at": str(anchor.get("updated_at") or ""),
            "ledger_file": str(anchor.get("ledger_file") or ""),
            "events": int(anchor.get("events") or 0),
            "seq": int(anchor.get("seq") or 0),
            "last_line_sha256": str(anchor.get("last_line_sha256") or ""),
            "last_hash": str(anchor.get("last_hash") or ""),
            "chain": "v1",
            "hseq": hseq,
            "prev_hash": prev_hash,
        }
        if secret:
            rec["sig_algo"] = LOCK_EVENT_SIG_ALGO
            rec["key_id"] = str(key_id or "")
        rec["hash"] = _lock_event_chain_hash(rec)
        if secret:
            rec["sig"] = _lock_event_signature(secret, rec)
        raw_line = json.dumps(rec, ensure_ascii=False)
        with open(history_path, "a", encoding="utf-8") as fh:
            fh.write(("\n" if needs_nl else "") + raw_line + "\n")
        return rec
    except OSError as e:
        raise ValueError(f"无法写入锁接管账本锚点历史：{history_path}（{type(e).__name__}: {e}）") from None


def _finding_key(f: dict) -> str:
    fp = str(f.get("fingerprint") or "").strip()
    if fp:
        return fp
    raw = "|".join(str(f.get(k) or "") for k in ("case_id", "target", "tool", "decision"))
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16]


def _to_item(f: dict, now: str) -> dict:
    return {
        "key": _finding_key(f),
        "rule": str(f.get("case_id") or ""),
        "severity": str(f.get("severity") or "medium").lower(),
        "target": str(f.get("target") or ""),
        "tool": str(f.get("tool") or "-"),
        "decision": str(f.get("decision") or ""),
        "evidence": str(f.get("evidence") or "")[:300],
        "title": str(f.get("title") or f.get("case_id") or ""),
    }


def _load_state(path: Path) -> dict | None:
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as e:  # noqa: BLE001
        raise ValueError(f"网关值守状态文件解析失败：{type(e).__name__}: {e}") from e
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise ValueError("网关值守状态文件格式无效：缺少 findings 数组")
    return data


def _save_state(path: Path, doc: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _update_state(prev: dict | None, findings: list[dict], now: str) -> tuple[dict, dict]:
    prev_map: dict[str, dict] = {}
    for x in (prev or {}).get("findings", []):
        if isinstance(x, dict):
            k = str(x.get("key") or _finding_key(x))
            prev_map[k] = x
    cur: dict[str, dict] = {}
    for f in findings:
        item = _to_item(f, now)
        k = item["key"]
        if k in cur:
            continue
        old = prev_map.get(k)
        cur[k] = {
            **item,
            "first_seen": str(old.get("first_seen") or now) if old else now,
            "last_seen": now,
            "run_count": (int(old.get("run_count") or 0) + 1) if old else 1,
        }
    new_list = [cur[k] for k in cur if k not in prev_map]
    persisting = [cur[k] for k in cur if k in prev_map]
    resolved = []
    for k, old in prev_map.items():
        if k in cur:
            continue
        resolved.append({
            "key": k, "rule": str(old.get("rule") or ""),
            "severity": str(old.get("severity") or "medium"),
            "target": str(old.get("target") or ""),
            "tool": str(old.get("tool") or "-"),
            "decision": str(old.get("decision") or ""),
            "evidence": str(old.get("evidence") or "")[:300],
            "first_seen": str(old.get("first_seen") or ""),
            "last_seen": str(old.get("last_seen") or ""),
            "run_count": int(old.get("run_count") or 0),
            "resolved_at": now,
        })
    state_doc = {
        "version": 1, "updated_at": now,
        "total_runs": int((prev or {}).get("total_runs") or 0) + 1,
        "last_gate": "", "last_risk": "none",
        "findings": [cur[k] for k in cur], "last_resolved": resolved,
    }
    changes = {
        "first_run": prev is None, "new": len(new_list), "persisting": len(persisting),
        "resolved": len(resolved),
        "new_findings": [{k: x.get(k) for k in ("key", "rule", "severity", "target", "tool",
                                                "decision", "evidence", "first_seen", "last_seen")}
                         for x in new_list],
        "persisting_findings": [{k: x.get(k) for k in ("key", "rule", "severity", "target",
                                                       "tool", "first_seen", "run_count")}
                                for x in persisting],
        "resolved_findings": [{k: x.get(k) for k in ("key", "rule", "severity", "target", "tool",
                                                     "first_seen", "last_seen", "run_count",
                                                     "resolved_at")}
                              for x in resolved],
    }
    return changes, state_doc


def _gate(items: list[dict], new_items: list[dict], fail_on: str, gate_scope: str) -> tuple[str, int]:
    fo = (fail_on or "high").lower()
    if fo == "none":
        return "PASS", 0
    pool = new_items if gate_scope == "new" else items
    seen: set[str] = set()
    blocking = 0
    for f in pool:
        k = str(f.get("key") or _finding_key(f))
        if k in seen:
            continue
        seen.add(k)
        sev = str(f.get("severity") or "medium").lower()
        if fo == "any" or SEVERITY_RANK.get(sev, 9) <= SEVERITY_RANK.get(fo, 1):
            blocking += 1
    return ("FAIL" if blocking else "PASS"), blocking


def _risk_of(findings: list[dict]) -> str:
    sevs = {str(f.get("severity") or "").lower() for f in findings}
    for r in _RISK_ORDER:
        if r in sevs:
            return r
    return "none"


def _alert_events(changes: dict | None, min_severity: str, on_resolved: bool,
                  include_baseline: bool) -> list[dict]:
    if not changes or min_severity == "none":
        return []
    if changes.get("first_run") and not include_baseline:
        return []
    floor = _ALERT_RANK.get(str(min_severity or "high").lower(), 3)
    events: list[dict] = []
    for x in changes.get("new_findings", []) or []:
        sev = str(x.get("severity") or "medium").lower()
        if _ALERT_RANK.get(sev, 0) >= floor:
            events.append({"kind": "new", "rule": str(x.get("rule") or ""), "severity": sev,
                           "target": str(x.get("target") or ""), "tool": str(x.get("tool") or "-"),
                           "evidence": str(x.get("evidence") or "")[:300]})
    if on_resolved:
        for x in changes.get("resolved_findings", []) or []:
            sev = str(x.get("severity") or "medium").lower()
            if _ALERT_RANK.get(sev, 0) >= floor:
                events.append({"kind": "resolved", "rule": str(x.get("rule") or ""), "severity": sev,
                               "target": str(x.get("target") or ""), "tool": str(x.get("tool") or "-"),
                               "evidence": str(x.get("evidence") or "")[:300],
                               "first_seen": str(x.get("first_seen") or ""),
                               "last_seen": str(x.get("last_seen") or ""),
                               "resolved_at": str(x.get("resolved_at") or "")})
    events.sort(key=lambda e: (-_ALERT_RANK.get(e["severity"], 0), 0 if e["kind"] == "new" else 1,
                               e["rule"], e["target"], e.get("tool") or ""))
    return events


def build_gateway_alert_text(run_index: int, gate: str, risk: str, finding_count: int,
                             events: list[dict], max_events: int = 20) -> str:
    new_n = sum(1 for e in events if e["kind"] == "new")
    res_n = sum(1 for e in events if e["kind"] == "resolved")
    lines = [
        f"【llmsec 告警】MCP 网关审计值守第 {run_index} 轮：新增 {new_n} / 恢复 {res_n}",
        f"门禁：{gate} ｜ 风险：{risk} ｜ 当前发现：{finding_count}",
    ]
    for e in events[:max_events]:
        tag = "新增" if e["kind"] == "new" else "恢复"
        extra = ""
        if e["kind"] == "resolved":
            extra = f"（首次 {e.get('first_seen') or '-'} ｜ 最近 {e.get('last_seen') or '-'} ｜ 恢复 {e.get('resolved_at') or '-'}）"
        ev = e.get("evidence") or ""
        lines.append(f"- [{tag}][{e['severity'].upper()}] {e['rule']} 目标 {e['target']} 工具 {e.get('tool') or '-'}：{ev}{extra}")
    if len(events) > max_events:
        lines.append(f"- …… 其余 {len(events) - max_events} 条见告警日志")
    lines.append("处置建议：核对 MCP 网关审计日志/外部锚点与策略配置，确认阻断来源并修复后，恢复事件会自动标记。")
    return "\n".join(lines)


def _render_summary_md(doc: dict) -> str:
    meta = doc["meta"]
    s = doc["summary"]
    md = ["# MCP 网关审计值守报告", "",
          f"- 生成时间：{meta['generated_at']} ｜ 开始：{meta['started_at']} ｜ 结束原因：{s['exit_reason']}",
          f"- 监控日志：{s['log_count']} 个 ｜ 轮次：**{s['runs']}** ｜ 门禁：PASS {s['gates'].get('PASS', 0)} / FAIL {s['gates'].get('FAIL', 0)} ｜ 最近门禁：**{s['final_gate']}**",
          f"- 告警事件：{s['alert_events']} 条（新增 {s['alert_new']} / 恢复 {s['alert_resolved']}）｜ 投递成功 {s['alerts_delivered']} ｜ 失败 {s['alerts_failed']} ｜ 跳过 {s['alerts_skipped']}",
          f"- 告警配置：webhook={'configured' if meta['webhook_configured'] else 'none'} ｜ 阈值={meta['alert_min_severity']} ｜ 恢复告警={'on' if meta['alert_on_resolved'] else 'off'} ｜ 首轮基线告警={'on' if meta['alert_on_baseline'] else 'off'} ｜ 演练={meta['alert_dry_run']}",
          f"- 参数：interval={meta['interval']}s ｜ max_runs={meta['max_runs'] or '∞'} ｜ gate_scope={meta['gate_scope']} ｜ fail_on={meta['fail_on']} ｜ require_chain={meta['require_chain']} ｜ ignore_monitor={meta['ignore_monitor']} ｜ 锚点={'yes' if meta['anchor_configured'] else 'no'} ｜ 签名锚点强制={'yes' if meta['require_signed_anchor'] else 'no'}",
          f"- 单实例锁：已启用 ｜ 过期阈值={meta.get('lock_stale_after')}s ｜ 本次接管过期锁={'yes' if meta.get('lock_stale_taken_over') else 'no'} ｜ 孤儿锁接管={'yes' if meta.get('lock_orphan_taken_over') else 'no'} ｜ 死进程自动接管={'on' if meta.get('lock_takeover_dead_pid', True) else 'off'} ｜ 接管事件={'已记录' if meta.get('lock_event_recorded') else '无'} ｜ 接管事件签名={'hmac-sha256' if meta.get('lock_event_signing') else 'off'} ｜ 账本锚点={'已更新' if meta.get('lock_event_anchor_updated') else ('未更新' if meta.get('lock_event_anchor') else '未配置')} ｜ 锚点历史={'已记录' if meta.get('lock_event_anchor_history_recorded') else ('未记录' if meta.get('lock_event_anchor_history') else '未配置')} ｜ 账本预检={'通过' if meta.get('lock_event_verify_result') == 'PASS' else ('失败' if meta.get('lock_event_verify') else '未启用')}{('（锚点=' + str(meta.get('lock_event_verify_anchor_status') or 'missing') + '，锚点历史=' + str(meta.get('lock_event_verify_anchor_history_status') or 'missing') + '）') if meta.get('lock_event_verify') else ''} ｜ 强制锚点={'on' if meta.get('lock_event_verify_require_anchor') else 'off'} ｜ 强制锚点历史={'on' if meta.get('lock_event_verify_require_anchor_history') else 'off'} ｜ 锁文件={meta.get('lock_name', '')}（结束时已释放）",
          "", "## 守护轮次", "",
          "| 轮次 | 时间 | 门禁 | 风险 | 发现 | 新增 | 持续 | 恢复 | 告警 | 投递 | 链有效 | 锚点 |",
          "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for c in doc["cycles"]:
        if c["alert_events"]:
            if c["alert_skipped"]:
                delivery = "skipped:" + (c["alert_reason"] or "skipped")
            elif c["alert_delivered"]:
                delivery = f"sent({c['alert_attempts']}次)"
            else:
                delivery = f"FAILED({c['alert_attempts']}次)"
        else:
            delivery = "-"
        av = c.get("anchor_valid")
        md.append(f"| {c['run_index']} | {c['timestamp']} | {c['gate']} | {c['risk']} | {c['finding_count']} | "
                  f"{c['new']} | {c['persisting']} | {c['resolved']} | {c['alert_events']} | {delivery} | "
                  f"{'是' if c.get('chain_valid') else '否'} | "
                  f"{'未配置' if av is None else ('一致' if av else '不一致')} |")
    md += ["", "## 告警记录", ""]
    if doc["alerts"]:
        for a in doc["alerts"]:
            if a["skipped"]:
                state = f"跳过（{a['reason'] or 'skipped'}）"
            elif a["delivered"]:
                state = f"已投递（{a['attempts']} 次尝试，HTTP {a['status']}）"
            else:
                state = f"投递失败（{a['attempts']} 次尝试，{a['error'] or '未知错误'}）"
            md.append(f"- 第 {a['run_index']} 轮 {a['timestamp']}：{state} ｜ 事件 {len(a['events'])} 条")
            for e in a["events"][:10]:
                tag = "新增" if e["kind"] == "new" else "恢复"
                md.append(f"  - [{tag}][{e['severity'].upper()}] {e['rule']} 目标 {e['target']} 工具 {e.get('tool') or '-'}：{e.get('evidence') or ''}")
            if len(a["events"]) > 10:
                md.append(f"  - …… 其余 {len(a['events']) - 10} 条见告警日志")
    else:
        md.append("无告警事件。")
    md += ["", "## 边界", "",
           "- webhook URL、锚点 HMAC 密钥与环境变量名不会写入本报告、状态、历史或告警日志；报告只记录是否配置。",
           "- 首轮默认只建立基线、不发送新增告警（可用 --alert-on-baseline 开启）；持续存在的问题不会重复告警，只有新增或显式开启的恢复事件会触发告警。",
           "- 状态文件键为发现稳定指纹（规则/目标/工具/决策）；同一聚合发现的事件计数变化不会产生新指纹，因此不会重复告警，证据升级也不会触发新告警。",
           "- `--gate-scope new` 只对本轮新增发现做门禁判定（首轮基线视为全部新增）；`all` 对全部当前发现判定。分析器无法读取不存在的日志/锚点时会直接报错（退出码 2），不会静默跳过。",
           "- 告警投递失败会记录在告警日志与报告中，不会阻塞下一轮值守；长时间运行需外部守护进程，并自行轮转 history/alert 日志。", ""]
    return "\n".join(md)


def run_gateway_watch(logs: list[str], out_dir: str | Path, *, fail_on: str = "high",
                      require_chain: bool = False, ignore_monitor: bool = False,
                      anchor: str = "", anchor_out: str = "", anchor_history: str = "",
                      anchor_secret: str = "", anchor_key_id: str = "",
                      require_signed_anchor: bool = False,
                      state_file: str = "", history: str = "", gate_scope: str = "new",
                      interval: float = 60.0, max_runs: int = 0,
                      alert_webhook: str = "", alert_format: str = "feishu",
                      alert_min_severity: str = "high", alert_on_resolved: bool = False,
                      alert_on_baseline: bool = False, alert_dry_run: bool = False,
                      alert_timeout: float = 5.0, alert_retries: int = 2, alert_backoff: float = 0.5,
                      alert_log: str = "", stop_event=None, on_cycle=None, print_fn=print,
                      lock_file: str = "", lock_stale_after: float = 600.0,
                      takeover_dead_pid: bool = True, lock_event_log: str = "",
                      lock_event_secret: str = "", lock_event_key_id: str = "",
                      lock_event_anchor: str = "",
                      lock_event_anchor_history: str = "",
                      lock_event_verify: bool = False,
                      lock_event_verify_require_signed: bool = False,
                      lock_event_verify_require_anchor: bool = False,
                      lock_event_verify_require_anchor_history: bool = False,
                      lock_event_verify_keys: dict | None = None) -> dict:
    if not logs:
        raise ValueError("至少需要一个网关审计日志路径（--log）")
    if (lock_event_verify_require_anchor or lock_event_verify_require_anchor_history) and not lock_event_verify:
        raise ValueError("严格预检参数（--verify-lock-ledger-require-anchor / --verify-lock-ledger-require-anchor-history）需要同时启用 --verify-lock-ledger")
    fo = (fail_on or "high").lower()
    if fo not in FAIL_ON_CHOICES:
        raise ValueError("fail-on 必须是 critical / high / medium / low / any / none")
    scope = (gate_scope or "new").lower()
    if scope not in ("all", "new"):
        raise ValueError("gate-scope 必须是 all 或 new")
    min_sev = (alert_min_severity or "high").lower()
    if min_sev not in ALERT_MIN_CHOICES:
        raise ValueError("alert-min-severity 必须是 none / low / medium / high / critical")
    if alert_format not in ("feishu", "json"):
        raise ValueError("alert-format 必须是 feishu 或 json")
    try:
        interval_f = float(interval)
    except (TypeError, ValueError):
        raise ValueError("interval 必须是非负数字") from None
    if interval_f < 0:
        raise ValueError("interval 必须是非负数字")
    try:
        max_runs_i = int(max_runs)
    except (TypeError, ValueError):
        raise ValueError("max-runs 必须是非负整数") from None
    if max_runs_i < 0:
        raise ValueError("max-runs 必须是非负整数")
    if max_runs_i == 0 and interval_f <= 0:
        raise ValueError("无限值守模式需要 interval 大于 0")
    try:
        alert_timeout_f = float(alert_timeout)
        alert_backoff_f = float(alert_backoff)
        alert_retries_i = int(alert_retries)
    except (TypeError, ValueError):
        raise ValueError("alert-timeout / alert-retries / alert-backoff 参数无效") from None
    if alert_timeout_f <= 0:
        raise ValueError("alert-timeout 必须大于 0")
    if alert_retries_i < 0:
        raise ValueError("alert-retries 不能为负数")
    if alert_backoff_f < 0:
        raise ValueError("alert-backoff 不能为负数")
    try:
        lock_stale_f = float(lock_stale_after)
    except (TypeError, ValueError):
        raise ValueError("lock-stale-after 必须是大于 0 的秒数") from None
    if lock_stale_f <= 0:
        raise ValueError("lock-stale-after 必须是大于 0 的秒数")
    if (max_runs_i == 0 or max_runs_i > 1) and interval_f >= lock_stale_f:
        raise ValueError("lock-stale-after 必须大于 interval（否则休眠期间锁会被误判过期）")

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    state_path = Path(state_file) if state_file else out / "llm-gateway-watch-state.json"
    history_path = Path(history) if history else out / "llm-gateway-watch-history.jsonl"
    alert_log_path = Path(alert_log) if alert_log else out / "llm-gateway-watch-alerts.jsonl"
    lock_path = Path(lock_file) if lock_file else out / "llm-gateway-watch.lock"
    lock_event_path = Path(lock_event_log) if lock_event_log else out / "llm-gateway-watch-lock-events.jsonl"
    lock_anchor_path = (Path(lock_event_anchor) if lock_event_anchor
                        else (lock_event_path.parent / LOCK_EVENT_ANCHOR_NAME
                              if lock_event_anchor_history else None))
    lock_anchor_history_path = (Path(lock_event_anchor_history) if lock_event_anchor_history
                                else (lock_anchor_path.parent / LOCK_EVENT_ANCHOR_HISTORY_NAME
                                      if lock_anchor_path is not None else None))
    cycle_out = out / "cycles"
    started = _now()
    webhook = str(alert_webhook or "").strip()
    lock_info = _acquire_watch_lock(lock_path, lock_stale_f, state_file=str(state_path), run_index=0,
                                    takeover_dead_pid=bool(takeover_dead_pid))
    lock_event = _lock_event_from_info(lock_path, lock_info)
    lock_event_appended = None
    lock_anchor_record = None
    lock_anchor_history_record = None
    lock_event_verify_info = None
    try:
        if lock_event_verify:
            from .posture import load_gateway_watch_lock_events, _gateway_watch_gate_faults
            _v_anchor = (lock_anchor_path if lock_anchor_path is not None
                         else lock_event_path.parent / LOCK_EVENT_ANCHOR_NAME)
            _v_ah = (lock_anchor_history_path if lock_anchor_history_path is not None
                     else Path(_v_anchor).parent / LOCK_EVENT_ANCHOR_HISTORY_NAME)
            lock_event_verify_info = load_gateway_watch_lock_events(
                lock_event_path, secret=str(lock_event_secret or ""),
                require_signed=bool(lock_event_verify_require_signed),
                key_secrets=(lock_event_verify_keys or None),
                anchor_path=_v_anchor, anchor_history_path=_v_ah)
            _v_faults = _gateway_watch_gate_faults({"lock_events": lock_event_verify_info})
            _v_anchor_info = (lock_event_verify_info.get("anchor") or {})
            _v_ah_info = (lock_event_verify_info.get("anchor_history") or {})
            if lock_event_verify_require_anchor or lock_event_verify_require_anchor_history:
                if _v_anchor_info.get("present") is not True and "lock_events_anchor_missing" not in _v_faults:
                    _v_faults.append("lock_events_anchor_missing")
            if lock_event_verify_require_anchor_history:
                if _v_ah_info.get("present") is not True and "lock_events_anchor_history_missing" not in _v_faults:
                    _v_faults.append("lock_events_anchor_history_missing")
            if _v_faults:
                raise ValueError("锁接管账本预检失败：" + ", ".join(_v_faults))
        if lock_event is not None:
            lock_event_appended = _append_lock_event(lock_event_path, lock_event,
                                                     secret=lock_event_secret, key_id=lock_event_key_id)
            if lock_anchor_path is not None:
                lock_anchor_record = _write_lock_event_anchor(lock_anchor_path, lock_event_path,
                                                              lock_event_appended,
                                                              secret=lock_event_secret,
                                                              key_id=lock_event_key_id)
                if lock_anchor_history_path is not None and lock_anchor_record is not None:
                    lock_anchor_history_record = _append_lock_anchor_history(
                        lock_anchor_history_path, lock_anchor_record,
                        secret=lock_event_secret, key_id=lock_event_key_id)
    except BaseException:
        _release_watch_lock(lock_path, lock_info)
        raise
    try:
        prev_state = _load_state(state_path)
    except BaseException:
        _release_watch_lock(lock_path, lock_info)
        raise
    watch_verify = {
        "enabled": bool(lock_event_verify),
        "result": ("PASS" if lock_event_verify and lock_event_verify_info is not None else ("FAIL" if lock_event_verify else "skipped")),
        "events": int((lock_event_verify_info or {}).get("events", 0)),
        "require_signed": bool(lock_event_verify_require_signed),
        "require_anchor": bool(lock_event_verify_require_anchor),
        "require_anchor_history": bool(lock_event_verify_require_anchor_history),
        "anchor_status": (str((lock_event_verify_info or {}).get("anchor", {}).get("status", "") or "") if lock_event_verify and lock_event_verify_info is not None else ""),
        "anchor_history_status": (str((lock_event_verify_info or {}).get("anchor_history", {}).get("status", "") or "") if lock_event_verify and lock_event_verify_info is not None else ""),
    }

    cycles: list[dict] = []
    alerts: list[dict] = []
    gates = {"PASS": 0, "FAIL": 0}
    exit_reason = "max_runs"
    interrupted = False
    run_index = 0
    try:
        while True:
            if stop_event is not None and stop_event.is_set():
                exit_reason = "stopped"
                break
            _verify_watch_lock(lock_path, lock_info)
            run_index += 1
            try:
                res = write_gateway_audit_report(
                    list(logs), cycle_out, fail_on=fo, require_chain=bool(require_chain),
                    ignore_monitor=bool(ignore_monitor), anchor=anchor or None,
                    anchor_out=anchor_out or None, anchor_history=anchor_history or None,
                    anchor_secret=anchor_secret or "",
                    anchor_key_id=anchor_key_id or "",
                    require_signed_anchor=bool(require_signed_anchor),
                    print_fn=lambda *a, **k: None)
            except KeyboardInterrupt:
                run_index -= 1
                exit_reason = "interrupted"
                interrupted = True
                break
            now = _now()
            findings = list(res.get("findings") or [])
            if ignore_monitor:
                findings = [f for f in findings if str(f.get("decision") or "").lower() != "monitor"]
            rs = res.get("summary") or {}
            changes, state_doc = _update_state(prev_state, findings, now)
            items = state_doc["findings"]
            gate, blocking = _gate(items, changes.get("new_findings", []), fo, scope)
            risk = _risk_of(findings)
            state_doc["last_gate"] = gate
            state_doc["last_risk"] = risk
            cycle_verify = dict(watch_verify)
            cycle_verify["sig_v"] = 2
            cycle_verify["observed_at"] = now
            cycle_verify["run_index"] = int(run_index)
            cycle_verify["total_runs"] = int(state_doc.get("total_runs") or 0)
            if lock_event_secret:
                from .posture import WATCH_VERIFY_SIG_ALGO, _watch_verify_signature
                cycle_verify["sig_algo"] = WATCH_VERIFY_SIG_ALGO
                cycle_verify["key_id"] = str(lock_event_key_id or "")
                cycle_verify["sig"] = _watch_verify_signature(str(lock_event_secret), cycle_verify)
            state_doc["lock_event_verify"] = dict(cycle_verify)
            _save_state(state_path, state_doc)
            prev_state = state_doc

            events = _alert_events(changes, min_sev, bool(alert_on_resolved), bool(alert_on_baseline))
            gates[gate] = gates.get(gate, 0) + 1
            alert_record = None
            delivered = None
            attempts = 0
            status = 0
            err = ""
            skipped = False
            reason = ""
            if events:
                text = build_gateway_alert_text(run_index, gate, risk, len(findings), events)
                if alert_dry_run:
                    delivered, skipped, reason = False, True, "dry_run"
                elif not webhook:
                    delivered, skipped, reason = False, True, "no_webhook"
                else:
                    sent = send_webhook(webhook, text, fmt=alert_format, timeout=alert_timeout_f,
                                        retries=alert_retries_i, backoff=alert_backoff_f)
                    delivered = bool(sent["delivered"])
                    attempts = int(sent["attempts"])
                    status = int(sent["status"])
                    err = str(sent["error"] or "")
                alert_record = {
                    "timestamp": now, "run_index": run_index, "gate": gate, "risk": risk,
                    "counts": {"new": sum(1 for e in events if e["kind"] == "new"),
                               "resolved": sum(1 for e in events if e["kind"] == "resolved")},
                    "events": events, "delivered": delivered, "skipped": skipped, "reason": reason,
                    "attempts": attempts, "status": status, "error": err,
                }
                _append_jsonl(alert_log_path, alert_record)
                alerts.append(alert_record)
                state_txt = ("跳过（" + reason + "）" if skipped else
                             (f"已投递 attempts={attempts} status={status}" if delivered
                              else f"投递失败 attempts={attempts} error={err}"))
                print_fn(f"[llmsec-gateway-watch] 第 {run_index} 轮告警：{len(events)} 条 ｜ {state_txt}")
            cyc = {
                "run_index": run_index, "timestamp": now, "gate": gate, "risk": risk,
                "finding_count": len(findings), "blocking": blocking,
                "new": int(changes.get("new", 0)), "persisting": int(changes.get("persisting", 0)),
                "resolved": int(changes.get("resolved", 0)), "first_run": bool(changes.get("first_run", False)),
                "alert_events": len(events), "alert_delivered": delivered, "alert_skipped": skipped,
                "alert_reason": reason, "alert_attempts": attempts,
                "chain_valid": bool(rs.get("chain_valid")), "anchor_valid": rs.get("anchor_valid"),
                "anchor_signed": rs.get("anchor_signed"),
                "anchor_signature_valid": rs.get("anchor_signature_valid"),
                "anchor_history_valid": rs.get("anchor_history_valid"),
                "lock_event_verify": watch_verify["enabled"],
                "lock_event_verify_result": watch_verify["result"],
                "lock_event_verify_events": watch_verify["events"],
                "lock_event_verify_require_signed": watch_verify["require_signed"],
                "lock_event_verify_require_anchor": watch_verify["require_anchor"],
                "lock_event_verify_require_anchor_history": watch_verify["require_anchor_history"],
                "lock_event_verify_anchor_status": watch_verify["anchor_status"],
                "lock_event_verify_anchor_history_status": watch_verify["anchor_history_status"],
                "lock_event_verify_sig_algo": str(cycle_verify.get("sig_algo") or ""),
                "lock_event_verify_key_id": str(cycle_verify.get("key_id") or ""),
                "lock_event_verify_sig": str(cycle_verify.get("sig") or ""),
                "lock_event_verify_sig_v": int(cycle_verify.get("sig_v") or 0),
                "lock_event_verify_observed_at": str(cycle_verify.get("observed_at") or ""),
                "lock_event_verify_run_index": int(cycle_verify.get("run_index") or 0),
                "lock_event_verify_total_runs": int(cycle_verify.get("total_runs") or 0),
            }
            cycles.append(cyc)
            hist = {"timestamp": now, "run_index": run_index, "gate": gate, "risk": risk,
                    "finding_count": len(findings), "blocking": blocking,
                    "new": cyc["new"], "persisting": cyc["persisting"], "resolved": cyc["resolved"],
                    "first_run": cyc["first_run"], "alert_events": len(events),
                    "chain_valid": cyc["chain_valid"], "anchor_valid": cyc["anchor_valid"],
                    "anchor_signed": cyc["anchor_signed"],
                    "anchor_signature_valid": cyc["anchor_signature_valid"],
                    "anchor_history_valid": cyc["anchor_history_valid"],
                    "lock_event_verify": cyc["lock_event_verify"],
                    "lock_event_verify_result": cyc["lock_event_verify_result"],
                    "lock_event_verify_events": cyc["lock_event_verify_events"],
                    "lock_event_verify_require_signed": cyc["lock_event_verify_require_signed"],
                    "lock_event_verify_require_anchor": cyc["lock_event_verify_require_anchor"],
                    "lock_event_verify_require_anchor_history": cyc["lock_event_verify_require_anchor_history"],
                    "lock_event_verify_anchor_status": cyc["lock_event_verify_anchor_status"],
                    "lock_event_verify_anchor_history_status": cyc["lock_event_verify_anchor_history_status"],
                    "lock_event_verify_sig_algo": cyc["lock_event_verify_sig_algo"],
                    "lock_event_verify_key_id": cyc["lock_event_verify_key_id"],
                    "lock_event_verify_sig": cyc["lock_event_verify_sig"],
                    "lock_event_verify_sig_v": cyc["lock_event_verify_sig_v"],
                    "lock_event_verify_observed_at": cyc["lock_event_verify_observed_at"],
                    "lock_event_verify_run_index": cyc["lock_event_verify_run_index"],
                    "lock_event_verify_total_runs": cyc["lock_event_verify_total_runs"]}
            _append_jsonl(history_path, hist)
            _heartbeat_watch_lock(lock_path, lock_info, run_index)
            print_fn(f"[llmsec-gateway-watch] 第 {run_index} 轮完成：gate={gate} risk={risk} "
                     f"findings={len(findings)} new={cyc['new']} persisting={cyc['persisting']} "
                     f"resolved={cyc['resolved']}")
            if on_cycle is not None:
                on_cycle(run_index, res)
            if max_runs_i and run_index >= max_runs_i:
                exit_reason = "max_runs"
                break
            if stop_event is not None:
                if stop_event.wait(interval_f):
                    exit_reason = "stopped"
                    break
            else:
                try:
                    time.sleep(interval_f)
                except KeyboardInterrupt:
                    exit_reason = "interrupted"
                    interrupted = True
                    break
    except KeyboardInterrupt:
        exit_reason = "interrupted"
        interrupted = True
    finally:
        _release_watch_lock(lock_path, lock_info)

    alert_failed = sum(1 for a in alerts if a["delivered"] is False and not a["skipped"])
    alerts_delivered = sum(1 for a in alerts if a["delivered"] is True)
    alerts_skipped = sum(1 for a in alerts if a["skipped"])
    alert_events = sum(len(a["events"]) for a in alerts)
    alert_new = sum(a["counts"]["new"] for a in alerts)
    alert_resolved = sum(a["counts"]["resolved"] for a in alerts)
    final_gate = cycles[-1]["gate"] if cycles else "PASS"
    worst_risk = "none"
    for r in _RISK_ORDER:
        if any(c["risk"] == r for c in cycles):
            worst_risk = r
            break
    summary = {
        "runs": len(cycles), "log_count": len(list(logs or [])),
        "gates": gates, "final_gate": final_gate, "worst_risk": worst_risk,
        "exit_reason": exit_reason, "alert_events": alert_events,
        "alert_new": alert_new, "alert_resolved": alert_resolved,
        "alerts_delivered": alerts_delivered, "alerts_failed": alert_failed,
        "alerts_skipped": alerts_skipped,
        "last_finding_count": cycles[-1]["finding_count"] if cycles else 0,
    }
    exit_code = 1 if (not interrupted and exit_reason == "max_runs"
                      and (gates.get("FAIL", 0) > 0 or alert_failed > 0)) else 0
    doc = {
        "meta": {
            "generated_at": _now(), "started_at": started,
            "logs": [str(x) for x in (logs or [])],
            "fail_on": fo, "gate_scope": scope, "interval": interval_f, "max_runs": max_runs_i,
            "require_chain": bool(require_chain), "ignore_monitor": bool(ignore_monitor),
            "anchor_configured": bool(anchor), "anchor_out_configured": bool(anchor_out),
            "anchor_history_configured": bool(anchor_history),
            "anchor_secret_provided": bool(anchor_secret), "anchor_key_id": str(anchor_key_id or ""),
            "require_signed_anchor": bool(require_signed_anchor),
            "state_used": True, "history_used": True,
            "webhook_configured": bool(webhook), "alert_format": alert_format,
            "alert_min_severity": min_sev, "alert_on_resolved": bool(alert_on_resolved),
            "alert_on_baseline": bool(alert_on_baseline), "alert_dry_run": bool(alert_dry_run),
            "alert_log_used": True,
            "lock_used": True, "lock_name": lock_path.name,
            "lock_stale_after": lock_stale_f,
            "lock_stale_taken_over": bool(lock_info.get("stale_taken_over")),
            "lock_stale_holder": lock_info.get("stale_holder"),
            "lock_takeover_dead_pid": bool(takeover_dead_pid),
            "lock_orphan_taken_over": bool(lock_info.get("orphan_taken_over")),
            "lock_orphan_holder": lock_info.get("orphan_holder"),
            "lock_event_log": lock_event_path.name,
            "lock_event_recorded": lock_event,
            "lock_event_signing": bool(lock_event_secret),
            "lock_event_key_id": str(lock_event_key_id or "") if lock_event_secret else "",
            "lock_event_anchor": lock_anchor_path.name if lock_anchor_path is not None else "",
            "lock_event_anchor_updated": bool(lock_anchor_path is not None and lock_event_appended is not None),
            "lock_event_anchor_history": lock_anchor_history_path.name if lock_anchor_history_path is not None else "",
            "lock_event_anchor_history_recorded": bool(lock_anchor_history_record is not None),
            "lock_event_verify": bool(lock_event_verify),
            "lock_event_verify_require_signed": bool(lock_event_verify_require_signed),
            "lock_event_verify_require_anchor": bool(lock_event_verify_require_anchor),
            "lock_event_verify_require_anchor_history": bool(lock_event_verify_require_anchor_history),
            "lock_event_verify_result": ("PASS" if lock_event_verify and lock_event_verify_info is not None else ("FAIL" if lock_event_verify else "skipped")),
            "lock_event_verify_events": int((lock_event_verify_info or {}).get("events", 0)),
            "lock_event_verify_anchor_status": (str((lock_event_verify_info or {}).get("anchor", {}).get("status", "") or "") if lock_event_verify and lock_event_verify_info is not None else ""),
            "lock_event_verify_anchor_history_status": (str((lock_event_verify_info or {}).get("anchor_history", {}).get("status", "") or "") if lock_event_verify and lock_event_verify_info is not None else ""),
        },
        "summary": summary, "cycles": cycles, "alerts": alerts,
    }
    stem = f"llmsec-gateway-watch-{_ts()}"
    md_path = out / f"{stem}.md"
    json_path = out / f"{stem}.json"
    md_path.write_text(_render_summary_md(doc) + "\n", encoding="utf-8")
    json_path.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print_fn(f"[llmsec-gateway-watch] 值守结束：runs={summary['runs']} gates={gates} exit_reason={exit_reason} "
             f"alerts={alert_events} delivered={alerts_delivered} failed={alert_failed} skipped={alerts_skipped}")
    print_fn(f"    Markdown：{md_path}")
    print_fn(f"    JSON：{json_path}")
    return {"summary": summary, "cycles": cycles, "alerts": alerts,
            "gate": {"verdict": final_gate, "fail_on": fo, "gate_scope": scope},
            "exit_code": exit_code,
            "paths": {"md": str(md_path), "json": str(json_path),
                      "state": str(state_path), "history": str(history_path),
                      "alert_log": str(alert_log_path), "lock": str(lock_path),
                      "event_log": str(lock_event_path),
                      "event_anchor": str(lock_anchor_path) if lock_anchor_path is not None else "",
                      "event_anchor_history": str(lock_anchor_history_path) if lock_anchor_history_path is not None else ""}}