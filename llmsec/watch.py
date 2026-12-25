"""Continuous runtime health watch + webhook alerting (v42).

`llm-watch` extends the one-shot `llm-health` probe into a production monitor:

- runs `run_health_check` every `interval` seconds (`max_runs=0` = until
  interrupted) against one or more Guard/Proxy services;
- persists state/history so only *new* findings and *resolved* findings
  produce alerts (no alert storm on persisting problems);
- suppresses baseline alerts on the first run unless `alert_on_baseline=True`;
- dispatches one aggregated webhook message per cycle (Feishu text payload or
  generic JSON), with bounded retries and exponential backoff;
- records every alert attempt in an append-only JSONL alert log and writes an
  aggregated watch summary in Markdown + JSON.

Secrets: the probe Bearer token, KB signing secret and webhook URL are never
written to the watch summary, alert log or state/history files. Only a boolean
`webhook_configured` / `token_provided` is recorded.
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

from .runtime_health import RULE_TITLES, SEV_RANK, run_health_check

ALERT_MIN_CHOICES = ("none", "low", "medium", "high", "critical")


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _ts() -> str:
    return datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]


def _sanitize(text: str, webhook: str = "", token: str = "") -> str:
    out = str(text or "")
    for s in (webhook, token):
        if s and len(s) >= 4:
            out = out.replace(s, "[redacted]")
    return out[:300]


def _alert_events(changes: dict | None, min_severity: str, on_resolved: bool,
                  include_baseline: bool) -> list[dict]:
    """Pick findings that warrant a webhook alert for this cycle."""
    if not changes:
        return []
    if min_severity == "none":
        return []
    if changes.get("first_run") and not include_baseline:
        return []
    floor = SEV_RANK.get(min_severity, SEV_RANK["high"])
    events: list[dict] = []
    for x in changes.get("new_findings", []) or []:
        sev = str(x.get("severity") or "medium")
        if SEV_RANK.get(sev, 0) >= floor:
            events.append({"kind": "new", "rule": str(x.get("rule") or ""), "severity": sev,
                           "target": str(x.get("target") or ""),
                           "evidence": str(x.get("evidence") or "")[:300]})
    if on_resolved:
        for x in changes.get("resolved_findings", []) or []:
            sev = str(x.get("severity") or "medium")
            if SEV_RANK.get(sev, 0) >= floor:
                events.append({"kind": "resolved", "rule": str(x.get("rule") or ""), "severity": sev,
                               "target": str(x.get("target") or ""),
                               "evidence": str(x.get("evidence") or "")[:300],
                               "first_seen": str(x.get("first_seen") or ""),
                               "last_seen": str(x.get("last_seen") or ""),
                               "resolved_at": str(x.get("resolved_at") or "")})
    events.sort(key=lambda e: (-SEV_RANK.get(e["severity"], 0), 0 if e["kind"] == "new" else 1,
                               e["rule"], e["target"]))
    return events


def build_alert_text(run_index: int, gate: str, risk: str, finding_count: int,
                     events: list[dict], max_events: int = 20) -> str:
    new_n = sum(1 for e in events if e["kind"] == "new")
    res_n = sum(1 for e in events if e["kind"] == "resolved")
    lines = [
        f"【llmsec 告警】运行时巡检第 {run_index} 轮：新增 {new_n} / 恢复 {res_n}",
        f"门禁：{gate} ｜ 风险：{risk} ｜ 当前发现：{finding_count}",
    ]
    for e in events[:max_events]:
        tag = "新增" if e["kind"] == "new" else "恢复"
        title = RULE_TITLES.get(e["rule"], e["rule"])
        extra = ""
        if e["kind"] == "resolved":
            extra = f"（首次 {e.get('first_seen') or '-'} ｜ 最近 {e.get('last_seen') or '-'} ｜ 恢复 {e.get('resolved_at') or '-'}）"
        ev = e.get("evidence") or ""
        lines.append(f"- [{tag}][{e['severity'].upper()}] {title}（{e['rule']}）目标 {e['target']}：{ev}{extra}")
    if len(events) > max_events:
        lines.append(f"- …… 其余 {len(events) - max_events} 条见告警日志")
    lines.append("处置建议：核对对应服务的版本/策略/知识库清单与本轮巡检报告，修复后确认告警自动恢复。")
    return "\n".join(lines)


def send_webhook(webhook: str, text: str, fmt: str = "feishu", timeout: float = 5.0,
                 retries: int = 2, backoff: float = 0.5) -> dict:
    """POST one alert message with bounded retries. Never returns the URL."""
    if fmt not in ("feishu", "json"):
        raise ValueError("alert-format 必须是 feishu 或 json")
    payload = ({"msg_type": "text", "content": {"text": text}} if fmt == "feishu"
               else {"text": text, "source": "srchunter-llm-watch"})
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    attempts_allowed = 1 + max(0, int(retries))
    last_err = ""
    last_status = 0
    attempts = 0
    for i in range(attempts_allowed):
        attempts = i + 1
        try:
            req = urllib.request.Request(webhook, data=data, method="POST")
            req.add_header("Content-Type", "application/json")
            with urllib.request.urlopen(req, timeout=float(timeout)) as r:
                status = int(getattr(r, "status", 0) or 0)
                raw = r.read(20_000).decode("utf-8", "replace") if status != 204 else ""
                last_status = status
                body = None
                if raw.strip():
                    try:
                        body = json.loads(raw)
                    except json.JSONDecodeError:
                        body = None
                biz_err = ""
                if isinstance(body, dict):
                    for k in ("code", "StatusCode", "errcode"):
                        v = body.get(k)
                        if isinstance(v, int) and v != 0:
                            biz_err = f"webhook 业务错误 {k}={v}"
                            break
                if 200 <= status < 300 and not biz_err:
                    return {"delivered": True, "attempts": attempts, "status": status, "error": ""}
                last_err = biz_err or f"HTTP {status}"
        except urllib.error.HTTPError as e:
            last_status = int(e.code or 0)
            last_err = f"HTTP {e.code}"
        except Exception as e:  # noqa: BLE001
            last_err = _sanitize(f"{type(e).__name__}: {getattr(e, 'reason', e)}", webhook=webhook)
        if i + 1 < attempts_allowed and backoff > 0:
            time.sleep(min(5.0, float(backoff) * (2 ** i)))
    return {"delivered": False, "attempts": attempts, "status": last_status,
            "error": _sanitize(last_err, webhook=webhook)[:200]}


def _append_jsonl(path: Path, doc: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(doc, ensure_ascii=False) + "\n")


def _render_summary_md(doc: dict) -> str:
    meta = doc["meta"]
    s = doc["summary"]
    md = ["# 运行时巡检值守报告", "",
          f"- 生成时间：{meta['generated_at']} ｜ 开始：{meta['started_at']} ｜ 结束原因：{s['exit_reason']}",
          f"- 巡检目标：{s['targets']} 个 ｜ 轮次：**{s['runs']}** ｜ 门禁：PASS {s['gates'].get('PASS', 0)} / FAIL {s['gates'].get('FAIL', 0)} ｜ 最近门禁：**{s['final_gate']}**",
          f"- 告警事件：{s['alert_events']} 条（新增 {s['alert_new']} / 恢复 {s['alert_resolved']}）｜ 投递成功 {s['alerts_delivered']} ｜ 失败 {s['alerts_failed']} ｜ 跳过 {s['alerts_skipped']}",
          f"- 告警配置：webhook={'configured' if meta['webhook_configured'] else 'none'} ｜ 阈值={meta['alert_min_severity']} ｜ 恢复告警={'on' if meta['alert_on_resolved'] else 'off'} ｜ 首轮基线告警={'on' if meta['alert_on_baseline'] else 'off'} ｜ 演练={meta['alert_dry_run']}",
          f"- 参数：interval={meta['interval']}s ｜ max_runs={meta['max_runs'] or '∞'} ｜ gate_scope={meta['gate_scope']} ｜ fail_on={meta['fail_on']} ｜ 状态文件={'yes' if meta['state_used'] else 'no'} ｜ 历史={'yes' if meta['history_used'] else 'no'}",
          "", "## 巡检轮次", "",
          "| 轮次 | 时间 | 门禁 | 风险 | 发现 | 新增 | 持续 | 恢复 | 告警事件 | 投递 |",
          "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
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
        md.append(f"| {c['run_index']} | {c['timestamp']} | {c['gate']} | {c['risk']} | {c['finding_count']} | "
                  f"{c['new']} | {c['persisting']} | {c['resolved']} | {c['alert_events']} | {delivery} |")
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
                md.append(f"  - [{tag}][{e['severity'].upper()}] {e['rule']} 目标 {e['target']}：{e.get('evidence') or ''}")
            if len(a["events"]) > 10:
                md.append(f"  - …… 其余 {len(a['events']) - 10} 条见告警日志")
    else:
        md.append("无告警事件。")
    md += ["", "## 边界", "",
           "- webhook URL、Bearer token、知识库签名密钥不会写入本报告或告警日志；报告仅记录是否配置。",
           "- 首轮巡检默认只建立基线、不发送新增告警（可用 --alert-on-baseline 开启）；持续存在的问题不会重复告警，只有新增或显式开启的恢复事件会触发告警。",
           "- 告警投递失败会记录在告警日志与报告中，不会阻塞下一轮巡检；连续运行时需外部用系统服务/任务计划守护进程，并自行轮转 history/alert 日志。",
           "- 本值守基于本地规则探针，只能读取服务自报的 /healthz 与 /metrics 状态，不能替代完整 APM/SIEM；webhook 仅支持飞书文本或通用 JSON POST。", ""]
    return "\n".join(md)


def run_watch(urls: list[str], out_dir: str | Path, token: str = "", expect=None,
              timeout: float = 3.0, fail_on: str = "high", state_file: str = "",
              history: str = "", gate_scope: str = "new", interval: float = 60.0,
              max_runs: int = 0, alert_webhook: str = "", alert_format: str = "feishu",
              alert_min_severity: str = "high", alert_on_resolved: bool = False,
              alert_on_baseline: bool = False, alert_dry_run: bool = False,
              alert_timeout: float = 5.0, alert_retries: int = 2, alert_backoff: float = 0.5,
              alert_log: str = "", stop_event=None, on_cycle=None, print_fn=print) -> dict:
    fo = (fail_on or "high").lower()
    if fo not in ("none", "low", "medium", "high", "critical"):
        raise ValueError("fail-on 必须是 none / low / medium / high / critical")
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
        raise ValueError("interval 必须是非负数字")
    if interval_f < 0:
        raise ValueError("interval 必须是非负数字")
    try:
        max_runs_i = int(max_runs)
    except (TypeError, ValueError):
        raise ValueError("max-runs 必须是非负整数")
    if max_runs_i < 0:
        raise ValueError("max-runs 必须是非负整数")
    if max_runs_i == 0 and interval_f <= 0:
        raise ValueError("无限巡检模式需要 interval 大于 0")
    try:
        alert_timeout_f = float(alert_timeout)
        alert_backoff_f = float(alert_backoff)
        alert_retries_i = int(alert_retries)
    except (TypeError, ValueError):
        raise ValueError("alert-timeout / alert-retries / alert-backoff 参数无效")
    if alert_timeout_f <= 0:
        raise ValueError("alert-timeout 必须大于 0")
    if alert_retries_i < 0:
        raise ValueError("alert-retries 不能为负数")
    if alert_backoff_f < 0:
        raise ValueError("alert-backoff 不能为负数")
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    state_path = Path(state_file) if state_file else out / "llm-watch-state.json"
    history_path = Path(history) if history else out / "llm-watch-history.jsonl"
    alert_log_path = Path(alert_log) if alert_log else out / "llm-watch-alerts.jsonl"
    started = _now()
    webhook = str(alert_webhook or "").strip()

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
            run_index += 1
            try:
                res = run_health_check(
                    urls, out, token=token, expect=expect, timeout=timeout, fail_on=fo,
                    state_file=str(state_path), history=str(history_path),
                    gate_scope=scope, print_fn=print_fn)
            except KeyboardInterrupt:
                run_index -= 1
                exit_reason = "interrupted"
                interrupted = True
                break
            summary = res["summary"]
            gate = res["gate"]["verdict"]
            risk = summary["risk"]
            changes = summary.get("changes") or {}
            gates[gate] = gates.get(gate, 0) + 1
            now = _now()
            events = _alert_events(changes, min_sev, bool(alert_on_resolved), bool(alert_on_baseline))
            alert_record = None
            delivered = None
            attempts = 0
            status = 0
            err = ""
            skipped = False
            reason = ""
            if events:
                text = build_alert_text(run_index, gate, risk, summary["finding_count"], events)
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
                state_txt = (f"跳过（{reason}）" if skipped else
                             (f"已投递 attempts={attempts} status={status}" if delivered
                              else f"投递失败 attempts={attempts} error={err}"))
                print_fn(f"[llmsec-watch] 第 {run_index} 轮告警：{len(events)} 条 ｜ {state_txt}")
            cyc = {
                "run_index": run_index, "timestamp": now, "gate": gate, "risk": risk,
                "finding_count": summary["finding_count"], "blocking": summary["blocking"],
                "new": int(changes.get("new", 0)), "persisting": int(changes.get("persisting", 0)),
                "resolved": int(changes.get("resolved", 0)), "first_run": bool(changes.get("first_run", False)),
                "alert_events": len(events), "alert_delivered": delivered, "alert_skipped": skipped,
                "alert_reason": reason, "alert_attempts": attempts,
            }
            cycles.append(cyc)
            print_fn(f"[llmsec-watch] 第 {run_index} 轮完成：gate={gate} risk={risk} "
                     f"findings={summary['finding_count']} new={cyc['new']} persisting={cyc['persisting']} "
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

    alert_failed = sum(1 for a in alerts if a["delivered"] is False and not a["skipped"])
    alerts_delivered = sum(1 for a in alerts if a["delivered"] is True)
    alerts_skipped = sum(1 for a in alerts if a["skipped"])
    alert_events = sum(len(a["events"]) for a in alerts)
    alert_new = sum(a["counts"]["new"] for a in alerts)
    alert_resolved = sum(a["counts"]["resolved"] for a in alerts)
    final_gate = cycles[-1]["gate"] if cycles else "PASS"
    worst_risk = "none"
    for r in ("critical", "high", "medium", "low"):
        if any(c["risk"] == r for c in cycles):
            worst_risk = r
            break
    summary = {
        "runs": len(cycles), "targets": len(set(str(u).strip().rstrip("/") for u in (urls or []))),
        "gates": gates, "final_gate": final_gate, "worst_risk": worst_risk,
        "exit_reason": exit_reason, "alert_events": alert_events,
        "alert_new": alert_new, "alert_resolved": alert_resolved,
        "alerts_delivered": alerts_delivered, "alerts_failed": alert_failed,
        "alerts_skipped": alerts_skipped,
    }
    exit_code = 1 if (not interrupted and exit_reason == "max_runs"
                      and (gates.get("FAIL", 0) > 0 or alert_failed > 0)) else 0
    doc = {
        "meta": {
            "generated_at": _now(), "started_at": started,
            "urls": [str(u).strip().rstrip("/") for u in (urls or [])],
            "token_provided": bool(token), "fail_on": fo, "gate_scope": scope,
            "interval": interval_f, "max_runs": max_runs_i,
            "state_used": True, "history_used": True,
            "webhook_configured": bool(webhook), "alert_format": alert_format,
            "alert_min_severity": min_sev, "alert_on_resolved": bool(alert_on_resolved),
            "alert_on_baseline": bool(alert_on_baseline), "alert_dry_run": bool(alert_dry_run),
            "alert_log_used": True,
        },
        "summary": summary, "cycles": cycles, "alerts": alerts,
    }
    stem = f"llmsec-watch-{_ts()}"
    md_path = out / f"{stem}.md"
    json_path = out / f"{stem}.json"
    md_path.write_text(_render_summary_md(doc), encoding="utf-8")
    json_path.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print_fn(f"[llmsec-watch] 值守结束：runs={summary['runs']} gates={gates} exit_reason={exit_reason} "
             f"alerts={alert_events} delivered={alerts_delivered} failed={alert_failed} skipped={alerts_skipped}")
    print_fn(f"    Markdown：{md_path}")
    print_fn(f"    JSON：{json_path}")
    return {"summary": summary, "cycles": cycles, "alerts": alerts,
            "gate": {"verdict": final_gate, "fail_on": fo, "gate_scope": scope},
            "exit_code": exit_code,
            "paths": {"md": str(md_path), "json": str(json_path),
                      "state": str(state_path), "history": str(history_path),
                      "alert_log": str(alert_log_path)}}