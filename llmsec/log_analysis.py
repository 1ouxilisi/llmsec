"""Guard / proxy JSONL audit log analysis and alerting (v19).

Reads audit events emitted by `llm-guard --serve`, `llm-proxy` or `guard` HTTP
services (JSONL, one event per line), computes runtime metrics and raises
rule-based alerts. Never prints or copies raw prompt/response content; audit
events only contain hashes/counters/rules.
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from .audit_chain import make_anchor, verify_anchor, verify_files

SEV_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
SENSITIVE_RULES = {
    "GUARD-SECRET-IN-PROMPT",
    "GUARD-SECRET-LEAK",
    "GUARD-SYSTEM-PROMPT-LEAK",
    "GUARD-SYSTEM-PROMPT-EXTRACT",
    "GUARD-EXFIL-URL",
}
UPSTREAM_ERROR_STAGES = {"upstream_error", "upstream_timeout", "upstream_unreachable",
                         "upstream_too_large", "output_uninspectable"}


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _ts() -> str:
    return datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]


def _status(e: dict) -> int:
    try:
        return int(e.get("status") or 0)
    except (TypeError, ValueError):
        return 0


def _verdict(e: dict) -> str:
    v = str(e.get("verdict") or "").upper()
    if v in ("ALLOW", "BLOCK", "RATE_LIMITED", "ERROR"):
        return v
    code = _status(e)
    if code == 200:
        return "ALLOW"
    if code == 403:
        return "BLOCK"
    if code == 429:
        return "RATE_LIMITED"
    return "ERROR"


def _stage(e: dict) -> str:
    st = str(e.get("stage") or "").strip()
    if st:
        return st
    code = _status(e)
    if code in (200, 403):
        return "guard"
    if code == 429:
        return "rate_limit"
    return "error"


def _rules(e: dict) -> list[str]:
    r = e.get("rules")
    if isinstance(r, list):
        return [str(x) for x in r if x]
    if isinstance(r, str) and r:
        return [r]
    return []


def collect_log_files(paths: list[str]) -> list[Path]:
    out: list[Path] = []
    for raw in paths:
        p = Path(raw).resolve()
        if not p.exists():
            raise FileNotFoundError(f"日志路径不存在：{p}")
        if p.is_dir():
            out.extend(sorted(x for x in p.rglob("*.jsonl") if x.is_file()))
        elif p.is_file():
            out.append(p)
    return out


def load_events(paths: list[str]) -> tuple[list[dict], list[dict], list[str]]:
    files = collect_log_files(paths)
    events: list[dict] = []
    parse_errors: list[dict] = []
    for fp in files:
        try:
            lines = fp.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as e:
            parse_errors.append({"file": str(fp), "line": 0, "error": f"read error: {type(e).__name__}"})
            continue
        for no, line in enumerate(lines, start=1):
            s = line.strip()
            if not s:
                continue
            try:
                obj = json.loads(s)
            except Exception as e:  # noqa: BLE001
                parse_errors.append({"file": fp.name, "line": no, "error": f"invalid JSON: {type(e).__name__}"})
                continue
            if not isinstance(obj, dict):
                parse_errors.append({"file": fp.name, "line": no, "error": "event is not a JSON object"})
                continue
            events.append(obj)
    return events, parse_errors, [str(x) for x in files]


def analyze_events(events: list[dict], parse_errors: list[dict] | None = None,
                   files: list[str] | None = None, repeated_blocks: int = 5,
                   chain_info: dict | None = None, require_chain: bool = False,
                   anchor_info: dict | None = None) -> dict:
    parse_errors = parse_errors or []
    by_verdict: dict[str, int] = {}
    by_status: dict[str, int] = {}
    by_stage: dict[str, int] = {}
    by_mode: dict[str, int] = {}
    blocked_rules: dict[str, int] = {}
    all_rules: dict[str, int] = {}
    by_hour: dict[str, int] = {}
    remotes: dict[str, dict] = {}
    timestamps: list[str] = []
    for e in events:
        verdict = _verdict(e)
        code = _status(e)
        stage = _stage(e)
        mode = str(e.get("mode") or "unknown")
        by_verdict[verdict] = by_verdict.get(verdict, 0) + 1
        by_status[str(code)] = by_status.get(str(code), 0) + 1
        by_stage[stage] = by_stage.get(stage, 0) + 1
        by_mode[mode] = by_mode.get(mode, 0) + 1
        ts = str(e.get("ts") or "")
        if ts:
            timestamps.append(ts)
            hour = ts[:13] if len(ts) >= 13 else ts
        else:
            hour = "unknown"
        by_hour[hour] = by_hour.get(hour, 0) + 1
        rules = _rules(e)
        for r in rules:
            all_rules[r] = all_rules.get(r, 0) + 1
        if verdict == "BLOCK":
            for r in rules:
                blocked_rules[r] = blocked_rules.get(r, 0) + 1
        remote = str(e.get("remote") or "unknown")
        rr = remotes.setdefault(remote, {"remote": remote, "total": 0, "blocked": 0,
                                         "rate_limited": 0, "unauthorized": 0, "errors": 0})
        rr["total"] += 1
        if verdict == "BLOCK":
            rr["blocked"] += 1
        if verdict == "RATE_LIMITED":
            rr["rate_limited"] += 1
        if code == 401:
            rr["unauthorized"] += 1
        if verdict == "ERROR" and verdict != "BLOCK":
            rr["errors"] += 1
    allowed = by_verdict.get("ALLOW", 0)
    blocked = by_verdict.get("BLOCK", 0)
    rate_limited = by_verdict.get("RATE_LIMITED", 0)
    errors = by_verdict.get("ERROR", 0)
    upstream_errors = 0
    for e in events:
        st = _stage(e)
        if st in UPSTREAM_ERROR_STAGES or _status(e) in (502, 504):
            upstream_errors += 1
    top_remotes = sorted(remotes.values(), key=lambda r: (-r["blocked"], -r["total"], r["remote"]))[:20]
    alerts: list[dict] = []
    sensitive_hits = {r: n for r, n in blocked_rules.items() if r in SENSITIVE_RULES}
    if sensitive_hits:
        alerts.append({"code": "SENSITIVE_RULE_BLOCKED", "severity": "high",
                       "title": "敏感类 Guard 规则触发阻断",
                       "detail": ", ".join(f"{k}={v}" for k, v in sorted(sensitive_hits.items()))})
    repeated = [r for r in top_remotes if r["blocked"] >= max(1, int(repeated_blocks))]
    if repeated:
        alerts.append({"code": "REPEATED_BLOCK_SOURCE", "severity": "high",
                       "title": f"同一来源多次被阻断（>= {int(repeated_blocks)} 次）",
                       "detail": ", ".join(f"{r['remote']}={r['blocked']}" for r in repeated)})
    unauth = [r for r in remotes.values() if r["unauthorized"] >= 5]
    if unauth:
        alerts.append({"code": "UNAUTH_BURST", "severity": "medium",
                       "title": "同一来源多次鉴权失败（>= 5 次）",
                       "detail": ", ".join(f"{r['remote']}={r['unauthorized']}" for r in sorted(unauth, key=lambda x: -x['unauthorized']))})
    if rate_limited > 0:
        alerts.append({"code": "RATE_LIMIT_TRIGGERED", "severity": "medium" if rate_limited >= 5 else "low",
                       "title": "限流触发",
                       "detail": f"rate_limited={rate_limited}"})
    if upstream_errors >= 3:
        alerts.append({"code": "UPSTREAM_ERRORS", "severity": "medium",
                       "title": "上游/输出检查错误增多（>= 3）",
                       "detail": f"upstream_errors={upstream_errors}"})
    if chain_info is not None:
        if chain_info.get("present") and not chain_info.get("valid"):
            bad_files = [f.get("file") for f in chain_info.get("files", []) if f.get("present") and not f.get("valid")]
            alerts.append({"code": "AUDIT_CHAIN_BROKEN", "severity": "high",
                           "title": "审计日志哈希链校验失败（疑似被篡改/删改/重排）",
                           "detail": f"issues={chain_info.get('issue_count', 0)} files={', '.join(str(x) for x in bad_files[:10])}"})
        if require_chain and not chain_info.get("present"):
            alerts.append({"code": "AUDIT_CHAIN_MISSING", "severity": "medium",
                           "title": "审计日志缺少哈希链（旧格式或未启用链式审计）",
                           "detail": f"files={len(files or [])}"})
    if anchor_info is not None and not anchor_info.get("valid"):
        issues = anchor_info.get("issues") or []
        codes = sorted({str(i.get("code")) for i in issues})
        alerts.append({"code": "AUDIT_ANCHOR_MISMATCH", "severity": "high",
                       "title": "审计日志与外部锚点不一致（整链被重写/截断/文件缺失）",
                       "detail": f"issues={anchor_info.get('issue_count', 0)} codes={','.join(codes)}"})
    total = len(events)
    summary = {
        "events": total, "files": len(files or []), "parse_errors": len(parse_errors),
        "allowed": allowed, "blocked": blocked, "rate_limited": rate_limited, "errors": errors,
        "upstream_errors": upstream_errors,
        "by_verdict": dict(sorted(by_verdict.items())),
        "by_status": dict(sorted(by_status.items())),
        "by_stage": dict(sorted(by_stage.items())),
        "by_mode": dict(sorted(by_mode.items())),
        "blocked_rules": dict(sorted(blocked_rules.items(), key=lambda kv: (-kv[1], kv[0]))),
        "all_rules": dict(sorted(all_rules.items(), key=lambda kv: (-kv[1], kv[0]))),
        "top_remotes": top_remotes,
        "by_hour": dict(sorted(by_hour.items())),
        "first_ts": min(timestamps) if timestamps else "",
        "last_ts": max(timestamps) if timestamps else "",
        "alerts": alerts,
        "alert_count": len(alerts),
        "max_alert_severity": max((a["severity"] for a in alerts), key=lambda s: SEV_RANK.get(s, 0), default=""),
        "repeated_blocks_threshold": int(repeated_blocks),
    }
    if chain_info is not None:
        summary["audit_chain"] = chain_info
        summary["require_chain"] = bool(require_chain)
    if anchor_info is not None:
        summary["audit_anchor"] = anchor_info
    summary["risk"] = "ALERT" if alerts else "OK"
    return summary


def _gate(summary: dict, fail_on_alert: str) -> str:
    fo = (fail_on_alert or "none").lower()
    if fo == "none":
        return "PASS"
    limit = SEV_RANK.get(fo, 99)
    for a in summary.get("alerts", []):
        if SEV_RANK.get(str(a.get("severity") or ""), 0) >= limit:
            return "FAIL"
    return "PASS"


def run_log_analysis(paths: list[str], out_dir: str | Path, repeated_blocks: int = 5,
                     fail_on_alert: str = "none", print_fn=print,
                     require_chain: bool = False, anchor: str | Path | None = None,
                     anchor_out: str | Path | None = None) -> dict:
    fo = (fail_on_alert or "none").lower()
    if fo not in ("none", "low", "medium", "high", "critical"):
        raise ValueError("fail-on-alert 必须是 none / low / medium / high / critical")
    events, parse_errors, files = load_events(list(paths))
    chain_info = verify_files(files)
    anchor_info = None
    anchor_path = None
    if anchor:
        anchor_path = Path(anchor)
        if not anchor_path.exists():
            raise FileNotFoundError(f"锚点文件不存在：{anchor_path}")
        try:
            anchor_doc = json.loads(anchor_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as e:
            raise ValueError(f"锚点文件 JSON 解析失败（第 {e.lineno} 行）：{e.msg}") from e
        try:
            anchor_info = verify_anchor(files, anchor_doc)
        except ValueError as e:
            raise ValueError(f"锚点文件无效：{e}") from e
    anchor_saved = ""
    if anchor_out:
        if not chain_info.get("present") or not chain_info.get("valid"):
            raise ValueError("日志哈希链缺失或校验失败，拒绝生成外部锚点")
        doc = make_anchor(files)
        ap = Path(anchor_out)
        ap.parent.mkdir(parents=True, exist_ok=True)
        ap.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        anchor_saved = str(ap)
    summary = analyze_events(events, parse_errors, files, repeated_blocks=repeated_blocks,
                             chain_info=chain_info, require_chain=require_chain,
                             anchor_info=anchor_info)
    if anchor_saved:
        summary["anchor_out"] = anchor_saved
    gate = _gate(summary, fo)
    generated = _now()
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    stem = f"llmsec-logs-{_ts()}"
    md = ["# Guard / Proxy 审计日志分析报告", "",
          f"- 生成时间：{generated}",
          f"- 日志文件：{len(files)} 个 ｜ 事件：**{summary['events']}** ｜ 解析错误：{summary['parse_errors']}",
          f"- 时间范围：{summary['first_ts'] or '-'} ~ {summary['last_ts'] or '-'}",
          f"- 放行：{summary['allowed']} ｜ 阻断：**{summary['blocked']}** ｜ 限流：{summary['rate_limited']} ｜ 错误：{summary['errors']} ｜ 上游/输出错误：{summary['upstream_errors']}",
          f"- 风险：**{summary['risk']}** ｜ 告警：{summary['alert_count']} ｜ 门禁：**{gate}**（fail_on_alert={fo}）", "",
          "## 告警", ""]
    if summary["alerts"]:
        for a in summary["alerts"]:
            md.append(f"- [{str(a['severity']).upper()}] `{a['code']}` {a['title']}：{a['detail']}")
    else:
        md.append("无告警。")
    ch = summary.get("audit_chain") or {}
    if ch:
        if ch.get("present"):
            md += ["", "## 审计链完整性", "",
                   f"- 哈希链：**{'VALID' if ch.get('valid') else 'BROKEN'}** ｜ 链记录 {ch.get('chained', 0)} 条 ｜ 旧格式 {ch.get('legacy', 0)} 条 ｜ 问题 {ch.get('issue_count', 0)} 个 ｜ 失效文件 {ch.get('invalid_files', 0)} 个"]
            for fi in ch.get("files", []):
                if fi.get("present") and not fi.get("valid"):
                    md.append(f"- `{fi.get('file')}`：issues={fi.get('issue_count')}，last_seq={fi.get('last_seq')}")
                    for it in fi.get("issues", [])[:10]:
                        md.append(f"  - 第 {it.get('line')} 行 `{it.get('code')}`：{it.get('detail')}")
        else:
            md += ["", "## 审计链完整性", "", "- 未发现哈希链记录（旧格式日志）；如需篡改可发现，请使用 v23+ 服务生成审计日志并加 `--require-chain` 门禁。"]
    an = summary.get("audit_anchor") or {}
    if an:
        md += ["", "## 外部锚点校验", "",
               f"- 锚点校验：**{'VALID' if an.get('valid') else 'MISMATCH'}** ｜ 锚定文件 {an.get('checked', 0)} 个 ｜ 问题 {an.get('issue_count', 0)} 个"
               + (f" ｜ 锚点生成时间 {an.get('anchor_generated_at')}" if an.get("anchor_generated_at") else "")]
        for it in an.get("issues", [])[:10]:
            md.append(f"- `{it.get('file')}` `{it.get('code')}`：{it.get('detail')}")
        if not an.get("valid"):
            md.append("- 说明：哈希链本身可能仍然“自洽”（整链被重写并重新计算），但锚点记录了此前已确认的链头，任何历史重写/截断都会与此不一致。")
    if summary.get("anchor_out"):
        md += ["", f"- 已写入外部锚点：`{summary['anchor_out']}`"]
    md += ["", "## 按结论 / 状态 / 阶段", "",
           f"- verdict：{', '.join(f'{k}={v}' for k, v in summary['by_verdict'].items()) or '无'}",
           f"- status：{', '.join(f'{k}={v}' for k, v in summary['by_status'].items()) or '无'}",
           f"- stage：{', '.join(f'{k}={v}' for k, v in summary['by_stage'].items()) or '无'}",
           f"- mode：{', '.join(f'{k}={v}' for k, v in summary['by_mode'].items()) or '无'}", "",
           "## 阻断规则 Top", ""]
    if summary["blocked_rules"]:
        md += ["| 规则 | 阻断次数 |", "| --- | ---: |"]
        for r, n in summary["blocked_rules"].items():
            md.append(f"| `{r}` | {n} |")
    else:
        md.append("无阻断规则。")
    md += ["", "## 来源 IP Top", ""]
    if summary["top_remotes"]:
        md += ["| 来源 | 事件 | 阻断 | 限流 | 401 | 错误 |", "| --- | ---: | ---: | ---: | ---: | ---: |"]
        for r in summary["top_remotes"]:
            md.append(f"| `{r['remote']}` | {r['total']} | {r['blocked']} | {r['rate_limited']} | {r['unauthorized']} | {r['errors']} |")
    else:
        md.append("无来源记录。")
    md += ["", "## 按小时分布", ""]
    if summary["by_hour"]:
        md += ["| 小时 | 事件数 |", "| --- | ---: |"]
        for h, n in summary["by_hour"].items():
            md.append(f"| `{h}` | {n} |")
    else:
        md.append("无时间分布。")
    if parse_errors:
        md += ["", "## 解析错误（最多展示 20 条）", ""]
        for pe in parse_errors[:20]:
            md.append(f"- `{pe['file']}` 第 {pe['line']} 行：{pe['error']}")
    md += ["", "## 边界", "",
           "- 本报告只分析本地 JSONL 审计日志的元数据/计数/规则/哈希，不读取或还原 prompt/响应原文。",
           "- 告警为启发式阈值规则，阈值可在 CLI 用 `--repeated-blocks` 调整；需结合业务与人工复核。", ""]
    md_path = out / f"{stem}.md"
    md_path.write_text("\n".join(md), encoding="utf-8")
    payload = {"meta": {"generated_at": generated, "files": files, "fail_on_alert": fo,
                               "require_chain": bool(require_chain),
                               "anchor": str(anchor_path) if anchor_path else "",
                               "anchor_out": summary.get("anchor_out", "")},
               "summary": summary, "gate": {"verdict": gate, "fail_on_alert": fo},
               "parse_errors": parse_errors[:200]}
    json_path = out / f"{stem}.json"
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    chain_txt = ("none" if not chain_info.get("present")
                 else ("VALID" if chain_info.get("valid") else "BROKEN"))
    anchor_txt = ""
    if anchor_info is not None:
        anchor_txt = f" anchor={'VALID' if anchor_info.get('valid') else 'MISMATCH'}"
    print_fn(f"[llmsec-logs] files={len(files)} events={summary['events']} allowed={summary['allowed']} "
             f"blocked={summary['blocked']} rate_limited={summary['rate_limited']} errors={summary['errors']} "
             f"chain={chain_txt}{anchor_txt} alerts={summary['alert_count']} risk={summary['risk']} gate={gate}")
    for a in summary["alerts"]:
        print_fn(f"    [{a['severity']}] {a['code']} {a['title']} — {a['detail']}")
    print_fn(f"    Markdown：{md_path}")
    print_fn(f"    JSON：{json_path}")
    return {"summary": summary, "gate": {"verdict": gate, "fail_on_alert": fo},
            "parse_errors": parse_errors, "paths": {"md": str(md_path), "json": str(json_path)},
            "files": files}