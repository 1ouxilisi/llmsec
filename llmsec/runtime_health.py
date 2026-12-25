"""Runtime health / compliance probe for llmsec Guard and Proxy services (v38).

Probes `/healthz` (public) and optionally `/metrics` (Bearer token) of one or
more running `llm-guard --serve` / `llm-proxy` processes and turns the live
state into actionable findings:

- service reachable / known service type / expected version match
- policy and KB manifest hot-reload errors (`error` fields)
- KB manifest misconfiguration (signed manifest without secret, unsigned
  manifest, hot reload disabled while manifest updates are expected)
- audit log disabled
- metrics endpoint unauthorized / unreachable when a token is supplied

The report only keeps whitelisted state fields (never the endpoint token,
upstream URLs, filesystem paths or raw request content).
"""

from __future__ import annotations

import json
import os
import socket
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

SEV_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
SEV_SCORE = {"low": 30, "medium": 60, "high": 85, "critical": 95}
KNOWN_SERVICES = ("llmsec-guard", "llmsec-guard-proxy")
SERVICE_ALIASES = {
    "guard": "llmsec-guard",
    "llmsec-guard": "llmsec-guard",
    "proxy": "llmsec-guard-proxy",
    "llmsec-guard-proxy": "llmsec-guard-proxy",
}

RULES = {
    "RUNTIME-HEALTH-UNREACHABLE": ("high", 88, "确认服务进程已启动、--url 地址/端口正确且网络可达，/healthz 返回 200 JSON。"),
    "RUNTIME-SERVICE-UNKNOWN": ("medium", 74, "确认 --url 指向 llmsec llm-guard 或 llm-proxy 服务，而不是其他 HTTP 服务。"),
    "RUNTIME-VERSION-MISMATCH": ("medium", 76, "升级/重启服务到目标版本，或更新 --expect 版本基线。"),
    "RUNTIME-METRICS-UNAUTHORIZED": ("high", 90, "核对探针 --token 与服务端 --token 一致（服务端 token 变更后需重启进程）。"),
    "RUNTIME-METRICS-UNREACHABLE": ("medium", 78, "检查服务日志与 /metrics 返回码，确认服务未过载且路由正常。"),
    "RUNTIME-KB-RELOAD-ERROR": ("high", 93, "清单文件非法或不可读，旧清单仍在生效；修复 JSON 并原子替换后会自动恢复，/healthz.kb_manifest.error 会清空。"),
    "RUNTIME-KB-SECRET-MISSING": ("critical", 95, "清单带签名但服务端未提供密钥：通过环境变量 SRCHUNTER_KB_SECRET 注入与签名一致的密钥后重启服务。"),
    "RUNTIME-KB-MANIFEST-UNSIGNED": ("medium", 68, "对清单执行 llm-kb --build 生成 HMAC 签名，并在服务端注入 SRCHUNTER_KB_SECRET。"),
    "RUNTIME-KB-RELOAD-DISABLED": ("low", 35, "若清单会在线更新，启动服务时加 --kb-manifest-reload。"),
    "RUNTIME-POLICY-RELOAD-ERROR": ("high", 92, "策略文件非法或不可读，旧策略仍在生效；修复后自动恢复，检查 /healthz.error。"),
    "RUNTIME-AUDIT-DISABLED": ("medium", 70, "生产服务启动时配置 --audit-log，保留可校验的哈希链审计日志。"),
    "RUNTIME-EXPECTED-SERVICE-ABSENT": ("medium", 72, "补充对应服务的 --url 或修正 --expect 版本基线。"),
}

RULE_TITLES = {
    "RUNTIME-HEALTH-UNREACHABLE": "运行时服务不可达",
    "RUNTIME-SERVICE-UNKNOWN": "运行时服务类型未知",
    "RUNTIME-VERSION-MISMATCH": "运行时服务版本与基线不一致",
    "RUNTIME-METRICS-UNAUTHORIZED": "指标端点未授权",
    "RUNTIME-METRICS-UNREACHABLE": "指标端点不可用",
    "RUNTIME-KB-RELOAD-ERROR": "知识库清单热加载失败",
    "RUNTIME-KB-SECRET-MISSING": "签名清单缺少校验密钥",
    "RUNTIME-KB-MANIFEST-UNSIGNED": "知识库清单未签名",
    "RUNTIME-KB-RELOAD-DISABLED": "知识库清单热加载未开启",
    "RUNTIME-POLICY-RELOAD-ERROR": "策略热加载失败",
    "RUNTIME-AUDIT-DISABLED": "审计日志未开启",
    "RUNTIME-EXPECTED-SERVICE-ABSENT": "期望的运行时服务未探测到",
}
STAT_KEYS = ("requests", "allowed", "blocked", "errors", "rate_limited", "audit_errors",
             "kb_checked", "kb_flagged", "forwarded", "blocked_input", "blocked_output",
             "upstream_errors")
POLICY_KEYS = ("name", "version", "sha256", "rules", "disabled_rules", "severity_overrides")


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _ts() -> str:
    return datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]


def _finding(rule: str, target: str, evidence: str) -> dict:
    sev, score, remediation = RULES[rule]
    return {"rule": rule, "severity": sev, "score": score, "target": target,
            "evidence": str(evidence)[:300], "remediation": remediation}


def normalize_service(name: str) -> str:
    return SERVICE_ALIASES.get(str(name or "").strip().lower(), "")


def parse_expect(items) -> dict[str, str]:
    out: dict[str, str] = {}
    if not items:
        return out
    if isinstance(items, str):
        items = [items]
    seq = items.items() if isinstance(items, dict) else [str(x) for x in items]
    for raw in seq:
        if isinstance(raw, tuple):
            k, v = raw
        else:
            if "=" not in str(raw):
                raise ValueError(f"--expect 格式应为 SERVICE=VERSION：{raw}")
            k, v = str(raw).split("=", 1)
        svc = normalize_service(k)
        if not svc:
            raise ValueError(f"--expect 服务名无效（支持 guard/proxy/llmsec-guard/llmsec-guard-proxy）：{k}")
        ver = str(v or "").strip()
        if not ver:
            raise ValueError(f"--expect 缺少版本号：{raw}")
        out[svc] = ver
    return out


def _http_get(url: str, token: str = "", timeout: float = 3.0) -> tuple[int, dict | None, str]:
    req = urllib.request.Request(url, method="GET")
    req.add_header("Accept", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read(2_000_000).decode("utf-8", "replace")
            try:
                data = json.loads(raw)
            except json.JSONDecodeError:
                return r.status, None, "响应不是合法 JSON"
            if not isinstance(data, dict):
                return r.status, None, "响应 JSON 不是对象"
            return r.status, data, ""
    except urllib.error.HTTPError as e:
        try:
            raw = e.read(20_000).decode("utf-8", "replace")
            data = json.loads(raw)
            msg = str((data or {}).get("error") or "")[:160]
        except Exception:  # noqa: BLE001
            msg = ""
        return e.code, None, msg or f"HTTP {e.code}"
    except (urllib.error.URLError, socket.timeout, TimeoutError, OSError) as e:
        reason = getattr(e, "reason", e)
        return 0, None, f"{type(e).__name__}: {reason}"[:200]


def _safe_kb(kb) -> dict | None:
    if not isinstance(kb, dict):
        return None
    return {"enabled": bool(kb.get("enabled")), "count": int(kb.get("count") or 0),
            "signed": bool(kb.get("signed")), "secret": bool(kb.get("secret")),
            "reload": bool(kb.get("reload")), "reloads": int(kb.get("reloads") or 0),
            "error": str(kb.get("error") or "")[:200]}


def _safe_policy(pol) -> dict | None:
    if not isinstance(pol, dict):
        return None
    return {k: pol.get(k) for k in POLICY_KEYS if k in pol}


def _safe_stats(stats) -> dict:
    out: dict = {}
    if not isinstance(stats, dict):
        return out
    for k in STAT_KEYS:
        if k in stats and isinstance(stats[k], int):
            out[k] = stats[k]
    bm = stats.get("by_mode")
    if isinstance(bm, dict):
        out["by_mode"] = {str(k): int(v) for k, v in bm.items() if isinstance(v, int)}
    return out


def probe_endpoint(url: str, token: str = "", timeout: float = 3.0,
                   expected_version: str = "") -> dict:
    base = str(url or "").strip().rstrip("/")
    started = time.monotonic()
    findings: list[dict] = []
    snap: dict = {"url": base, "reachable": False, "service": "", "version": "",
                  "expected_version": expected_version, "health": None, "metrics": {"skipped": True},
                  "findings": findings, "elapsed_ms": 0}
    if not (base.startswith("http://") or base.startswith("https://")):
        findings.append(_finding("RUNTIME-HEALTH-UNREACHABLE", base, "URL 必须以 http:// 或 https:// 开头"))
        return snap
    code, health, err = _http_get(base + "/healthz", token="", timeout=timeout)
    if code != 200 or health is None or health.get("ok") is not True:
        findings.append(_finding("RUNTIME-HEALTH-UNREACHABLE", base,
                                 f"GET /healthz -> {code or 'connect-error'} {err}".strip()))
        snap["elapsed_ms"] = int((time.monotonic() - started) * 1000)
        return snap
    snap["reachable"] = True
    service = str(health.get("service") or "")
    version = str(health.get("version") or "")
    snap["service"] = service
    snap["version"] = version
    if service not in KNOWN_SERVICES:
        findings.append(_finding("RUNTIME-SERVICE-UNKNOWN", base, f"未知 service={service or '-'}"))
    if expected_version and version != expected_version:
        findings.append(_finding("RUNTIME-VERSION-MISMATCH", base,
                                 f"service={service} version={version or '-'} expected={expected_version}"))
    kb = _safe_kb(health.get("kb_manifest"))
    policy = _safe_policy(health.get("policy"))
    policy_err = str(health.get("error") or "")[:200]
    snap["health"] = {
        "fail_on": str(health.get("fail_on") or ""),
        "rate_limit": int(health.get("rate_limit") or 0),
        "rate_window": float(health.get("rate_window") or 0),
        "audit": bool(health.get("audit")),
        "modes": health.get("modes") if isinstance(health.get("modes"), list) else [],
        "stream_mode": str(health.get("stream_mode") or ""),
        "policy": policy,
        "policy_reload": bool(health.get("reload")),
        "policy_reloads": int(health.get("reloads") or 0),
        "policy_error": policy_err,
        "kb_manifest": kb,
    }
    if not snap["health"]["audit"]:
        findings.append(_finding("RUNTIME-AUDIT-DISABLED", base, "healthz.audit=false"))
    if policy_err:
        findings.append(_finding("RUNTIME-POLICY-RELOAD-ERROR", base, policy_err))
    if kb:
        if kb["error"]:
            findings.append(_finding("RUNTIME-KB-RELOAD-ERROR", base, kb["error"]))
        if kb["enabled"]:
            if kb["signed"] and not kb["secret"]:
                findings.append(_finding("RUNTIME-KB-SECRET-MISSING", base,
                                         f"kb_manifest.enabled=true signed=true secret=false count={kb['count']}"))
            elif not kb["signed"]:
                findings.append(_finding("RUNTIME-KB-MANIFEST-UNSIGNED", base,
                                         f"kb_manifest.enabled=true signed=false count={kb['count']}"))
            if not kb["reload"]:
                findings.append(_finding("RUNTIME-KB-RELOAD-DISABLED", base,
                                         f"kb_manifest.enabled=true reload=false count={kb['count']}"))
    if not token:
        snap["metrics"] = {"skipped": True, "reason": "no token supplied"}
    else:
        mcode, metrics, merr = _http_get(base + "/metrics", token=token, timeout=timeout)
        if mcode == 401:
            findings.append(_finding("RUNTIME-METRICS-UNAUTHORIZED", base, "GET /metrics -> 401 unauthorized"))
            snap["metrics"] = {"skipped": False, "ok": False, "status": 401, "error": "unauthorized"}
        elif mcode != 200 or metrics is None or metrics.get("ok") is not True:
            findings.append(_finding("RUNTIME-METRICS-UNREACHABLE", base,
                                     f"GET /metrics -> {mcode or 'connect-error'} {merr}".strip()))
            snap["metrics"] = {"skipped": False, "ok": False, "status": mcode, "error": merr}
        else:
            limits = metrics.get("limits") if isinstance(metrics.get("limits"), dict) else {}
            mkb = _safe_kb(limits.get("kb_manifest"))
            snap["metrics"] = {"skipped": False, "ok": True, "status": 200,
                               "version": str(metrics.get("version") or ""),
                               "stats": _safe_stats(metrics.get("stats")),
                               "kb_manifest": mkb}
            mver = str(metrics.get("version") or "")
            if mver and version and mver != version:
                findings.append(_finding("RUNTIME-VERSION-MISMATCH", base,
                                         f"/healthz version={version} /metrics version={mver}"))
            if mkb and mkb.get("error") and not any(f["rule"] == "RUNTIME-KB-RELOAD-ERROR" for f in findings):
                findings.append(_finding("RUNTIME-KB-RELOAD-ERROR", base, mkb["error"]))
    snap["elapsed_ms"] = int((time.monotonic() - started) * 1000)
    return snap


def _finding_key(f: dict) -> str:
    return f"{f.get('rule', '')}|{f.get('target', '')}"


def _load_state(path) -> dict | None:
    p = Path(path)
    if not p.exists():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception as e:  # noqa: BLE001
        raise ValueError(f"巡检状态文件解析失败：{type(e).__name__}: {e}") from e
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise ValueError("巡检状态文件格式无效：缺少 findings 数组")
    return data


def _save_state(path, doc: dict) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, p)


def _update_state(prev: dict | None, findings: list[dict], now: str) -> tuple[dict, dict]:
    """Compare current findings with previous state and build new state doc."""
    prev_map: dict[str, dict] = {}
    for x in (prev or {}).get("findings", []):
        if isinstance(x, dict):
            k = str(x.get("key") or f"{x.get('rule', '')}|{x.get('target', '')}")
            prev_map[k] = x
    cur: dict[str, dict] = {}
    for f in findings:
        f = dict(f)
        f.setdefault("evidence", "")
        k = _finding_key(f)
        if k in cur:
            continue
        old = prev_map.get(k)
        cur[k] = {"key": k, "rule": str(f.get("rule") or ""), "severity": str(f.get("severity") or "medium"),
                  "target": str(f.get("target") or ""), "evidence": str(f.get("evidence") or "")[:300],
                  "first_seen": str(old.get("first_seen") or now) if old else now,
                  "last_seen": now,
                  "run_count": (int(old.get("run_count") or 0) + 1) if old else 1}
    new_list = [cur[k] for k in cur if k not in prev_map]
    persisting = [cur[k] for k in cur if k in prev_map]
    resolved = []
    for k, old in prev_map.items():
        if k in cur:
            continue
        resolved.append({"key": k, "rule": str(old.get("rule") or ""), "severity": str(old.get("severity") or "medium"),
                         "target": str(old.get("target") or ""), "first_seen": str(old.get("first_seen") or ""),
                         "last_seen": str(old.get("last_seen") or ""), "run_count": int(old.get("run_count") or 0),
                         "resolved_at": now})
    state_doc = {"version": 1, "updated_at": now,
                 "total_runs": int((prev or {}).get("total_runs") or 0) + 1,
                 "last_gate": "", "last_risk": "none",
                 "findings": [cur[k] for k in cur], "last_resolved": resolved}
    changes = {"first_run": prev is None, "new": len(new_list), "persisting": len(persisting),
               "resolved": len(resolved),
               "new_findings": [{"key": x["key"], "rule": x["rule"], "severity": x["severity"],
                                 "target": x["target"], "evidence": x["evidence"]} for x in new_list],
               "persisting_findings": [{"key": x["key"], "rule": x["rule"], "severity": x["severity"],
                                         "target": x["target"], "first_seen": x["first_seen"],
                                         "run_count": x["run_count"]} for x in persisting],
               "resolved_findings": [{"key": x["key"], "rule": x["rule"], "severity": x["severity"],
                                      "target": x["target"], "first_seen": x["first_seen"],
                                      "last_seen": x["last_seen"], "run_count": x["run_count"],
                                      "resolved_at": x["resolved_at"]} for x in resolved]}
    return changes, state_doc


def _gate(findings: list[dict], fail_on: str) -> tuple[str, int]:
    fo = (fail_on or "high").lower()
    if fo == "none":
        return "PASS", 0
    floor = SEV_RANK[fo]
    seen: set[str] = set()
    blocking = []
    for f in findings:
        k = _finding_key(f)
        if k in seen:
            continue
        seen.add(k)
        if SEV_RANK.get(f.get("severity"), 0) >= floor:
            blocking.append(f)
    return ("FAIL" if blocking else "PASS"), len(blocking)


def run_health_check(urls: list[str], out_dir: str | Path, token: str = "",
                     expect=None, timeout: float = 3.0, fail_on: str = "high",
                     state_file: str = "", history: str = "", gate_scope: str = "all",
                     print_fn=print) -> dict:
    fo = (fail_on or "high").lower()
    if fo not in ("none", "low", "medium", "high", "critical"):
        raise ValueError("fail-on 必须是 none / low / medium / high / critical")
    scope = (gate_scope or "all").lower()
    if scope not in ("all", "new"):
        raise ValueError("gate-scope 必须是 all 或 new")
    if scope == "new" and not state_file:
        raise ValueError("--gate-scope new 需要同时提供 --state-file")
    clean_urls: list[str] = []
    for raw in urls or []:
        u = str(raw or "").strip().rstrip("/")
        if not u:
            continue
        if not (u.startswith("http://") or u.startswith("https://")):
            raise ValueError(f"URL 必须以 http:// 或 https:// 开头：{raw}")
        if u not in clean_urls:
            clean_urls.append(u)
    if not clean_urls:
        raise ValueError("至少提供一个 --url")
    try:
        timeout_f = float(timeout)
    except (TypeError, ValueError):
        raise ValueError("--timeout 必须是正数")
    if timeout_f <= 0:
        raise ValueError("--timeout 必须是正数")
    expect_map = parse_expect(expect)
    prev_state = _load_state(state_file) if state_file else None
    targets: list[dict] = []
    all_findings: list[dict] = []
    seen_services: dict[str, str] = {}
    for u in clean_urls:
        snap = probe_endpoint(u, token=token, timeout=timeout_f)
        svc = snap.get("service", "")
        exp = expect_map.get(svc, "")
        if exp:
            snap["expected_version"] = exp
            if snap["reachable"] and snap["version"] != exp:
                snap["findings"].append(_finding("RUNTIME-VERSION-MISMATCH", u,
                                                 f"service={svc} version={snap['version'] or '-'} expected={exp}"))
        if svc:
            seen_services[svc] = u
        targets.append(snap)
        all_findings.extend(snap["findings"])
    for svc, ver in expect_map.items():
        if svc not in seen_services:
            all_findings.append(_finding("RUNTIME-EXPECTED-SERVICE-ABSENT", svc,
                                         f"未探测到服务 {svc}（期望版本 {ver}）"))
    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    all_findings.sort(key=lambda f: (sev_order.get(f["severity"], 9), -int(f.get("score") or 0), f["rule"]))
    by_sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in all_findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
    risk = "none"
    for s in ("critical", "high", "medium", "low"):
        if by_sev.get(s):
            risk = s
            break
    generated = _now()
    changes = None
    state_doc = None
    if state_file:
        changes, state_doc = _update_state(prev_state, all_findings, generated)
    if scope == "new":
        new_keys = {x["key"] for x in (changes or {}).get("new_findings", [])}
        gate_candidates = [f for f in all_findings if _finding_key(f) in new_keys]
    else:
        gate_candidates = all_findings
    gate, blocking = _gate(gate_candidates, fo)
    if state_doc is not None:
        state_doc["last_gate"] = gate
        state_doc["last_risk"] = risk
    reachable = sum(1 for t in targets if t.get("reachable"))
    summary = {"targets": len(targets), "reachable": reachable, "finding_count": len(all_findings),
               "by_severity": by_sev, "risk": risk, "blocking": blocking, "findings": all_findings,
               "gate_scope": scope, "fail_on": fo}
    if changes is not None:
        summary["changes"] = changes
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    stem = f"llmsec-health-{_ts()}"
    md = ["# 运行时健康与合规探针报告", "",
          f"- 生成时间：{generated}",
          f"- 目标服务：{summary['targets']} 个 ｜ 可达：**{summary['reachable']}** ｜ 发现：**{summary['finding_count']}** ｜ 阻断项：{summary['blocking']}",
          f"- 风险：**{summary['risk']}** ｜ 门禁：**{gate}**（fail_on={fo}，scope={scope}）",
          f"- 严重级分布：critical={by_sev['critical']} / high={by_sev['high']} / medium={by_sev['medium']} / low={by_sev['low']}"]
    if changes is not None:
        md.append(f"- 巡检变化：新增 **{changes['new']}** ｜ 持续 {changes['persisting']} ｜ 已恢复 {changes['resolved']}"
                  + ("（首次巡检建立基线）" if changes.get("first_run") else ""))
    md.append("")
    md += ["## 发现", ""]
    if all_findings:
        for f in all_findings:
            md.append(f"- [{f['severity'].upper()}] `{f['rule']}`（score={f['score']}）目标 `{f['target']}`：{f['evidence']}")
            md.append(f"  - 处置：{f['remediation']}")
    else:
        md.append("未发现问题。")
    if changes is not None:
        md += ["", "## 巡检变化", "", "### 新增发现", ""]
        if changes["new_findings"]:
            for x in changes["new_findings"]:
                md.append(f"- [{x['severity'].upper()}] `{x['rule']}` 目标 `{x['target']}`：{x['evidence']}")
        else:
            md.append("无新增。")
        md += ["", "### 已恢复", ""]
        if changes["resolved_findings"]:
            for x in changes["resolved_findings"]:
                md.append(f"- [{x['severity'].upper()}] `{x['rule']}` 目标 `{x['target']}`（首次 {x['first_seen']} ｜ 最近 {x['last_seen']} ｜ 连续 {x['run_count']} 次 ｜ 恢复 {x['resolved_at']}）")
        else:
            md.append("无恢复。")
    md += ["", "## 服务快照", ""]
    for t in targets:
        if not t.get("reachable"):
            md.append(f"- `{t['url']}`：**UNREACHABLE**（{t.get('elapsed_ms', 0)} ms）")
            continue
        h = t.get("health") or {}
        kb = h.get("kb_manifest") or {}
        pol = h.get("policy") or {}
        md.append(f"### `{t['url']}` — {t['service']} v{t['version']}")
        md.append("")
        md.append(f"- 期望版本：{t.get('expected_version') or '-'} ｜ fail_on={h.get('fail_on') or '-'} ｜ 限流={h.get('rate_limit')}/{h.get('rate_window')}s ｜ 审计日志：{'on' if h.get('audit') else 'off'}"
                  + (f" ｜ stream_mode={h.get('stream_mode')}" if h.get("stream_mode") else ""))
        if pol:
            md.append(f"- 策略：name={pol.get('name') or '-'} version={pol.get('version')} rules={pol.get('rules')} disabled={pol.get('disabled_rules')} overrides={pol.get('severity_overrides')} sha256={str(pol.get('sha256') or '')[:16]}… ｜ 热加载={'on' if h.get('policy_reload') else 'off'} reloads={h.get('policy_reloads', 0)} error={h.get('policy_error') or '无'}")
        if kb:
            md.append(f"- 知识库清单：enabled={kb.get('enabled')} count={kb.get('count')} signed={kb.get('signed')} secret={kb.get('secret')} ｜ 热加载={'on' if kb.get('reload') else 'off'} reloads={kb.get('reloads', 0)} error={kb.get('error') or '无'}")
        m = t.get("metrics") or {}
        if m.get("skipped"):
            md.append(f"- 指标：未探测（{m.get('reason') or 'skipped'}）")
        elif m.get("ok"):
            st = m.get("stats") or {}
            st_txt = " ".join(f"{k}={v}" for k, v in st.items() if k != "by_mode")
            md.append(f"- 指标：version={m.get('version')} ｜ {st_txt or '无计数'}")
        else:
            md.append(f"- 指标：**不可用**（status={m.get('status')} error={m.get('error') or '-'}）")
        md.append("")
    md += ["## 边界", "",
           "- 本报告只读取服务公开的 `/healthz` 与受 Bearer 保护的 `/metrics` 白名单字段，不包含 token、上游地址、文件路径或请求/响应原文。",
           "- `/healthz` 不鉴权，生产应仅监听本机或可信内网；`/metrics` 需提供与服务端一致的 `--token`。",
           "- 探针每次执行是一次瞬时快照；`--state-file` 通过本地 JSON 记录活动发现并比较新增/持续/已恢复，状态文件损坏会报错退出而不是静默重置；`--history` 追加 JSONL 摘要；`--gate-scope new` 只用新增发现判定门禁，`fail_on=none` 只报告不阻断。", ""]
    md_path = out / f"{stem}.md"
    md_path.write_text("\n".join(md), encoding="utf-8")
    if state_file and state_doc is not None:
        _save_state(state_file, state_doc)
    if history:
        hp = Path(history)
        hp.parent.mkdir(parents=True, exist_ok=True)
        hist_entry = {"timestamp": generated, "gate": gate, "gate_scope": scope, "fail_on": fo,
                      "risk": risk, "targets": summary["targets"], "reachable": reachable,
                      "finding_count": summary["finding_count"], "blocking": blocking,
                      "by_severity": by_sev,
                      "changes": ({"new": changes["new"], "persisting": changes["persisting"],
                                   "resolved": changes["resolved"], "first_run": changes["first_run"]}
                                  if changes is not None else None)}
        with hp.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(hist_entry, ensure_ascii=False) + "\n")
    payload = {"meta": {"generated_at": generated, "urls": clean_urls, "token_provided": bool(token),
                        "timeout": timeout_f, "fail_on": fo, "expect": expect_map,
                        "gate_scope": scope, "state_used": bool(state_file), "history_used": bool(history)},
               "summary": summary, "targets": targets,
               "gate": {"verdict": gate, "fail_on": fo, "blocking": blocking, "gate_scope": scope}}
    json_path = out / f"{stem}.json"
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print_fn(f"[llmsec-health] targets={summary['targets']} reachable={summary['reachable']} "
             f"findings={summary['finding_count']} blocking={blocking} risk={summary['risk']} gate={gate}"
             + (f" new={changes['new']} persisting={changes['persisting']} resolved={changes['resolved']}" if changes is not None else ""))
    for f in all_findings:
        print_fn(f"    [{f['severity']}] {f['rule']} — {f['target']}：{f['evidence']}")
    print_fn(f"    Markdown：{md_path}")
    print_fn(f"    JSON：{json_path}")
    return {"summary": summary, "targets": targets,
            "gate": {"verdict": gate, "fail_on": fo, "blocking": blocking, "gate_scope": scope},
            "paths": {"md": str(md_path), "json": str(json_path)}}
