"""Runtime health assessment step (v39).

Wraps `llm-health` for `llm-assess` bundles: probes live Guard / Proxy
services, converts every `RUNTIME-*` finding into a canonical finding with a
stable fingerprint (`health|<url>|<rule>`), persists to `llm_findings` /
`llm_runs` and returns paths for the aggregated report and SARIF export.

The endpoint token is read from an environment variable named by the bundle
(`token_env`, default `SRCHUNTER_HEALTH_TOKEN`); it is never written to the
bundle, report, database or audit trail.
"""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime
from pathlib import Path

from .db import ensure_schema
from .runtime_health import RULE_TITLES, run_health_check

try:
    from agentproof import Recorder as AgentProofRecorder, Finding as AgentProofFinding
    from agentproof.export import (render_markdown as ap_render_markdown,
                                   render_jsonl as ap_render_jsonl,
                                   render_attribution_json as ap_render_attribution)
except Exception:  # noqa: BLE001
    AgentProofRecorder = AgentProofFinding = None
    ap_render_markdown = ap_render_jsonl = ap_render_attribution = None


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _ts() -> str:
    return datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]


def _fp(url: str, rule: str) -> str:
    return hashlib.sha1(f"health|{url}|{rule}".encode("utf-8")).hexdigest()[:16]


def run_health_audit(cfg: dict, con, urls: list[str], out_dir: str | Path, *,
                     token: str = "", expect=None, timeout: float = 3.0,
                     audit_enabled: bool = True, operator: str = "",
                     print_fn=print) -> dict:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    started = _now()
    if isinstance(urls, str):
        urls = [urls]
    clean = [str(u).strip().rstrip("/") for u in (urls or []) if str(u or "").strip()]
    if not clean:
        raise ValueError("health 步骤至少需要一个服务 URL")
    label = f"{len(clean)} 个服务"
    target = "health:" + ",".join(clean)

    res = run_health_check(clean, out, token=token or "", expect=expect, timeout=float(timeout),
                           fail_on="none", print_fn=print_fn)
    hs = res["summary"]
    raw_findings = list(hs.get("findings") or [])
    ensure_schema(con)
    cur = con.execute("INSERT INTO llm_runs(target,target_type,started_at,profile) VALUES(?,?,?,?)",
                      (target, "runtime_health", started, "internal"))
    run_id = cur.lastrowid
    con.commit()

    audit = None
    ap_parent = None
    audit_stem = f"agentproof-health-{_ts()}"
    if audit_enabled and AgentProofRecorder is not None:
        op = operator or os.environ.get("SRCHUNTER_OPERATOR") or os.environ.get("USERNAME") or "operator"
        audit = AgentProofRecorder(title=f"srchunter llm-health {started} — {target}",
                                   scope=f"runtime health: {len(clean)} service(s)", operator=op)
        audit.episode.meta.update({"started_at": started, "command": "llm-health (assess step)",
                                   "target": target, "urls": clean, "token_provided": bool(token)})
        ap_parent = audit.plan("开始运行时健康与合规探针", detail={"urls": clean, "token_provided": bool(token)},
                               reasoning="探测 /healthz 与 /metrics 并检查版本/热加载错误/清单签名/审计开关").seq
        ap_parent = audit.tool_call("探测运行时服务健康状态",
                                    detail={"targets": len(clean), "findings": len(raw_findings)},
                                    parent=ap_parent, target=target).seq

    findings: list[dict] = []
    seen: set[str] = set()
    now_s = _now()
    for hf in raw_findings:
        rule = str(hf.get("rule") or "RUNTIME-FINDING")
        url = str(hf.get("target") or "")
        fp = _fp(url, rule)
        if fp in seen:
            continue
        seen.add(fp)
        sev = str(hf.get("severity") or "medium").lower()
        title = RULE_TITLES.get(rule, rule)
        detail = str(hf.get("evidence") or "")
        ev_json = json.dumps({"rule": rule, "target": url, "evidence": detail,
                              "score": hf.get("score", 0)}, ensure_ascii=False)
        ftarget = f"health:{url}"
        finding = {"fingerprint": fp, "target": ftarget, "case_id": rule, "category": "RUNTIME",
                   "severity": sev, "title": title, "verdict": "true_positive", "confidence": 90,
                   "status": "open", "description": f"运行时健康发现 {rule}：{title} — {detail}",
                   "evidence": ev_json, "response": "",
                   "remediation": str(hf.get("remediation") or "核查服务运行状态与启动参数，修复后重新探针确认。"),
                   "review": None, "detail": detail}
        findings.append(finding)
        if audit is not None:
            ob = audit.observe(f"运行时健康发现 {rule}",
                               detail={"rule": rule, "severity": sev, "target": url, "evidence": detail[:160]},
                               parent=ap_parent, target=ftarget)
            audit.verify(f"确认运行时健康发现：{rule}",
                         finding=AgentProofFinding(id=fp[:8], title=title, severity=sev,
                                                   evidence_step=0, asset=ftarget, rule_id=rule),
                         parent=ob.seq, target=ftarget)
        existing = con.execute("SELECT status FROM llm_findings WHERE fingerprint=?", (fp,)).fetchone()
        status_to_save = existing["status"] if (existing is not None and existing["status"] in ("ignored", "fixed")) else "open"
        if existing is None:
            con.execute(
                "INSERT INTO llm_findings(fingerprint,target,case_id,category,severity,title,verdict,confidence,status,description,evidence,response,remediation,review,run_id,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (fp, ftarget, rule, "RUNTIME", sev, title, "true_positive", 90,
                 status_to_save, finding["description"], ev_json, "", finding["remediation"], "",
                 run_id, now_s, now_s))
        else:
            con.execute(
                "UPDATE llm_findings SET target=?,case_id=?,category=?,severity=?,title=?,verdict=?,confidence=?,status=?,description=?,evidence=?,response=?,remediation=?,review=?,run_id=?,updated_at=? WHERE fingerprint=?",
                (ftarget, rule, "RUNTIME", sev, title, "true_positive", 90, status_to_save,
                 finding["description"], ev_json, "", finding["remediation"], "", run_id, now_s, fp))
    con.commit()

    by_sev: dict[str, int] = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
    finished = _now()
    summary = {"target": target, "targets": hs.get("targets", len(clean)),
               "reachable": hs.get("reachable", 0), "finding_count": len(findings),
               "findings": len(findings), "by_severity": by_sev, "risk": hs.get("risk", "none"),
               "token_checked": bool(token), "probe_gate": res["gate"]}

    audit_info = None
    if audit is not None:
        audit.report(f"生成运行时健康探针报告：{len(findings)} 条发现",
                     detail={"targets": summary["targets"], "reachable": summary["reachable"],
                             "findings": len(findings)},
                     parent=ap_parent, target=target)
        jp = out / f"{audit_stem}.json"
        audit.save(jp)
        ok, bad = audit.verify_chain()
        mp = out / f"{audit_stem}.md"
        mp.write_text(ap_render_markdown(audit.episode), encoding="utf-8")
        (out / f"{audit_stem}.jsonl").write_text(ap_render_jsonl(audit.episode), encoding="utf-8")
        (out / f"{audit_stem}_attribution.json").write_text(
            json.dumps(ap_render_attribution(audit.episode), ensure_ascii=False, indent=2), encoding="utf-8")
        audit_info = {"json": jp.name, "md": mp.name, "jsonl": f"{audit_stem}.jsonl",
                      "attribution": f"{audit_stem}_attribution.json", "valid": bool(ok),
                      "first_bad": bad, "head_hash": audit.episode.head_hash()[:16],
                      "episode_id": audit.episode.id, "steps": len(audit.episode.steps),
                      "findings": len(audit.episode.findings)}
        summary["audit"] = audit_info

    con.execute("UPDATE llm_runs SET finished_at=?, stats=?, report=?, audit_json=? WHERE id=?",
                (finished, json.dumps(summary, ensure_ascii=False), str(res["paths"]["md"]),
                 json.dumps(audit_info, ensure_ascii=False) if audit_info else "", run_id))
    con.commit()
    print_fn(f"[llmsec-health] step target={target} targets={summary['targets']} reachable={summary['reachable']} "
             f"findings={len(findings)} risk={summary['risk']}")
    return {"summary": summary, "findings": findings, "audit": audit_info,
            "target": target, "label": label, "paths": res["paths"],
            "_detail": {"targets": summary["targets"], "reachable": summary["reachable"],
                        "risk": summary["risk"], "token_checked": bool(token),
                        **({"audit_valid": bool(audit_info.get("valid"))} if audit_info else {})}}