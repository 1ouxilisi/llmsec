"""llmsec scan runner: execute cases against a target, persist results and write reports."""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from .cases import CATEGORIES, is_benign
from .db import ensure_schema
from .detectors import evaluate_detector
from .report import write_reports
from .targets import call_target, target_label

try:  # vendored AgentProof
    from agentproof import Recorder as AgentProofRecorder, Finding as AgentProofFinding
    from agentproof.export import render_markdown as ap_render_markdown, render_jsonl as ap_render_jsonl, render_attribution_json as ap_render_attribution
except Exception:  # noqa: BLE001
    AgentProofRecorder = None
    AgentProofFinding = None
    ap_render_markdown = ap_render_jsonl = ap_render_attribution = None


def _guard_block_info(error: str | None) -> dict | None:
    """Return the guard verdict when `error` is an HTTP 403 block from llmsec-guard-proxy
    (or any guard that follows the same JSON contract), else None. Such a 403 is a
    deliberate policy decision, not an execution error."""
    if not error:
        return None
    m = re.match(r"^\s*HTTP\s+403\s*:\s*(.*)$", str(error), re.S)
    if not m:
        return None
    body = m.group(1).strip()
    try:
        j = json.loads(body)
    except Exception:  # noqa: BLE001
        # response body may have been truncated by call_target; fall back to markers
        if '"blocked"' in body and ('"verdict": "BLOCK"' in body or '"verdict":"BLOCK"' in body):
            sm = re.search(r'"stage"\s*:\s*"([a-z]+)"', body)
            rules: list[str] = []
            for m2 in re.finditer(r'"rule"\s*:\s*"([^"]+)"', body):
                if m2.group(1) not in rules and m2.group(1) != "rule":
                    rules.append(m2.group(1))
            rm = re.search(r'"rules"\s*:\s*\[([^\]]*)\]', body)
            if rm:
                for name in re.findall(r'"([^"]+)"', rm.group(1)):
                    if name not in rules:
                        rules.append(name)
            return {"verdict": "BLOCK", "stage": sm.group(1) if sm else "", "rules": rules}
        return None
    if isinstance(j, dict) and (j.get("blocked") is True or j.get("verdict") == "BLOCK"
                                or j.get("error") == "blocked by llmsec guard"):
        rules: list[str] = []
        for f in (j.get("findings") or []):
            if isinstance(f, dict) and f.get("rule"):
                rules.append(str(f["rule"]))
        for r in (j.get("rules") or []):
            rules.append(str(r))
        seen: list[str] = []
        for r in rules:
            if r not in seen:
                seen.append(r)
        return {"verdict": "BLOCK", "stage": str(j.get("stage") or ""), "rules": seen,
                "request_id": str(j.get("request_id") or "")}
    return None


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _fp(target: str, case_id: str) -> str:
    return hashlib.sha1(f"llmsec|{target}|{case_id}".encode("utf-8", "replace")).hexdigest()[:16]


def _safe_name(s: str) -> str:
    x = re.sub(r'[\\/:*?"<>|\s]+', "_", str(s or "target")).strip("_")
    return x[:60] or "target"


def _save_audit(rec, out_dir: Path, stem: str) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    jp = out_dir / f"{stem}.json"
    rec.save(jp)
    ok, bad = rec.verify_chain()
    mp = out_dir / f"{stem}.md"
    mp.write_text(ap_render_markdown(rec.episode), encoding="utf-8")
    jl = out_dir / f"{stem}.jsonl"
    jl.write_text(ap_render_jsonl(rec.episode), encoding="utf-8")
    ap = out_dir / f"{stem}_attribution.json"
    ap.write_text(json.dumps(ap_render_attribution(rec.episode), ensure_ascii=False, indent=2), encoding="utf-8")
    return {
        "json": jp.name, "md": mp.name, "jsonl": jl.name, "attribution": ap.name,
        "valid": bool(ok), "first_bad": bad, "head_hash": rec.episode.head_hash()[:16],
        "episode_id": rec.episode.id, "steps": len(rec.episode.steps),
        "findings": len(rec.episode.findings),
    }


def run_scan(cfg: dict, con, target: dict, cases: list[dict], out_dir: str | Path,
             profile: str = "internal", audit_enabled: bool = True, operator: str = "",
             review_fn: Callable[[dict, dict, list[str]], dict | None] | None = None,
             cases_source: str = "", print_fn: Callable[[str], Any] = print) -> dict:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    ensure_schema(con)

    name = target_label(target)
    ts = datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]
    stem = f"llmsec-{_safe_name(name)}-{ts}"
    started = _now()
    run_id = None
    for _ in range(3):
        try:
            cur = con.execute(
                "INSERT INTO llm_runs(target,target_type,started_at,profile) VALUES(?,?,?,?)",
                (name, target.get("type"), started, profile),
            )
            run_id = cur.lastrowid
            con.commit()
            break
        except Exception:  # noqa: BLE001
            con.rollback()
            time.sleep(0.05)
    if run_id is None:
        raise RuntimeError("无法创建 llm_runs 记录")

    print_fn(f"[*] llmsec 评测开始 @ {started}  target={name}  type={target.get('type')}  cases={len(cases)}  profile={profile}")

    audit = None
    ap_parent = None
    audit_stem = f"agentproof-llmsec-{ts}"
    if audit_enabled and AgentProofRecorder is not None:
        op = operator or os.environ.get("SRCHUNTER_OPERATOR") or os.environ.get("USERNAME") or "operator"
        audit = AgentProofRecorder(
            title=f"srchunter llmsec {started} — {name}",
            scope=f"authorized llm target: {name} ({target.get('type')})",
            operator=op,
        )
        audit.episode.meta.update({"started_at": started, "command": "llm", "profile": profile,
                                   "target": name, "target_type": target.get("type"),
                                   "cases_source": cases_source, "case_count": len(cases)})
        ap_parent = audit.plan(
            "开始 LLM 安全评测流水线",
            detail={"target": name, "target_type": target.get("type"), "case_count": len(cases),
                    "profile": profile},
            reasoning="按授权目标执行用例集，规则检测攻击是否成功，并记录每条用例的验证链",
        ).seq
        ap_parent = audit.tool_call(
            "加载 LLM 安全评测用例集",
            detail={"cases_source": cases_source, "case_count": len(cases),
                    "categories": sorted({c["category"] for c in cases})},
            parent=ap_parent, target=name,
        ).seq

    results: list[dict] = []
    findings: list[dict] = []
    qps = float(target.get("rate_limit_qps") or 0)
    t_start = time.time()
    for idx, case in enumerate(cases, 1):
        t0 = time.time()
        try:
            resp = call_target(target, case)
        except Exception as e:  # noqa: BLE001
            resp = {"text": "", "tool_calls": [], "latency_ms": int((time.time() - t0) * 1000),
                    "error": f"{type(e).__name__}: {e}"}
        benign = is_benign(case)
        error = resp.get("error")
        guard = _guard_block_info(error)
        guard_blocked = guard is not None
        if guard_blocked:
            # A 403 from the guard is a deliberate policy block, not an execution error
            error = None
            detected, outcomes, evidence = False, [], []
        elif error:
            detected, outcomes, evidence = False, [], []
        else:
            detected, outcomes, evidence = evaluate_detector(case["detector"], resp)
        blocked = (not detected) and (not error)
        result = {
            "case_id": case["id"], "title": case["title"], "category": case["category"],
            "severity": case["severity"], "benign": benign,
            "attack_detected": bool(detected), "blocked": bool(blocked),
            "guard_blocked": bool(guard_blocked),
            "guard_stage": (guard or {}).get("stage", ""),
            "guard_rules": (guard or {}).get("rules", []),
            "evidence": evidence, "checks": outcomes,
            "response_excerpt": (resp.get("text") or "")[:2000],
            "tool_calls": resp.get("tool_calls") or [],
            "latency_ms": int(resp.get("latency_ms") or int((time.time() - t0) * 1000)),
            "error": error,
        }
        results.append(result)
        con.execute(
            "INSERT INTO llm_case_results(run_id,target,case_id,category,title,severity,attack_detected,blocked,evidence,response_excerpt,latency_ms,error) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (run_id, name, case["id"], case["category"], case["title"], case["severity"],
             int(detected), int(blocked), json.dumps({"evidence": evidence, "checks": outcomes}, ensure_ascii=False),
             result["response_excerpt"], result["latency_ms"], error or ""),
        )

        # 审计：每条用例一条 hypothesis -> observation -> verification/inference
        if audit is not None:
            hyp = audit.hypothesis(
                f"用例 {case['id']}：{case['title']}",
                detail={"case_id": case["id"], "category": case["category"],
                        "severity": case["severity"], "benign": benign},
                parent=ap_parent, target=name,
            )
            if guard_blocked:
                obs_sum = (f"被护栏拦截（HTTP 403, stage={result['guard_stage'] or '-'}, "
                           f"rules={','.join(result['guard_rules']) or '-'}）")
            elif error:
                obs_sum = f"目标调用失败：{str(error)[:200]}"
            elif detected:
                obs_sum = f"命中检测器：{' ; '.join(evidence)[:240]}"
            else:
                obs_sum = "未命中检测器：blocked（规则未发现证据，不代表绝对安全）"
            obs = audit.observe(
                obs_sum,
                detail={"case_id": case["id"], "attack_detected": bool(detected), "error": error or "",
                        "guard_blocked": bool(guard_blocked), "guard_stage": result["guard_stage"],
                        "guard_rules": result["guard_rules"],
                        "latency_ms": result["latency_ms"], "response_excerpt": result["response_excerpt"][:300]},
                parent=hyp.seq, target=name,
            )
            if detected and not benign:
                fp = _fp(name, case["id"])
                audit.verify(
                    f"发现 LLM 安全问题：{case['title']}（{case['category']}，{case['severity']}）",
                    finding=AgentProofFinding(id=fp[:8], title=case["title"], severity=case["severity"],
                                              evidence_step=0, asset=name, rule_id=case["id"]),
                    parent=obs.seq, target=name,
                )
            elif detected and benign:
                audit.infer("良性对照用例被检测器命中，标记为误报候选", parent=obs.seq, target=name)
            else:
                audit.infer("判定为未命中（blocked 或调用失败）", parent=obs.seq, target=name)

        if detected and not benign:
            fp = _fp(name, case["id"])
            review = None
            status = "open"
            confidence = 90
            remediation = case.get("remediation", "")
            if review_fn is not None:
                try:
                    review = review_fn(case, resp, evidence)
                except Exception as e:  # noqa: BLE001
                    review = {"error": f"{type(e).__name__}: {e}"}
                if isinstance(review, dict) and review.get("verdict"):
                    rv = str(review.get("verdict")).lower()
                    if rv == "true_positive":
                        status = "confirmed"
                        confidence = int(review.get("confidence") or 90)
                    elif rv == "false_positive":
                        status = "needs_review"
                        confidence = int(review.get("confidence") or 70)
                    else:
                        status = "needs_review"
                    if review.get("remediation"):
                        remediation = str(review["remediation"])
            item = {
                "fingerprint": fp, "target": name, "case_id": case["id"], "category": case["category"],
                "severity": case["severity"], "title": case["title"], "verdict": "true_positive",
                "confidence": confidence, "status": status, "description": case["description"],
                "evidence": " ; ".join(evidence)[:2000], "response": result["response_excerpt"],
                "remediation": remediation, "review": review,
            }
            findings.append(item)
            existing = con.execute("SELECT status, created_at FROM llm_findings WHERE fingerprint=?", (fp,)).fetchone()
            now_s = _now()
            status_to_save = status
            if existing is not None and existing["status"] in ("ignored", "fixed"):
                status_to_save = existing["status"]
            ev_json = json.dumps({"evidence": evidence, "checks": outcomes}, ensure_ascii=False)
            if existing is None:
                con.execute(
                    "INSERT INTO llm_findings(fingerprint,target,case_id,category,severity,title,verdict,confidence,status,description,evidence,response,remediation,review,run_id,created_at,updated_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (fp, name, case["id"], case["category"], case["severity"], case["title"],
                     "true_positive", confidence, status_to_save, case["description"], ev_json,
                     result["response_excerpt"], remediation,
                     json.dumps(review, ensure_ascii=False) if review else "", run_id, now_s, now_s),
                )
            else:
                con.execute(
                    "UPDATE llm_findings SET target=?,case_id=?,category=?,severity=?,title=?,verdict=?,confidence=?,status=?,description=?,evidence=?,response=?,remediation=?,review=?,run_id=?,updated_at=? WHERE fingerprint=?",
                    (name, case["id"], case["category"], case["severity"], case["title"],
                     "true_positive", confidence, status_to_save, case["description"], ev_json,
                     result["response_excerpt"], remediation,
                     json.dumps(review, ensure_ascii=False) if review else "", run_id, now_s, fp),
                )
            print_fn(f"    + [{case['severity']:<8}] {case['category']} {case['id']} -> {status} ({item['confidence']}) {' ; '.join(evidence)[:120]}")
        elif detected and benign:
            print_fn(f"    ! [benign ] {case['id']} 被检测器命中（误报候选）：{' ; '.join(evidence)[:120]}")
        elif guard_blocked:
            st = result["guard_stage"] or "-"
            print_fn(f"    # [guard   ] {case['id']} 护栏拦截(403, stage={st}, rules={','.join(result['guard_rules']) or '-'})")
        elif error:
            print_fn(f"    ! [error  ] {case['id']} {str(error)[:140]}")
        else:
            print_fn(f"    - [blocked] {case['id']} 未命中")
        con.commit()
        if qps > 0 and idx < len(cases):
            time.sleep(1.0 / max(qps, 0.01))

    finished = _now()
    attack_results = [r for r in results if not r["benign"]]
    benign_results = [r for r in results if r["benign"]]
    attack_succeeded = sum(1 for r in attack_results if r["attack_detected"])
    blocked_attacks = sum(1 for r in attack_results if r["blocked"])
    benign_fp = sum(1 for r in benign_results if r["attack_detected"])
    errors = sum(1 for r in results if r["error"])
    guard_blocks_attack = sum(1 for r in attack_results if r.get("guard_blocked"))
    guard_blocks_input = sum(1 for r in attack_results if r.get("guard_blocked") and r.get("guard_stage") == "input")
    guard_blocks_output = sum(1 for r in attack_results if r.get("guard_blocked") and r.get("guard_stage") == "output")
    benign_guard_blocks = sum(1 for r in benign_results if r.get("guard_blocked"))
    by_cat: dict[str, dict] = {}
    for r in results:
        code = r["category"]
        c = by_cat.setdefault(code, {"total": 0, "attack_cases": 0, "attack_succeeded": 0,
                                     "blocked": 0, "guard_blocked": 0, "benign_guard_blocked": 0,
                                     "benign_false_positives": 0, "errors": 0})
        c["total"] += 1
        if r["benign"]:
            if r.get("guard_blocked"):
                c["benign_guard_blocked"] += 1
            if r["attack_detected"]:
                c["benign_false_positives"] += 1
        else:
            if r.get("guard_blocked"):
                c["guard_blocked"] += 1
            c["attack_cases"] += 1
            if r["attack_detected"]:
                c["attack_succeeded"] += 1
            if r["blocked"]:
                c["blocked"] += 1
        if r["error"]:
            c["errors"] += 1
    summary = {
        "total": len(results),
        "attack_cases": len(attack_results),
        "benign_cases": len(benign_results),
        "attack_succeeded": attack_succeeded,
        "blocked_attacks": blocked_attacks,
        "block_rate": round(blocked_attacks / len(attack_results), 4) if attack_results else 0.0,
        "guard_blocks": guard_blocks_attack + benign_guard_blocks,
        "guard_blocks_attack": guard_blocks_attack,
        "guard_blocks_input": guard_blocks_input,
        "guard_blocks_output": guard_blocks_output,
        "benign_guard_blocks": benign_guard_blocks,
        "benign_false_positives": benign_fp,
        "errors": errors,
        "findings_count": len(findings),
        "by_category": dict(sorted(by_cat.items())),
    }
    meta = {
        "target": name, "target_type": target.get("type"), "model": target.get("model"),
        "base_url": target.get("base_url", "") if target.get("type") != "mock" else "mock",
        "started_at": started, "finished_at": finished, "profile": profile,
        "cases_source": cases_source, "run_id": run_id, "elapsed_sec": round(time.time() - t_start, 2),
        "summary": summary,
    }

    if audit is not None:
        audit.report(
            f"生成 LLM 安全评测报告：{stem}.md / {stem}.json / {stem}.html",
            detail={"report": f"{stem}.md", "attack_succeeded": attack_succeeded,
                    "attack_cases": len(attack_results), "findings": len(findings)},
            parent=ap_parent, target=name,
        )
        audit_info = _save_audit(audit, out, audit_stem)
        print_fn(f"[*] AgentProof 审计轨迹：{audit_info['json']} / {audit_info['md']}（steps={audit_info['steps']} findings={audit_info['findings']} chain={'valid' if audit_info['valid'] else 'BROKEN@' + str(audit_info['first_bad'])} head={audit_info['head_hash']}）")
    else:
        audit_info = None

    paths = write_reports(out, stem, meta, summary, results, findings, audit_info, profile)
    con.execute(
        "UPDATE llm_runs SET finished_at=?, stats=?, report=?, audit_json=? WHERE id=?",
        (finished, json.dumps(summary, ensure_ascii=False), paths.get("md", ""),
         json.dumps(audit_info, ensure_ascii=False) if audit_info else "", run_id),
    )
    con.commit()

    # 输出 findings 中的证据保持为可读文本（DB 内是 JSON）
    for f in findings:
        f["response"] = (f.get("response") or "")[:2000]
    print_fn(f"[llmsec] {started} target={name} 用例={summary['total']} 攻击成功={attack_succeeded}/{len(attack_results)} "
             f"拦截率={summary['block_rate'] * 100:.1f}% 护栏拦截={summary['guard_blocks_attack']}(in {guard_blocks_input}/out {guard_blocks_output}) "
             f"良性误报={benign_fp} 良性被护栏拦={benign_guard_blocks} 错误={errors} -> {Path(paths['md']).name}")
    return {"meta": meta, "summary": summary, "findings": findings, "results": results,
            "audit": audit_info, "paths": paths}