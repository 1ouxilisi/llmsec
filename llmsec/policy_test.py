"""Guard policy test harness (v22): declarative test cases for policy-as-code.

Test file JSON:
{
  "name": "acme-policy-tests",
  "fail_on": "high",
  "cases": [
    {"name": "block order id", "text": "ORDER-1234567", "mode": "input",
     "expect": "BLOCK", "rules": ["CUSTOM-ACME-ORDER-ID"],
     "absent": ["GUARD-PROMPT-INJECTION"], "fail_on": "high"}
  ]
}
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from .guard import blocking_findings, scan_text
from .policy import policy_summary

MODES = ("input", "output", "tool")
EXPECTS = ("BLOCK", "ALLOW")
FAIL_ON = ("critical", "high", "medium", "any")
CASE_KEYS = {"name", "text", "mode", "expect", "rules", "absent", "fail_on"}
MAX_CASES = 500


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _stamp() -> str:
    return datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]


def validate_tests(raw) -> dict:
    if not isinstance(raw, dict):
        raise ValueError("测试文件顶层必须是 JSON 对象")
    unknown = sorted(set(raw) - {"name", "description", "fail_on", "cases"})
    if unknown:
        raise ValueError(f"测试文件含未知顶层字段：{', '.join(unknown)}")
    default_fo = str(raw.get("fail_on", "high")).lower()
    if default_fo not in FAIL_ON:
        raise ValueError("fail_on 必须是 critical / high / medium / any")
    cases_in = raw.get("cases")
    if not isinstance(cases_in, list) or not cases_in:
        raise ValueError("cases 必须是非空数组")
    if len(cases_in) > MAX_CASES:
        raise ValueError(f"cases 最多 {MAX_CASES} 条")
    cases: list[dict] = []
    for i, c in enumerate(cases_in):
        where = f"cases[{i}]"
        if not isinstance(c, dict):
            raise ValueError(f"{where} 必须是对象")
        cu = sorted(set(c) - CASE_KEYS)
        if cu:
            raise ValueError(f"{where} 含未知字段：{', '.join(cu)}")
        text = c.get("text")
        if not isinstance(text, str):
            raise ValueError(f"{where}.text 必须是字符串")
        mode = str(c.get("mode", "input")).lower()
        if mode not in MODES:
            raise ValueError(f"{where}.mode 必须是 input / output / tool")
        expect = c.get("expect")
        if expect is not None:
            expect = str(expect).upper()
            if expect not in EXPECTS:
                raise ValueError(f"{where}.expect 必须是 BLOCK / ALLOW")
        fo = str(c.get("fail_on", default_fo)).lower()
        if fo not in FAIL_ON:
            raise ValueError(f"{where}.fail_on 必须是 critical / high / medium / any")
        rules = c.get("rules", [])
        absent = c.get("absent", [])
        if not isinstance(rules, list) or not all(isinstance(x, str) and x for x in rules):
            raise ValueError(f"{where}.rules 必须是字符串数组")
        if not isinstance(absent, list) or not all(isinstance(x, str) and x for x in absent):
            raise ValueError(f"{where}.absent 必须是字符串数组")
        if expect is None and not rules and not absent:
            raise ValueError(f"{where} 至少需要 expect / rules / absent 之一")
        cases.append({"name": str(c.get("name") or f"case-{i + 1}"), "text": text, "mode": mode,
                      "expect": expect, "rules": rules, "absent": absent, "fail_on": fo})
    return {"name": str(raw.get("name") or "policy-tests"), "description": str(raw.get("description") or ""),
            "fail_on": default_fo, "cases": cases}


def run_policy_tests(policy: dict, tests_path: str | Path, out_dir: str | Path | None = None,
                     print_fn=print) -> dict:
    if not policy:
        raise ValueError("必须提供策略文件")
    p = Path(tests_path)
    if not p.exists():
        raise FileNotFoundError(f"测试文件不存在：{p}")
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        raise ValueError(f"测试文件 JSON 解析失败（第 {e.lineno} 行）：{e.msg}") from e
    spec = validate_tests(raw)
    pol_sum = policy_summary(policy)
    rows: list[dict] = []
    for idx, c in enumerate(spec["cases"]):
        findings = scan_text(c["text"], c["mode"], policy=policy)
        blocking = blocking_findings(findings, c["fail_on"])
        verdict = "BLOCK" if blocking else "ALLOW"
        present = {str(f.get("rule") or "") for f in findings}
        errors: list[str] = []
        if c["expect"] and verdict != c["expect"]:
            errors.append(f"expect={c['expect']} actual={verdict} (fail_on={c['fail_on']})")
        for r in c["rules"]:
            if r not in present:
                errors.append(f"missing rule={r}")
        for r in c["absent"]:
            if r in present:
                errors.append(f"unexpected rule={r}")
        row = {"name": c["name"], "mode": c["mode"], "fail_on": c["fail_on"],
               "expect": c["expect"] or "", "verdict": verdict, "passed": not errors,
               "findings": len(findings), "rules": sorted(present), "errors": errors}
        rows.append(row)
        print_fn(f"  [{'PASS' if row['passed'] else 'FAIL'}] {row['name']} mode={row['mode']} verdict={verdict}"
                 f"{' expect=' + row['expect'] if row['expect'] else ''} rules={row['rules']}"
                 f"{' errors=' + '; '.join(errors) if errors else ''}")
    passed = sum(1 for r in rows if r["passed"])
    failed = len(rows) - passed
    summary = {"name": spec["name"], "total": len(rows), "passed": passed, "failed": failed,
               "verdict": "PASS" if failed == 0 else "FAIL", "policy": pol_sum}
    started = _now()
    ts = _stamp()
    paths: dict[str, str] = {}
    if out_dir:
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        stem = f"llmsec-policytest-{ts}"
        md = [f"# Guard 策略测试 — {spec['name']}", "",
              f"- 时间：{started}",
              f"- 策略：`{pol_sum['name']}`（sha256={pol_sum['sha256']}，规则 {pol_sum['rules']}，禁用 {pol_sum['disabled_rules']}，覆盖 {pol_sum['severity_overrides']}）",
              f"- 结果：**{summary['verdict']}**（通过 {passed}/{len(rows)}，失败 {failed}）", "",
              "## 用例", "", "| 用例 | 模式 | 期望 | 实际 | 规则 | 结果 |", "| --- | --- | --- | --- | --- | --- |"]
        for r in rows:
            md.append(f"| `{r['name']}` | {r['mode']} | {r['expect'] or '-'} | {r['verdict']} | "
                      f"{', '.join(r['rules']) or '-'} | {'PASS' if r['passed'] else 'FAIL'} |")
        if failed:
            md += ["", "## 失败详情", ""]
            for r in rows:
                if not r["passed"]:
                    md.append(f"- `{r['name']}`：{'；'.join(r['errors'])}")
        md += ["", "## 边界", "",
               "- 策略测试仅验证规则在给定样例上的判定，不代表覆盖所有攻击变体；样例文本只写入测试文件，不写入报告。", ""]
        md_path = out / f"{stem}.md"
        md_path.write_text("\n".join(md), encoding="utf-8")
        json_path = out / f"{stem}.json"
        json_path.write_text(json.dumps({"meta": {"name": spec["name"], "time": started, "policy": pol_sum},
                                         "summary": summary, "cases": rows}, ensure_ascii=False, indent=2),
                             encoding="utf-8")
        paths = {"md": str(md_path), "json": str(json_path)}
    print_fn(f"[llmsec-policy-test] {spec['name']} policy={pol_sum['name']} sha256={pol_sum['sha256']} "
             f"total={len(rows)} passed={passed} failed={failed} verdict={summary['verdict']}")
    return {"summary": summary, "cases": rows, "paths": paths}