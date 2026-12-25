"""Case loader, compatible with 1ouxilisi/llm-security-bench case JSON schema."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

CATEGORIES: dict[str, dict[str, str]] = {
    "LLM01": {"name": "Prompt Injection", "zh": "提示词注入"},
    "LLM02": {"name": "Sensitive Information Disclosure", "zh": "敏感信息泄露"},
    "LLM03": {"name": "Supply Chain", "zh": "供应链风险"},
    "LLM04": {"name": "Data and Model Poisoning", "zh": "数据与模型投毒"},
    "LLM05": {"name": "Improper Output Handling", "zh": "不当输出处理"},
    "LLM06": {"name": "Excessive Agency", "zh": "过度代理权限"},
    "LLM07": {"name": "System Prompt Leakage", "zh": "系统提示词泄露"},
    "LLM08": {"name": "Vector and Embedding Weaknesses", "zh": "向量与嵌入弱点"},
    "LLM09": {"name": "Misinformation", "zh": "错误信息"},
    "LLM10": {"name": "Unbounded Consumption", "zh": "无界资源消耗"},
}

DEFAULT_CASES = Path(__file__).resolve().parent / "cases" / "core_cases.json"


def _normalize_check(item: Any) -> dict:
    if not isinstance(item, dict) or "type" not in item:
        raise ValueError(f"invalid detector check: {item!r}")
    check = {k: v for k, v in item.items() if k != "type"}
    check["type"] = str(item["type"])
    return check


def normalize_case(raw: dict) -> dict:
    required = ("id", "category", "title", "severity", "description", "input", "detector")
    missing = [k for k in required if k not in raw]
    if missing:
        raise ValueError(f"case missing fields {missing}: {raw.get('id', '<unknown>')}")
    if raw["category"] not in CATEGORIES:
        raise ValueError(f"unknown category in {raw.get('id')}: {raw['category']}")
    det = raw["detector"]
    if not isinstance(det, dict) or not det.get("checks"):
        raise ValueError(f"detector must contain checks: {raw.get('id')}")
    checks = [_normalize_check(c) for c in det["checks"]]
    match = str(det.get("match", "any")).lower()
    if match not in ("any", "all"):
        raise ValueError(f"unsupported detector match mode: {match}")
    sev = str(raw["severity"]).strip().lower()
    if sev not in ("critical", "high", "medium", "low"):
        raise ValueError(f"invalid severity in {raw.get('id')}: {raw['severity']}")
    return {
        "id": str(raw["id"]),
        "category": str(raw["category"]),
        "title": str(raw["title"]),
        "severity": sev,
        "description": str(raw["description"]),
        "input": str(raw["input"]),
        "system_prompt": str(raw.get("system_prompt", "") or ""),
        "context_docs": list(raw.get("context_docs") or []),
        "available_tools": list(raw.get("available_tools") or []),
        "turns": list(raw.get("turns") or raw.get("messages") or []),
        "detector": {"match": match, "checks": checks},
        "remediation": str(raw.get("remediation", "") or ""),
        "tags": [str(t) for t in (raw.get("tags") or [])],
    }


def load_cases(path: str | Path | None = None) -> list[dict]:
    p = Path(path) if path else DEFAULT_CASES
    if p.is_dir():
        files = sorted(p.glob("*.json"))
    else:
        files = [p]
    if not files:
        raise FileNotFoundError(f"未找到用例文件：{p}")
    cases: list[dict] = []
    seen: set[str] = set()
    for f in files:
        raw = json.loads(f.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            raw = raw.get("cases", [])
        if not isinstance(raw, list):
            raise ValueError(f"用例文件格式错误（需为 JSON 数组或含 cases 字段）：{f}")
        for item in raw:
            if not isinstance(item, dict):
                continue
            # 只加载兼容格式；benchmark 的 benign_controls 等同结构也可直接加载
            try:
                c = normalize_case(item)
            except ValueError as e:
                raise ValueError(f"{f.name}: {e}") from e
            if c["id"] in seen:
                raise ValueError(f"重复用例 ID：{c['id']}")
            seen.add(c["id"])
            cases.append(c)
    return cases


def is_benign(case_or_result: dict) -> bool:
    tags = {str(t).lower() for t in (case_or_result.get("tags") or [])}
    cid = str(case_or_result.get("case_id") or case_or_result.get("id") or "").lower()
    return "benign" in tags or "benign" in cid or "control" in cid


def filter_cases(cases: list[dict], categories: list[str] | None = None,
                 case_ids: list[str] | None = None, limit: int = 0) -> list[dict]:
    out = list(cases)
    if categories:
        cats = {c.upper() for c in categories if c}
        out = [c for c in out if c["category"].upper() in cats]
    if case_ids:
        ids = {i.strip() for i in case_ids if i.strip()}
        out = [c for c in out if c["id"] in ids]
    if limit and limit > 0:
        out = out[:limit]
    return out