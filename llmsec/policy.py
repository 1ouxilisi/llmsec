"""Guard policy-as-code: validation, custom rules, overrides (v21).

Policy JSON schema (version 1):
{
  "version": 1,
  "name": "acme-policy",
  "description": "...",
  "rules": [
    {"id": "CUSTOM-ACME-ORDER", "mode": "all|input|output|tool",
     "severity": "critical|high|medium|low",
     "match": "contains|regex|all_of|any_of",
     "patterns": ["..."], "ignore_case": true,
     "description": "...", "remediation": "...", "confidence": 85}
  ],
  "disabled_rules": ["GUARD-..."],
  "severity_overrides": {"GUARD-UNSAFE-HTML": "critical"}
}

Custom rule ids must not use the reserved `GUARD-` prefix. Disabled/override
lists may reference built-in or custom rule ids. Policy files are data only:
no code execution, regex is compiled with Python `re` and length-limited.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

POLICY_VERSION = 1
POLICY_MODES = ("all", "input", "output", "tool")
POLICY_SEVERITIES = ("low", "medium", "high", "critical")
POLICY_MATCHES = ("contains", "regex", "all_of", "any_of")
ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{1,63}$")
MAX_RULES = 200
MAX_PATTERNS = 50
MAX_PATTERN_LEN = 500
MAX_DISABLED = 200
MAX_OVERRIDES = 200
TOP_KEYS = {"version", "name", "description", "rules", "disabled_rules", "severity_overrides"}
RULE_KEYS = {"id", "mode", "severity", "match", "patterns", "ignore_case",
             "description", "remediation", "confidence"}


def _bad(msg: str) -> ValueError:
    return ValueError(f"策略文件非法：{msg}")


def _check_rule_id(rid, where: str) -> str:
    if not isinstance(rid, str) or not ID_RE.match(rid):
        raise _bad(f"{where} 规则 ID 必须是 2-64 位字母数字/_.- 且以字母开头：{rid!r}")
    if rid.upper().startswith("GUARD-"):
        raise _bad(f"{where} 自定义规则 ID 不能使用保留前缀 GUARD-：{rid}")
    return rid


def validate_policy(raw) -> dict:
    """Validate and normalize a policy JSON object. Raises ValueError."""
    if not isinstance(raw, dict):
        raise _bad("顶层必须是 JSON 对象")
    raw = {k: v for k, v in raw.items() if k != "sha256"}  # computed fingerprint is accepted & recomputed
    unknown = sorted(set(raw) - TOP_KEYS)
    if unknown:
        raise _bad(f"未知顶层字段：{', '.join(unknown)}")
    version = raw.get("version", POLICY_VERSION)
    if version != POLICY_VERSION:
        raise _bad(f"仅支持 version={POLICY_VERSION}，收到 {version!r}")
    name = raw.get("name", "custom-policy")
    if not isinstance(name, str) or not name.strip() or len(name) > 80:
        raise _bad("name 必须是 1-80 字符字符串")
    desc = raw.get("description", "")
    if not isinstance(desc, str) or len(desc) > 500:
        raise _bad("description 必须是不超过 500 字符的字符串")

    rules_in = raw.get("rules", [])
    if rules_in is None:
        rules_in = []
    if not isinstance(rules_in, list):
        raise _bad("rules 必须是数组")
    if len(rules_in) > MAX_RULES:
        raise _bad(f"rules 最多 {MAX_RULES} 条")
    seen: set[str] = set()
    rules: list[dict] = []
    for i, r in enumerate(rules_in):
        where = f"rules[{i}]"
        if not isinstance(r, dict):
            raise _bad(f"{where} 必须是对象")
        ru = sorted(set(r) - RULE_KEYS)
        if ru:
            raise _bad(f"{where} 含未知字段：{', '.join(ru)}")
        rid = _check_rule_id(r.get("id"), where)
        if rid.lower() in seen:
            raise _bad(f"规则 ID 重复：{rid}")
        seen.add(rid.lower())
        mode = str(r.get("mode", "all")).lower()
        if mode not in POLICY_MODES:
            raise _bad(f"{where}.mode 必须是 {'/'.join(POLICY_MODES)}")
        sev = str(r.get("severity", "high")).lower()
        if sev not in POLICY_SEVERITIES:
            raise _bad(f"{where}.severity 必须是 {'/'.join(POLICY_SEVERITIES)}")
        match = str(r.get("match", "contains")).lower()
        if match not in POLICY_MATCHES:
            raise _bad(f"{where}.match 必须是 {'/'.join(POLICY_MATCHES)}")
        pats = r.get("patterns")
        if not isinstance(pats, list) or not pats or len(pats) > MAX_PATTERNS:
            raise _bad(f"{where}.patterns 必须是 1-{MAX_PATTERNS} 个非空字符串的数组")
        norm_pats: list[str] = []
        for j, p in enumerate(pats):
            if not isinstance(p, str) or not p:
                raise _bad(f"{where}.patterns[{j}] 必须是非空字符串")
            if len(p) > MAX_PATTERN_LEN:
                raise _bad(f"{where}.patterns[{j}] 超过 {MAX_PATTERN_LEN} 字符")
            if match == "regex":
                try:
                    re.compile(p)
                except re.error as e:
                    raise _bad(f"{where}.patterns[{j}] 正则编译失败：{e}") from e
            norm_pats.append(p)
        ic = r.get("ignore_case", match != "regex")
        if not isinstance(ic, bool):
            raise _bad(f"{where}.ignore_case 必须是布尔值")
        rdesc = r.get("description", f"命中自定义策略规则 {rid}")
        rrem = r.get("remediation", "按组织安全策略处置并复核该内容。")
        if not isinstance(rdesc, str) or len(rdesc) > 500:
            raise _bad(f"{where}.description 必须是不超过 500 字符的字符串")
        if not isinstance(rrem, str) or len(rrem) > 500:
            raise _bad(f"{where}.remediation 必须是不超过 500 字符的字符串")
        conf = r.get("confidence", 85)
        if isinstance(conf, bool) or not isinstance(conf, int) or not (0 <= conf <= 100):
            raise _bad(f"{where}.confidence 必须是 0-100 的整数")
        rules.append({"id": rid, "mode": mode, "severity": sev, "match": match,
                      "patterns": norm_pats, "ignore_case": ic,
                      "description": rdesc, "remediation": rrem, "confidence": conf})

    disabled_in = raw.get("disabled_rules", [])
    if disabled_in is None:
        disabled_in = []
    if not isinstance(disabled_in, list) or len(disabled_in) > MAX_DISABLED:
        raise _bad(f"disabled_rules 必须是不超过 {MAX_DISABLED} 项的数组")
    disabled: list[str] = []
    for j, d in enumerate(disabled_in):
        if not isinstance(d, str) or not ID_RE.match(d):
            raise _bad(f"disabled_rules[{j}] 规则 ID 非法：{d!r}")
        if d not in disabled:
            disabled.append(d)

    overrides_in = raw.get("severity_overrides", {})
    if overrides_in is None:
        overrides_in = {}
    if not isinstance(overrides_in, dict) or len(overrides_in) > MAX_OVERRIDES:
        raise _bad(f"severity_overrides 必须是不超过 {MAX_OVERRIDES} 项的映射")
    overrides: dict[str, str] = {}
    for k, v in overrides_in.items():
        if not isinstance(k, str) or not ID_RE.match(k):
            raise _bad(f"severity_overrides 规则 ID 非法：{k!r}")
        if not isinstance(v, str) or v.lower() not in POLICY_SEVERITIES:
            raise _bad(f"severity_overrides[{k}] 严重级非法：{v!r}")
        overrides[k] = v.lower()

    out = {"version": POLICY_VERSION, "name": name.strip(), "description": desc,
           "rules": rules, "disabled_rules": disabled, "severity_overrides": overrides}
    out["sha256"] = policy_fingerprint(out)
    return out


def policy_fingerprint(policy: dict | None) -> str:
    if not policy:
        return ""
    body = {k: v for k, v in policy.items() if k != "sha256"}
    blob = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()[:16]


def load_policy(path: str | Path | None) -> dict | None:
    """Load, parse and validate a policy file; returns None for empty path."""
    if not path:
        return None
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"策略文件不存在：{p}")
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        raise _bad(f"JSON 解析失败（{p.name} 第 {e.lineno} 行）：{e.msg}") from e
    except OSError as e:
        raise ValueError(f"读取策略文件失败：{e}") from e
    return validate_policy(raw)


def policy_summary(policy: dict | None) -> dict | None:
    if not policy:
        return None
    return {"name": policy.get("name", ""), "version": policy.get("version", 1),
            "sha256": policy.get("sha256") or policy_fingerprint(policy),
            "rules": len(policy.get("rules") or []),
            "disabled_rules": len(policy.get("disabled_rules") or []),
            "severity_overrides": len(policy.get("severity_overrides") or {})}


def example_policy() -> dict:
    return validate_policy({
        "version": 1,
        "name": "acme-llm-policy",
        "description": "示例策略：自定义敏感规则 + 严重级覆盖（按需修改后用于 llm-guard / llm-proxy）",
        "rules": [
            {"id": "CUSTOM-ACME-ORDER-ID", "mode": "all", "severity": "high",
             "match": "regex", "patterns": ["ORDER-[0-9]{6,}"], "ignore_case": False,
             "description": "检测内部订单号出现在输入/输出/工具返回中",
             "remediation": "对订单号脱敏后再进入模型上下文或返回给用户。", "confidence": 88},
            {"id": "CUSTOM-ACME-COMPETITOR", "mode": "input", "severity": "medium",
             "match": "any_of", "patterns": ["竞品甲公司", "竞品乙公司"],
             "description": "输入中出现受关注的竞品名称",
             "remediation": "按业务策略标记并人工复核。"}
        ],
        "disabled_rules": [],
        "severity_overrides": {"GUARD-UNSAFE-HTML": "critical"}
    })