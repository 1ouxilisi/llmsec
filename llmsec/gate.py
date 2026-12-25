"""Regression gate helpers for comparing two llmsec JSON reports."""

from __future__ import annotations

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def compare_maps(old: dict[str, dict], new: dict[str, dict]) -> tuple[list[str], list[str], list[str]]:
    added = sorted(set(new) - set(old))
    fixed = sorted(set(old) - set(new))
    persisting = sorted(set(old) & set(new))
    return added, fixed, persisting


def gate_failures(added: list[str], new: dict[str, dict], fail_on: str) -> list[str]:
    fail_on = (fail_on or "new").lower()
    if fail_on == "none":
        return []
    if fail_on == "new":
        return list(added)
    if fail_on == "high":
        return [fp for fp in added if str(new[fp].get("severity", "")).lower() in ("high", "critical")]
    if fail_on == "critical":
        return [fp for fp in added if str(new[fp].get("severity", "")).lower() == "critical"]
    raise ValueError(f"不支持的 fail_on：{fail_on}")


def render_diff_lines(old: dict[str, dict], new: dict[str, dict],
                      old_label: str = "baseline", new_label: str = "new") -> list[str]:
    added, fixed, persisting = compare_maps(old, new)
    lines = ["# LLM 安全评测对比（diff）", "",
             f"- 旧报告：`{old_label}`（{len(old)} 条）",
             f"- 新报告：`{new_label}`（{len(new)} 条）",
             f"- 仍存在：{len(persisting)} ｜ 新增/回归：{len(added)} ｜ 已消失/可能修复：{len(fixed)}", ""]
    for title, keys, src in (("新增/回归", added, new), ("已消失/可能修复", fixed, old), ("仍存在", persisting, new)):
        lines += [f"## {title}", ""]
        if not keys:
            lines += ["无", ""]
            continue
        for fp in keys:
            f = src[fp]
            lines.append(f"- [{str(f.get('severity', '?')).upper()}] {f.get('case_id', '')} {f.get('title', '')}（`{fp}`）")
        lines.append("")
    return lines