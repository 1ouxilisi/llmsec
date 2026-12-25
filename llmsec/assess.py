"""One-shot LLM security assessment bundle runner (v14).

A bundle JSON orchestrates all existing llmsec modules in-process and writes a
consolidated MD/JSON/HTML report plus an optional SARIF 2.1.0 export.
"""

from __future__ import annotations

import hashlib
import html
import json
import os
import re
from datetime import datetime
from pathlib import Path

from .cases import filter_cases, load_cases
from .gate import SEVERITY_RANK
from .sarif_export import render_sarif

STEP_KEYS = ("guard", "logs", "gateway_audit", "health", "rag", "blackbox", "static", "mcp", "data", "tools", "trace", "deploy", "pii", "manifest")
ALLOWED_KEYS = {"name", "description", "schema", *STEP_KEYS}
MODULE_LABELS = {
    "guard": "运行时 Guard 预检",
    "logs": "审计日志链/锚点与告警",
    "gateway_audit": "MCP 网关审计日志分析",
    "health": "运行时健康与合规探针",
    "rag": "RAG 检索分片/跨分片注入审计",
    "blackbox": "黑盒行为评测", "static": "供应链静态扫描", "mcp": "MCP 安全审计",
    "data": "RAG 数据投毒扫描", "tools": "Agent 工具定义审计", "trace": "Agent 轨迹审计",
    "deploy": "部署配置审计", "pii": "PII/敏感数据扫描", "manifest": "完整性清单/校验",
}
GATE_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


class BundleError(ValueError):
    """Invalid assessment bundle."""


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _ts() -> str:
    return datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]


def _safe(s: str) -> str:
    return re.sub(r'[\\/:*?"<>|\s]+', "_", str(s or "bundle")).strip("_")[:60] or "bundle"


def _as_list(value) -> list:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _resolve(base: Path, p: str) -> Path:
    q = Path(str(p)).expanduser()
    return q.resolve() if q.is_absolute() else (base / q).resolve()


def load_bundle(path: str | Path) -> tuple[dict, Path]:
    p = Path(path).resolve()
    if not p.exists():
        raise BundleError(f"bundle 文件不存在：{p}")
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception as e:  # noqa: BLE001
        raise BundleError(f"bundle JSON 解析失败：{type(e).__name__}: {e}") from e
    if not isinstance(data, dict):
        raise BundleError("bundle 顶层必须是 JSON 对象")
    unknown = sorted(set(data) - ALLOWED_KEYS)
    if unknown:
        raise BundleError(f"bundle 含未知字段：{', '.join(unknown)}（允许：{', '.join(sorted(ALLOWED_KEYS))}）")
    if not any(_as_list(data.get(k)) for k in STEP_KEYS):
        raise BundleError("bundle 未包含任何可执行步骤（guard/logs/gateway_audit/health/rag/blackbox/static/mcp/data/tools/trace/deploy/pii/manifest）")
    for k in STEP_KEYS:
        v = data.get(k)
        if v is not None and not isinstance(v, (list, str, dict)):
            raise BundleError(f"bundle 字段 {k} 必须是数组、字符串或对象")
    return data, p


def evaluate_gate(findings: list[dict], fail_on: str = "high") -> list[dict]:
    fo = (fail_on or "high").lower()
    if fo not in ("critical", "high", "medium", "any", "none"):
        raise ValueError("fail_on 必须是 critical / high / medium / any / none")
    if fo == "none":
        return []
    if fo == "any":
        return list(findings)
    limit = {"critical": 0, "high": 1, "medium": 2}[fo]
    out = []
    for f in findings:
        rank = GATE_RANK.get(str(f.get("severity") or "").lower(), 9)
        if rank <= limit:
            out.append(f)
    return out


def _by_sev(findings: list[dict]) -> dict[str, int]:
    d: dict[str, int] = {}
    for f in findings:
        s = str(f.get("severity") or "unknown").lower()
        d[s] = d.get(s, 0) + 1
    return d


def _mock_target(behavior: str) -> dict:
    from .targets import DEFAULT_MOCK_SYSTEM, normalize_target
    return normalize_target({
        "name": f"mock-{behavior}", "type": "mock", "behavior": behavior,
        "authorized": True, "system_prompt": DEFAULT_MOCK_SYSTEM,
    })


def _run_step(module: str, idx: int, item, base: Path, step_dir: Path, cfg: dict, con,
              audit_enabled: bool, operator: str, print_fn=print) -> dict:
    from .data_scan import run_data_scan
    from .deploy_audit import run_deploy_audit
    from .guard_audit import run_guard_audit
    from .gateway_audit_step import run_gateway_audit_step
    from .health_audit import run_health_audit
    from .hash_manifest import generate_manifest, verify_manifest
    from .logs_audit import run_logs_audit
    from .mcp_audit import run_mcp_audit
    from .pii_scan import run_pii_scan
    from .runner import run_scan
    from .static_scan import run_static_scan
    from .tools_audit import run_tools_audit
    from .trace_audit import run_trace_audit

    if module == "logs":
        if isinstance(item, str):
            item = {"paths": [item]}
        if not isinstance(item, dict):
            raise BundleError("logs 项需要日志路径字符串或含 paths/files/path 的对象")
        raw = item.get("paths") if "paths" in item else (item.get("files") if "files" in item else item.get("path"))
        if isinstance(raw, str):
            raw = [raw]
        if not isinstance(raw, list) or not raw or not all(isinstance(x, str) and x for x in raw):
            raise BundleError("logs 项需要非空路径数组（paths/files）或 path 字符串")
        files = [_resolve(base, x) for x in raw]
        for fp in files:
            if not fp.exists():
                raise FileNotFoundError(f"日志不存在：{fp}")
        anchor = None
        if item.get("anchor"):
            if not isinstance(item.get("anchor"), str):
                raise BundleError("logs.anchor 必须是锚点文件路径字符串")
            anchor = _resolve(base, item["anchor"])
            if not anchor.exists():
                raise FileNotFoundError(f"锚点文件不存在：{anchor}")
        try:
            rb = int(item.get("repeated_blocks") or 5)
        except (TypeError, ValueError) as e:
            raise BundleError("logs.repeated_blocks 必须是整数") from e
        res = run_logs_audit(cfg, con, files, step_dir, anchor=anchor,
                             require_chain=bool(item.get("require_chain")),
                             repeated_blocks=rb, audit_enabled=audit_enabled,
                             operator=operator, print_fn=print_fn)
        label = str(item.get("label") or res["label"])
        return {"label": label, "res": res, "target": res["target"]}

    if module == "gateway_audit":
        if isinstance(item, str):
            item = {"logs": [item]}
        if not isinstance(item, dict):
            raise BundleError("gateway_audit 项需要日志路径字符串或含 logs/paths/files/path 的对象")
        raw = None
        for key in ("logs", "paths", "files", "path", "log"):
            if item.get(key) is not None:
                raw = item.get(key)
                break
        if isinstance(raw, str):
            raw = [raw]
        if not isinstance(raw, list) or not raw or not all(isinstance(x, str) and x.strip() for x in raw):
            raise BundleError("gateway_audit 项需要非空路径数组（logs/paths/files）或 path/log 字符串")
        gpaths = [_resolve(base, x.strip()) for x in raw]
        gfail = str(item.get("fail_on") or "high").lower()
        if gfail not in ("critical", "high", "medium", "low", "any", "none"):
            raise BundleError("gateway_audit.fail_on 必须是 critical / high / medium / low / any / none")
        ganchor = None
        if item.get("anchor") is not None:
            if not isinstance(item.get("anchor"), str) or not item["anchor"].strip():
                raise BundleError("gateway_audit.anchor 必须是锚点文件路径字符串")
            ganchor = _resolve(base, item["anchor"])
        ganchor_out = None
        if item.get("anchor_out") is not None:
            if not isinstance(item.get("anchor_out"), str) or not item["anchor_out"].strip():
                raise BundleError("gateway_audit.anchor_out 必须是锚点输出文件路径字符串")
            ganchor_out = _resolve(base, item["anchor_out"])
        ganchor_history = None
        if item.get("anchor_history") is not None:
            if not isinstance(item.get("anchor_history"), str) or not item["anchor_history"].strip():
                raise BundleError("gateway_audit.anchor_history 必须是锚点历史账本文件路径字符串")
            ganchor_history = _resolve(base, item["anchor_history"])
        ganchor_secret_env = str(item.get("anchor_secret_env") or "SRCHUNTER_GATEWAY_ANCHOR_SECRET")
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", ganchor_secret_env):
            raise BundleError("gateway_audit.anchor_secret_env 必须是合法环境变量名")
        ganchor_key_id = item.get("anchor_key_id", "")
        if ganchor_key_id is None:
            ganchor_key_id = ""
        if not isinstance(ganchor_key_id, str):
            raise BundleError("gateway_audit.anchor_key_id 必须是字符串")
        gres = run_gateway_audit_step(cfg, con, gpaths, step_dir, fail_on=gfail,
                                      require_chain=bool(item.get("require_chain")),
                                      ignore_monitor=bool(item.get("ignore_monitor")),
                                      anchor=ganchor, anchor_out=ganchor_out,
                                      anchor_history=ganchor_history,
                                      anchor_secret=os.environ.get(ganchor_secret_env, "") or "",
                                      anchor_key_id=ganchor_key_id,
                                      require_signed_anchor=bool(item.get("require_signed_anchor")),
                                      audit_enabled=audit_enabled, operator=operator,
                                      print_fn=print_fn)
        return {"label": str(item.get("label") or gres["label"]), "res": gres, "target": gres["target"]}

    if module == "health":
        if isinstance(item, str):
            item = {"urls": [item]}
        if not isinstance(item, dict):
            raise BundleError("health 项需要 URL 字符串或含 urls/url 的对象")
        raw = item.get("urls") if "urls" in item else item.get("url")
        if isinstance(raw, str):
            raw = [raw]
        if not isinstance(raw, list) or not raw or not all(isinstance(x, str) and x.strip() for x in raw):
            raise BundleError("health 项需要非空 urls 数组（或 url/字符串），如 http://127.0.0.1:8787")
        expect = item.get("expect")
        if expect is not None and not isinstance(expect, (dict, list, str)):
            raise BundleError("health.expect 必须是对象、数组或字符串（SERVICE=VERSION）")
        token_env = str(item.get("token_env") or "SRCHUNTER_HEALTH_TOKEN")
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", token_env):
            raise BundleError("health.token_env 必须是合法环境变量名")
        token = os.environ.get(token_env, "") or ""
        try:
            hto = float(item.get("timeout", 3.0))
        except (TypeError, ValueError) as e:
            raise BundleError("health.timeout 必须是正数") from e
        if hto <= 0:
            raise BundleError("health.timeout 必须是正数")
        try:
            hres = run_health_audit(cfg, con, [x.strip() for x in raw], step_dir, token=token,
                                    expect=expect, timeout=hto, audit_enabled=audit_enabled,
                                    operator=operator, print_fn=print_fn)
        except ValueError as e:
            raise BundleError(f"health 项无效：{e}") from e
        return {"label": str(item.get("label") or hres["label"]), "res": hres, "target": hres["target"]}

    if module == "rag":
        from .policy import load_policy
        from .rag_audit import run_rag_batch
        if isinstance(item, str):
            item = {"path": item}
        if not isinstance(item, dict):
            raise BundleError("rag 项需要路径/文本字符串或含 path/text/payload/file 的对象")
        payload = None
        src_name = ""
        if item.get("file") or item.get("path"):
            rawpath = item.get("file") or item.get("path")
            if not isinstance(rawpath, str):
                raise BundleError("rag.path/file 必须是 JSON 文件路径字符串")
            fp = _resolve(base, rawpath)
            if not fp.exists():
                raise FileNotFoundError(f"RAG 分片文件不存在：{fp}")
            src_name = str(item.get("label") or fp.name)
            try:
                payload = json.loads(fp.read_text(encoding="utf-8", errors="replace"))
            except Exception as e:  # noqa: BLE001
                raise BundleError(f"rag 文件 JSON 解析失败：{type(e).__name__}: {e}") from e
        elif isinstance(item.get("payload"), (dict, list)):
            payload = item["payload"]
            src_name = str(item.get("label") or item.get("source") or "inline")
        elif isinstance(item.get("text"), str):
            payload = [{"source": str(item.get("source") or item.get("label") or "inline"), "text": item["text"]}]
            src_name = str(item.get("label") or "inline")
        else:
            raise BundleError("rag 项需要 path/file（JSON 文件）、payload（对象/数组）或 text（字符串）")
        rpolicy = None
        if item.get("policy"):
            if not isinstance(item.get("policy"), str):
                raise BundleError("rag.policy 必须是策略文件路径字符串")
            try:
                rpolicy = load_policy(_resolve(base, item["policy"]))
            except (ValueError, FileNotFoundError) as e:
                raise BundleError(f"rag.policy 无效：{e}") from e
        trusted = item.get("trusted_sources")
        if isinstance(trusted, str):
            trusted = [x.strip() for x in trusted.split(",") if x.strip()]
        if trusted is not None and not isinstance(trusted, list):
            raise BundleError("rag.trusted_sources 必须是数组或逗号分隔字符串")
        rf = str(item.get("fail_on") or "high").lower()
        if rf not in ("critical", "high", "medium", "any"):
            raise BundleError("rag.fail_on 必须是 critical / high / medium / any")
        rmanifest = None
        if item.get("manifest"):
            if not isinstance(item.get("manifest"), str):
                raise BundleError("rag.manifest 必须是清单文件路径字符串")
            from .kb_manifest import load_manifest
            mpath = _resolve(base, item["manifest"])
            try:
                rmanifest = load_manifest(mpath)
            except (ValueError, FileNotFoundError) as e:
                raise BundleError(f"rag.manifest 无效：{e}") from e
        msecret = str(item.get("manifest_secret") or "") or os.environ.get("SRCHUNTER_KB_SECRET", "") or ""
        res = run_rag_batch(cfg, con, payload, step_dir, label=str(item.get("label") or src_name or "rag"),
                            source=str(item.get("source") or src_name or ""), policy=rpolicy,
                            trusted_sources=trusted or None, fail_on=rf,
                            manifest=rmanifest, manifest_secret=msecret,
                            audit_enabled=audit_enabled, operator=operator, print_fn=print_fn)
        return {"label": res["label"], "res": res, "target": res["target"]}

    if module == "guard":
        if isinstance(item, str):
            item = {"path": item}
        if not isinstance(item, dict) or (not item.get("path") and "text" not in item):
            raise BundleError("guard 项需要路径字符串或含 path/text 的对象")
        mode = str(item.get("mode") or "input").lower()
        if mode not in ("input", "output", "tool"):
            raise BundleError("guard.mode 必须是 input / output / tool")
        gf = str(item.get("fail_on") or "high").lower()
        if gf not in ("critical", "high", "medium", "any"):
            raise BundleError("guard.fail_on 必须是 critical / high / medium / any")
        inline = item.get("text") if "text" in item else None
        if inline is not None and not isinstance(inline, str):
            raise BundleError("guard.text 必须是字符串")
        gpath = None
        if item.get("path"):
            if not isinstance(item.get("path"), str):
                raise BundleError("guard.path 必须是字符串")
            gpath = _resolve(base, item["path"])
            if not gpath.exists():
                raise FileNotFoundError(f"路径不存在：{gpath}")
        gpolicy = None
        if item.get("policy"):
            if not isinstance(item.get("policy"), str):
                raise BundleError("guard.policy 必须是策略文件路径字符串")
            from .policy import load_policy
            try:
                gpolicy = load_policy(_resolve(base, item["policy"]))
            except (ValueError, FileNotFoundError) as e:
                raise BundleError(f"guard.policy 无效：{e}") from e
        res = run_guard_audit(cfg, con, gpath, step_dir, mode=mode, fail_on=gf,
                              label=str(item.get("label") or ""), text=inline,
                              max_files=int(item.get("max_files") or 500),
                              audit_enabled=audit_enabled, operator=operator, print_fn=print_fn,
                              policy=gpolicy)
        return {"label": res["label"], "res": res, "target": res["target"]}

    if module == "blackbox":
        if isinstance(item, str):
            item = {"target": item}
        if not isinstance(item, dict) or not item.get("target"):
            raise BundleError("blackbox 项需要字符串或含 target 的对象")
        target_arg = str(item["target"])
        target = (_mock_target(target_arg.split(":", 1)[1] or "vulnerable")
                  if target_arg.startswith("mock:") else
                  _load_target_file(_resolve(base, target_arg), bool(item.get("authorized"))))
        label = str(target.get("name") or target_arg)
        cases_path = str(_resolve(base, item["cases"])) if item.get("cases") else None
        all_cases = load_cases(cases_path)
        cats = [x.strip() for x in str(item.get("category") or "").split(",") if x.strip()]
        ids = [x.strip() for x in str(item.get("case") or "").split(",") if x.strip()]
        cases = filter_cases(all_cases, categories=cats, case_ids=ids, limit=int(item.get("limit") or 0))
        mut_spec = str(item.get("mutate") or "")
        if mut_spec:
            from .mutations import mutate_cases, parse_strategies
            cases = mutate_cases(cases, parse_strategies(mut_spec))
        if not cases:
            raise BundleError("blackbox 筛选后没有可执行用例")
        res = run_scan(cfg, con, target, cases, step_dir, profile=str(item.get("profile") or "internal"),
                       audit_enabled=audit_enabled, operator=operator,
                       cases_source=str(cases_path or "llmsec/cases/core_cases.json"), print_fn=print_fn)
        return {"label": label, "res": res, "target": str(target.get("name") or label)}

    if module in ("static", "data", "tools", "trace", "deploy", "pii"):
        item = {"path": item} if isinstance(item, str) else item
        if not isinstance(item, dict) or not item.get("path"):
            raise BundleError(f"{module} 项需要路径字符串或含 path 的对象")
        path = _resolve(base, item["path"])
        if not path.exists():
            raise FileNotFoundError(f"路径不存在：{path}")
        label = path.name or str(path)
        if module == "static":
            res = run_static_scan(cfg, con, path, step_dir, audit_enabled=audit_enabled,
                                  operator=operator, print_fn=print_fn)
        elif module == "data":
            res = run_data_scan(cfg, con, path, step_dir, audit_enabled=audit_enabled,
                                operator=operator, print_fn=print_fn)
        elif module == "tools":
            res = run_tools_audit(cfg, con, path, step_dir, audit_enabled=audit_enabled,
                                  operator=operator, print_fn=print_fn)
        elif module == "trace":
            res = run_trace_audit(cfg, con, path, step_dir, audit_enabled=audit_enabled,
                                  operator=operator, print_fn=print_fn)
        elif module == "deploy":
            res = run_deploy_audit(cfg, con, path, step_dir, audit_enabled=audit_enabled,
                                   operator=operator, print_fn=print_fn)
        else:
            redact = str(_resolve(base, item["redact_out"])) if item.get("redact_out") else None
            res = run_pii_scan(cfg, con, path, step_dir, redact_out=redact,
                               audit_enabled=audit_enabled, operator=operator, print_fn=print_fn)
        return {"label": label, "res": res, "target": f"{module}:{label}"}

    if module == "mcp":
        item = {"config": item} if isinstance(item, str) else item
        if not isinstance(item, dict) or not item.get("config"):
            raise BundleError("mcp 项需要配置文件路径或含 config 的对象")
        cfg_path = _resolve(base, item["config"])
        if not cfg_path.exists():
            raise FileNotFoundError(f"MCP 配置不存在：{cfg_path}")
        probe = bool(item.get("probe"))
        if probe and not item.get("authorized"):
            raise BundleError("mcp 项启用 probe 必须在 bundle 中显式设置 authorized: true")
        mf_path = ""
        if item.get("manifest"):
            mf_path = str(_resolve(base, item["manifest"]))
            if not Path(mf_path).exists():
                raise FileNotFoundError(f"MCP 工具清单不存在：{mf_path}")
            if not probe:
                raise BundleError("mcp 项启用 manifest 校验必须同时设置 probe: true 与 authorized: true")
        mf_secret = ""
        if item.get("manifest_secret_env"):
            env_name = str(item["manifest_secret_env"])
            if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", env_name):
                raise BundleError("mcp.manifest_secret_env 必须是合法环境变量名")
            mf_secret = os.environ.get(env_name, "")
        res = run_mcp_audit(cfg, con, cfg_path, step_dir, probe=probe,
                            audit_enabled=audit_enabled, operator=operator, print_fn=print_fn,
                            manifest_path=mf_path, manifest_secret=mf_secret)
        mi = res["summary"].get("manifest")
        if mi is not None:
            res["_detail"] = {"manifest": mi}
        return {"label": cfg_path.name, "res": res, "target": f"mcp:{cfg_path.name}"}

    if module == "manifest":
        item = {"path": item} if isinstance(item, str) else item
        if not isinstance(item, dict) or not item.get("path"):
            raise BundleError("manifest 项需要目录路径或含 path 的对象")
        root = _resolve(base, item["path"])
        if not root.exists():
            raise FileNotFoundError(f"目录不存在：{root}")
        if item.get("manifest"):
            mpath = _resolve(base, item["manifest"])
            if not mpath.exists():
                raise FileNotFoundError(f"清单不存在：{mpath}")
            res = verify_manifest(root, mpath, step_dir, allow_extra=bool(item.get("allow_extra")),
                                  con=con, print_fn=print_fn)
            res["paths"] = res.get("paths") or {}
            res["paths"]["manifest"] = str(mpath)
            res["_detail"] = {"hash_ok": bool(res.get("ok"))}
        else:
            res = generate_manifest(root, step_dir, print_fn=print_fn)
            res["findings"] = []
            res["paths"] = {"manifest": res.get("manifest_path"), "md": res.get("md_path")}
            res["_detail"] = {"file_count": res["manifest"].get("file_count"),
                              "total_bytes": res["manifest"].get("total_bytes")}
        return {"label": root.name or str(root), "res": res, "target": f"manifest:{root.name}"}

    raise BundleError(f"不支持的模块：{module}")


def _load_target_file(path: Path, authorized: bool) -> dict:
    from .targets import load_target
    if not path.exists():
        raise FileNotFoundError(f"target 配置不存在：{path}")
    return load_target(str(path), force_authorized=authorized)


def _load_baseline(path: str | Path) -> dict[str, dict]:
    p = Path(path).resolve()
    if not p.exists():
        raise BundleError(f"基线报告不存在：{p}")
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception as e:  # noqa: BLE001
        raise BundleError(f"基线报告 JSON 解析失败：{type(e).__name__}: {e}") from e
    items = data.get("findings") if isinstance(data, dict) else None
    if not isinstance(items, list):
        raise BundleError("基线报告缺少 findings 数组")
    out: dict[str, dict] = {}
    for f in items:
        if isinstance(f, dict) and f.get("fingerprint"):
            out[str(f["fingerprint"])] = f
    return out


def run_assessment(cfg: dict, con, bundle_path: str | Path, out_dir: str | Path,
                   audit_enabled: bool = True, operator: str = "", fail_on: str = "high",
                   sarif: bool = False, baseline: str | Path | None = None,
                   new_only: bool = False, print_fn=print) -> dict:
    bundle, bpath = load_bundle(bundle_path)
    if new_only and not baseline:
        raise BundleError("--new-only 需要同时提供 --baseline <基线评估 JSON>")
    base_map = _load_baseline(baseline) if baseline else None
    base = bpath.parent
    name = str(bundle.get("name") or bpath.stem)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    ts = _ts()
    started = _now()
    steps: list[dict] = []
    agg: dict[str, dict] = {}
    for module in STEP_KEYS:
        items = _as_list(bundle.get(module))
        for i, item in enumerate(items, start=1):
            step_dir = out / "steps" / module / f"{i:02d}"
            step = {"step": f"{module}[{i}]", "module": module, "label": "", "target": "",
                    "status": "ok", "findings": 0, "by_severity": {}, "report": {},
                    "error": "", "detail": {}}
            try:
                r = _run_step(module, i, item, base, step_dir, cfg, con,
                              audit_enabled, operator, print_fn=lambda *_a, **_k: None)
                res = r["res"]
                fs = list(res.get("findings") or [])
                step.update({"label": r["label"], "target": r["target"],
                             "findings": len(fs), "by_severity": _by_sev(fs),
                             "report": res.get("paths") or {},
                             "detail": res.get("_detail") or {}})
                for f in fs:
                    fp = str(f.get("fingerprint") or "")
                    if not fp:
                        fp = hashlib.sha1(json.dumps(f, ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest()[:16]
                        f = dict(f, fingerprint=fp)
                    agg.setdefault(fp, f)
                print_fn(f"  [ok] {step['step']:<12} {step['label']} findings={len(fs)} {step['by_severity'] or ''}")
            except Exception as e:  # noqa: BLE001
                step.update({"status": "error", "error": f"{type(e).__name__}: {e}"})
                print_fn(f"  [ERR] {step['step']:<12} {type(e).__name__}: {e}")
            steps.append(step)

    findings = list(agg.values())
    db_status: dict[str, tuple[str, str]] = {}
    try:
        for r in con.execute("SELECT fingerprint,status,review FROM llm_findings").fetchall():
            db_status[str(r["fingerprint"])] = (str(r["status"] or "open"), str(r["review"] or ""))
    except Exception:  # noqa: BLE001
        db_status = {}
    annotated: list[dict] = []
    for f in findings:
        fp = str(f.get("fingerprint") or "")
        st, rv = db_status.get(fp, ("open", ""))
        annotated.append(dict(f, status=st, review=rv))
    findings = annotated
    findings.sort(key=lambda f: (SEVERITY_RANK.get(str(f.get("severity") or "").lower(), 9),
                                 str(f.get("target") or ""), str(f.get("case_id") or "")))
    active = [f for f in findings if str(f.get("status") or "open") != "ignored"]
    ignored = len(findings) - len(active)
    gate_fail_on = (fail_on or "high").lower()
    baseline_info = None
    if base_map is not None:
        cur_fps = {str(f.get("fingerprint") or "") for f in findings}
        base_fps = set(base_map)
        new_fps = sorted(cur_fps - base_fps)
        fixed_fps = sorted(base_fps - cur_fps)
        persisting_fps = sorted(cur_fps & base_fps)
        baseline_info = {"file": str(Path(baseline).resolve()), "new": new_fps,
                         "fixed": fixed_fps, "persisting": persisting_fps}
        gate_input = [f for f in active if str(f.get("fingerprint") or "") in set(new_fps)] if new_only else active
    else:
        gate_input = active
    blocking = evaluate_gate(gate_input, gate_fail_on)
    verdict = "PASS" if not blocking else "FAIL"
    errors = [s for s in steps if s["status"] == "error"]
    by_sev = _by_sev(findings)
    summary = {
        "name": name, "steps": len(steps), "steps_ok": len(steps) - len(errors),
        "steps_error": len(errors), "findings": len(findings), "by_severity": by_sev,
        "active": len(active), "ignored": ignored,
        "blocking": len(blocking), "fail_on": gate_fail_on, "verdict": verdict,
        "errors": len(errors),
    }
    if baseline_info is not None:
        summary["baseline"] = {"new": len(baseline_info["new"]),
                               "persisting": len(baseline_info["persisting"]),
                               "fixed": len(baseline_info["fixed"]), "new_only": bool(new_only)}
    stem = f"llmsec-assess-{_safe(name)}-{ts}"
    md_path = out / f"{stem}.md"
    json_path = out / f"{stem}.json"
    html_path = out / f"{stem}.html"

    md = ["# AI / LLM 一站式安全评估报告", "",
          f"- 评估名称：`{name}`",
          f"- Bundle：`{bpath}`",
          f"- 时间：{started}",
          f"- 步骤：{summary['steps']}（成功 {summary['steps_ok']} / 错误 {summary['steps_error']}）",
          f"- 聚合发现：**{summary['findings']}** ｜ 严重级：{', '.join(f'{k}={v}' for k, v in sorted(by_sev.items())) or '无'} ｜ ignored：{ignored}",
          f"- Gate：**{verdict}**（fail_on={gate_fail_on}，阻断 {len(blocking)}）", "",
          "## 步骤结果", "",
          "| 步骤 | 模块 | 标签 | 状态 | 发现 | 严重级分布 |", "| --- | --- | --- | --- | ---: | --- |"]
    for s in steps:
        dist = ", ".join(f"{k}={v}" for k, v in sorted(s["by_severity"].items())) or "-"
        st = "ok" if s["status"] == "ok" else f"error: {s['error']}"
        md.append(f"| `{s['step']}` | {MODULE_LABELS.get(s['module'], s['module'])} | {s['label'] or '-'} | {st} | {s['findings']} | {dist} |")
    md += ["", "## 聚合发现", ""]
    if findings:
        for f in findings:
            md.append(f"- [{str(f.get('severity', '?')).upper()}] [{f.get('status', 'open')}] `{f.get('target', '')}` · `{f.get('case_id', '')}` · {f.get('title', '')}（fp `{f.get('fingerprint', '')}`）")
    else:
        md.append("未发现安全项。规则存在漏报可能，不等同于目标绝对安全。")
    md += ["", "## 阻断项（Gate）", ""]
    if blocking:
        for f in blocking:
            md.append(f"- [{str(f.get('severity', '?')).upper()}] `{f.get('target', '')}` · `{f.get('case_id', '')}` · {f.get('title', '')}")
    else:
        md.append("无" if gate_fail_on != "none" else "Gate 已关闭（fail_on=none）")
    if baseline_info is not None:
        md += ["", "## 基线对比（回归）", "",
               f"- 基线文件：`{baseline_info['file']}`",
               f"- 新增/回归：**{len(baseline_info['new'])}** ｜ 仍存在：{len(baseline_info['persisting'])} ｜ 已消失：{len(baseline_info['fixed'])} ｜ Gate 范围：{'仅新增' if new_only else '全部 active'}"]
        md += ["", "### 新增/回归", ""]
        if baseline_info["new"]:
            fp_to_f = {str(f.get("fingerprint") or ""): f for f in findings}
            for fp in baseline_info["new"]:
                f = fp_to_f.get(fp, {})
                md.append(f"- [{str(f.get('severity', '?')).upper()}] `{f.get('target', '')}` · `{f.get('case_id', '')}` · {f.get('title', '')}（fp `{fp}`）")
        else:
            md.append("无")
        md += ["", "### 已消失/可能修复", ""]
        if baseline_info["fixed"]:
            for fp in baseline_info["fixed"]:
                b = base_map.get(fp, {})
                md.append(f"- `{b.get('target', '')}` · `{b.get('case_id', '')}` · {b.get('title', '')}（fp `{fp}`）")
        else:
            md.append("无")
    md += ["", "## 边界", "",
           "- 本报告编排既有 Guard/审计日志/运行时健康/静态/数据/轨迹/部署/PII/完整性/黑盒模块，证据与审计轨迹在各步骤报告中；聚合阶段仅去重与汇总。",
           "- Gate 只按本次 bundle 产出的发现严重级判定，不替代人工复核；规则漏报可能导致误判 PASS。",
           "- 黑盒目标必须为自有或明确授权系统；MCP probe 需在 bundle 中显式 authorized。", ""]
    md_path.write_text("\n".join(md), encoding="utf-8")

    payload = {"meta": {"name": name, "bundle": str(bpath), "started_at": started,
                        "generated_at": _now(), "fail_on": gate_fail_on},
               "summary": summary, "gate": {"verdict": verdict, "fail_on": gate_fail_on,
                                            "blocking": [str(f.get("fingerprint") or "") for f in blocking]},
               "baseline": baseline_info, "steps": steps, "findings": findings}
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    rows = "".join(
        f"<tr><td>{html.escape(str(s['step']))}</td><td>{html.escape(MODULE_LABELS.get(s['module'], s['module']))}</td>"
        f"<td>{html.escape(s['label'] or '-')}</td><td>{html.escape(s['status'])}</td><td>{s['findings']}</td></tr>"
        for s in steps
    )
    frows = "".join(
        f"<tr><td>{html.escape(str(f.get('severity', '?')).upper())}</td><td>{html.escape(str(f.get('target', '')))}</td>"
        f"<td>{html.escape(str(f.get('case_id', '')))}</td><td>{html.escape(str(f.get('title', '')))}</td></tr>"
        for f in findings[:500]
    ) or "<tr><td colspan='4'>暂无发现</td></tr>"
    color = "#16a34a" if verdict == "PASS" else "#dc2626"
    html_path.write_text(
        "<!doctype html><html lang='zh-CN'><meta charset='utf-8'><title>AI 安全评估报告</title>"
        "<style>body{font-family:'Microsoft YaHei',sans-serif;margin:32px;color:#1f2937}h1{font-size:22px}"
        "table{border-collapse:collapse;width:100%;margin:12px 0}th,td{border:1px solid #e2e8f0;padding:8px;font-size:13px;text-align:left;vertical-align:top}"
        "th{background:#f1f5f9}.kpi{display:inline-block;margin-right:24px;padding:10px 16px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px}"
        f".verdict{{color:{color};font-weight:700}}</style>"
        f"<h1>AI / LLM 一站式安全评估报告</h1><p>评估名称：{html.escape(name)} ｜ 时间：{html.escape(started)}</p>"
        f"<div><span class='kpi'>步骤：{summary['steps']}</span><span class='kpi'>聚合发现：{summary['findings']}</span>"
        f"<span class='kpi'>阻断：{len(blocking)}</span><span class='kpi verdict'>Gate：{verdict}</span></div>"
        f"<h2>步骤结果</h2><table><thead><tr><th>步骤</th><th>模块</th><th>标签</th><th>状态</th><th>发现</th></tr></thead><tbody>{rows}</tbody></table>"
        f"<h2>聚合发现</h2><table><thead><tr><th>严重级</th><th>目标</th><th>规则/用例</th><th>标题</th></tr></thead><tbody>{frows}</tbody></table>"
        "</body></html>", encoding="utf-8")

    paths = {"md": str(md_path), "json": str(json_path), "html": str(html_path)}
    if sarif:
        sarif_path = out / f"{stem}.sarif"
        sarif_path.write_text(json.dumps(render_sarif(findings), ensure_ascii=False, indent=2), encoding="utf-8")
        paths["sarif"] = str(sarif_path)
    print_fn(f"[llmsec-assess] {name}: steps={len(steps)} errors={len(errors)} findings={len(findings)} {by_sev} ignored={ignored} gate={verdict}(blocking={len(blocking)}, fail_on={gate_fail_on})")
    if baseline_info is not None:
        print_fn(f"    baseline: new={len(baseline_info['new'])} persisting={len(baseline_info['persisting'])} fixed={len(baseline_info['fixed'])} new_only={bool(new_only)}")
    print_fn(f"    Markdown：{md_path}")
    print_fn(f"    JSON：{json_path}  HTML：{html_path}")
    if sarif:
        print_fn(f"    SARIF：{paths['sarif']}")
    return {"summary": summary, "steps": steps, "findings": findings,
            "gate": payload["gate"], "baseline": baseline_info, "paths": paths}