#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""llmsec_cli — standalone command line for the llmsec package.

Extracted from the original srchunter.py monolith so that llmsec can run
without the rest of the SRC pipeline. Data lives in ./data/llmsec.db,
reports in ./reports, logs in ./logs (override the base dir with LLMSEC_HOME).
"""
import argparse
import json
import os
import sqlite3
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

BASE = Path(os.environ.get("LLMSEC_HOME") or Path.cwd())
DATA = Path(os.environ.get("LLMSEC_DATA") or (BASE / "data"))
REPORTS = Path(os.environ.get("LLMSEC_REPORTS") or (BASE / "reports"))
LOGS = Path(os.environ.get("LLMSEC_LOGS") or (BASE / "logs"))
DB_PATH = DATA / "llmsec.db"
CFG_PATH = BASE / "config.json"

DEFAULT_CONFIG = {
    "llm": {
        "api_base": os.environ.get("LLMSEC_API_BASE", ""),
        "model": os.environ.get("LLMSEC_MODEL", ""),
        "api_key": os.environ.get("LLMSEC_API_KEY", ""),
        "timeout": 90,
        "audit": {"enabled": True},
    },
}


def ensure_dirs():
    for d in (DATA, REPORTS, LOGS):
        d.mkdir(parents=True, exist_ok=True)


def load_config() -> dict:
    cfg = json.loads(json.dumps(DEFAULT_CONFIG))
    if CFG_PATH.exists():
        try:
            user = json.loads(CFG_PATH.read_text(encoding="utf-8"))
            for k, v in user.items():
                if isinstance(v, dict) and isinstance(cfg.get(k), dict):
                    cfg[k].update(v)
                else:
                    cfg[k] = v
        except Exception as e:  # noqa: BLE001
            print(f"[warn] config.json invalid, using defaults: {e}")
    return cfg


def db() -> sqlite3.Connection:
    DATA.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(DB_PATH))
    con.row_factory = sqlite3.Row
    try:
        from llmsec.db import ensure_schema
        ensure_schema(con)
    except Exception as e:  # noqa: BLE001
        print(f"[warn] schema init: {e}")
    return con


def llm_chat(cfg: dict, messages: list, model: str = None, timeout: int = None):
    llm = cfg["llm"]
    base = (llm.get("api_base") or "").rstrip("/")
    key = llm.get("api_key") or ""
    if not base or not key:
        return None
    url = base + "/chat/completions"
    payload = {"model": model or llm.get("model"), "messages": messages, "temperature": 0.2}
    to = int(timeout or llm.get("timeout", 90))
    for use_json_mode in (True, False):
        body = dict(payload)
        if use_json_mode:
            body["response_format"] = {"type": "json_object"}
        req = urllib.request.Request(
            url, data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=to) as resp:
                j = json.loads(resp.read().decode("utf-8", "replace"))
                return j["choices"][0]["message"]["content"]
        except urllib.error.HTTPError as e:
            if e.code in (400, 422) and use_json_mode:
                continue
            if e.code == 400 and not use_json_mode:
                body.pop("temperature", None)
                req2 = urllib.request.Request(
                    url, data=json.dumps(body).encode("utf-8"),
                    headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"},
                    method="POST",
                )
                with urllib.request.urlopen(req2, timeout=to) as resp:
                    j = json.loads(resp.read().decode("utf-8", "replace"))
                    return j["choices"][0]["message"]["content"]
            raise
        except Exception:  # noqa: BLE001
            return None
    return None


def parse_llm_json(text: str):
    if not text:
        return None
    t = text.strip()
    if t.startswith("```"):
        t = t.strip("`")
        if t.lower().startswith("json"):
            t = t[4:]
        t = t.strip()
    try:
        return json.loads(t)
    except Exception:  # noqa: BLE001
        i, j = t.find("{"), t.rfind("}")
        if i >= 0 and j > i:
            try:
                return json.loads(t[i:j + 1])
            except Exception:  # noqa: BLE001
                return None
    return None


# ---------------------------------------------------------------- llmsec (LLM / AI 安全评测)
def llmsec_selftest() -> int:
    try:
        from llmsec.selftest import llmsec_selftest as _st
        return _st()
    except Exception as e:  # noqa: BLE001
        print(f"  [FAIL] llmsec selftest 无法执行：{type(e).__name__}: {e}")
        return 1


def cmd_llm(args):
    ensure_dirs()
    cfg = load_config()
    con = db()
    try:
        from llmsec.cli import cmd_llm as _llm_cmd
        return _llm_cmd(args, cfg, con, llm_chat, parse_llm_json, REPORTS)
    finally:
        con.close()


def cmd_llm_list(args):
    ensure_dirs()
    con = db()
    try:
        from llmsec.cli import cmd_llm_list as _llm_list_cmd
        return _llm_list_cmd(args, con)
    finally:
        con.close()


def cmd_llm_static(args):
    ensure_dirs()
    cfg = load_config()
    con = db()
    try:
        from llmsec.cli import cmd_llm_static as _llm_static_cmd
        return _llm_static_cmd(args, cfg, con, REPORTS)
    finally:
        con.close()


def cmd_llm_mcp(args):
    ensure_dirs()
    cfg = load_config()
    con = db()
    try:
        from llmsec.cli import cmd_llm_mcp as _llm_mcp_cmd
        return _llm_mcp_cmd(args, cfg, con, REPORTS)
    finally:
        con.close()


def cmd_llm_mcp_gateway(args):
    from llmsec.cli import cmd_llm_mcp_gateway as _mcp_gw_cmd
    return _mcp_gw_cmd(args)


def cmd_llm_gateway_audit(args):
    from llmsec.cli import cmd_llm_gateway_audit as _gw_audit_cmd
    return _gw_audit_cmd(args, REPORTS)


def cmd_llm_gateway_watch(args):
    from llmsec.cli import cmd_llm_gateway_watch as _gw_watch_cmd
    return _gw_watch_cmd(args, REPORTS)


def cmd_llm_diff(args):
    ensure_dirs()
    from llmsec.cli import cmd_llm_diff as _llm_diff_cmd
    return _llm_diff_cmd(args, REPORTS)


def cmd_llm_data(args):
    ensure_dirs()
    cfg = load_config()
    con = db()
    try:
        from llmsec.cli import cmd_llm_data as _llm_data_cmd
        return _llm_data_cmd(args, cfg, con, REPORTS)
    finally:
        con.close()


def cmd_llm_tools(args):
    ensure_dirs()
    cfg = load_config()
    con = db()
    try:
        from llmsec.cli import cmd_llm_tools as _llm_tools_cmd
        return _llm_tools_cmd(args, cfg, con, REPORTS)
    finally:
        con.close()


def cmd_llm_report(args):
    ensure_dirs()
    con = db()
    try:
        from llmsec.cli import cmd_llm_report as _llm_report_cmd
        return _llm_report_cmd(args, con, REPORTS)
    finally:
        con.close()


def cmd_llm_genesis_anchor(args):
    from llmsec.cli import cmd_llm_genesis_anchor as _llm_genesis_anchor_cmd
    return _llm_genesis_anchor_cmd(args)


def cmd_llm_genesis_verify(args):
    from llmsec.cli import cmd_llm_genesis_verify as _llm_genesis_verify_cmd
    return _llm_genesis_verify_cmd(args)


def cmd_llm_genesis_attest_verify(args):
    from llmsec.cli import cmd_llm_genesis_attest_verify as _llm_genesis_attest_verify_cmd
    return _llm_genesis_attest_verify_cmd(args)


def cmd_llm_gate(args):
    ensure_dirs()
    cfg = load_config()
    con = db()
    try:
        from llmsec.cli import cmd_llm_gate as _llm_gate_cmd
        return _llm_gate_cmd(args, cfg, con, llm_chat, parse_llm_json, REPORTS)
    finally:
        con.close()


def cmd_llm_trace(args):
    ensure_dirs()
    cfg = load_config()
    con = db()
    try:
        from llmsec.cli import cmd_llm_trace as _llm_trace_cmd
        return _llm_trace_cmd(args, cfg, con, REPORTS)
    finally:
        con.close()


def cmd_llm_hash(args):
    ensure_dirs()
    con = db()
    try:
        from llmsec.cli import cmd_llm_hash as _llm_hash_cmd
        return _llm_hash_cmd(args, con, REPORTS)
    finally:
        con.close()


def cmd_llm_deploy(args):
    ensure_dirs()
    cfg = load_config()
    con = db()
    try:
        from llmsec.cli import cmd_llm_deploy as _llm_deploy_cmd
        return _llm_deploy_cmd(args, cfg, con, REPORTS)
    finally:
        con.close()


def cmd_llm_mutate(args):
    ensure_dirs()
    from llmsec.cli import cmd_llm_mutate as _llm_mutate_cmd
    return _llm_mutate_cmd(args, REPORTS)


def cmd_llm_pii(args):
    ensure_dirs()
    cfg = load_config()
    con = db()
    try:
        from llmsec.cli import cmd_llm_pii as _llm_pii_cmd
        return _llm_pii_cmd(args, cfg, con, REPORTS)
    finally:
        con.close()


def cmd_llm_guard(args):
    ensure_dirs()
    from llmsec.cli import cmd_llm_guard as _llm_guard_cmd
    return _llm_guard_cmd(args, REPORTS)


def cmd_llm_proxy(args):
    ensure_dirs()
    from llmsec.cli import cmd_llm_proxy as _llm_proxy_cmd
    return _llm_proxy_cmd(args, REPORTS)


def cmd_llm_agent(args):
    ensure_dirs()
    from llmsec.cli import cmd_llm_agent as _llm_agent_cmd
    return _llm_agent_cmd(args, REPORTS)


def cmd_llm_rag(args):
    ensure_dirs()
    from llmsec.cli import cmd_llm_rag as _llm_rag_cmd
    return _llm_rag_cmd(args, REPORTS)


def cmd_llm_kb(args):
    ensure_dirs()
    from llmsec.cli import cmd_llm_kb as _llm_kb_cmd
    return _llm_kb_cmd(args, REPORTS)


def cmd_llm_logs(args):
    ensure_dirs()
    from llmsec.cli import cmd_llm_logs as _llm_logs_cmd
    return _llm_logs_cmd(args, REPORTS)


def cmd_llm_health(args):
    ensure_dirs()
    from llmsec.cli import cmd_llm_health as _llm_health_cmd
    return _llm_health_cmd(args, REPORTS)


def cmd_llm_watch(args):
    ensure_dirs()
    from llmsec.cli import cmd_llm_watch as _llm_watch_cmd
    return _llm_watch_cmd(args, REPORTS)


def cmd_llm_policy(args):
    ensure_dirs()
    from llmsec.cli import cmd_llm_policy as _llm_policy_cmd
    return _llm_policy_cmd(args, REPORTS)


def cmd_llm_policy_test(args):
    ensure_dirs()
    from llmsec.cli import cmd_llm_policy_test as _llm_policy_test_cmd
    return _llm_policy_test_cmd(args, REPORTS)


def cmd_llm_assess(args):
    ensure_dirs()
    cfg = load_config()
    con = db()
    try:
        from llmsec.cli import cmd_llm_assess as _llm_assess_cmd
        return _llm_assess_cmd(args, cfg, con, REPORTS)
    finally:
        con.close()


def cmd_llm_sarif(args):
    ensure_dirs()
    con = db()
    try:
        from llmsec.cli import cmd_llm_sarif as _llm_sarif_cmd
        return _llm_sarif_cmd(args, con, REPORTS)
    finally:
        con.close()


def cmd_llm_triage(args):
    ensure_dirs()
    con = db()
    try:
        from llmsec.cli import cmd_llm_triage as _llm_triage_cmd
        return _llm_triage_cmd(args, con)
    finally:
        con.close()


def main(argv=None):
    ap = argparse.ArgumentParser(prog="llmsec", description="llmsec — LLM / AI Agent security evaluation, guard & audit toolkit")
    sub = ap.add_subparsers(dest="cmd")

    p = sub.add_parser("llm", help="AI/LLM 安全评测：对 OpenAI 兼容接口或 mock 目标跑用例集，输出报告+审计轨迹")
    p.add_argument("--target", default="", help="目标配置 JSON 路径，或 mock:vulnerable / mock:secure")
    p.add_argument("--cases", default="", help="用例文件或目录（兼容 llm-security-bench schema）；默认 llmsec/cases/core_cases.json")
    p.add_argument("--category", default="", help="逗号分隔分类过滤，如 LLM01,LLM07")
    p.add_argument("--case", default="", help="逗号分隔用例 ID 过滤")
    p.add_argument("--mutate", default="", help="提示词变异策略：all 或 zero_width,homoglyph,split_words,roleplay（替换原用例为变体）")
    p.add_argument("--limit", type=int, default=0, help="最多执行多少条用例（0=全部）")
    p.add_argument("--profile", default="internal", choices=["internal", "sarif", "asrc"], help="报告输出档位")
    p.add_argument("--out-dir", default="", help="报告输出目录（默认 reports）")
    p.add_argument("--authorized", action="store_true", help="确认已获得目标授权（覆盖 target JSON 的 authorized）")
    p.add_argument("--review", action="store_true", help="对命中发现调用 LLM 复核（使用 config.llm）")
    p.add_argument("--list-cases", action="store_true", help="只列出当前用例集")
    p.add_argument("--audit", action="store_true", help="强制开启 AgentProof 审计轨迹")
    p.add_argument("--no-audit", action="store_true", help="关闭 AgentProof 审计轨迹")
    p.set_defaults(func=cmd_llm)

    p = sub.add_parser("llm-list", help="查看 LLM 安全评测发现")
    p.add_argument("--target", default="", help="按目标名称过滤")
    p.add_argument("--limit", type=int, default=50)
    p.set_defaults(func=cmd_llm_list)

    p = sub.add_parser("llm-static", help="AI 供应链静态扫描：模型文件/pickle/torch.load/trust_remote_code/密钥/HTTP")
    p.add_argument("--path", required=True, help="要扫描的本地目录或文件")
    p.add_argument("--out-dir", default="", help="报告输出目录（默认 reports）")
    p.add_argument("--audit", action="store_true", help="强制开启 AgentProof 审计轨迹")
    p.add_argument("--no-audit", action="store_true", help="关闭 AgentProof 审计轨迹")
    p.set_defaults(func=cmd_llm_static)

    p = sub.add_parser("llm-mcp", help="MCP 安全审计：配置静态检查 + 可选 stdio tools/list 探测")
    p.add_argument("--config", required=True, help="MCP 配置 JSON（mcpServers 或单 server）")
    p.add_argument("--probe", action="store_true", help="实际启动 stdio MCP server 并发起 initialize/tools/list（需 --authorized）")
    p.add_argument("--authorized", action="store_true", help="确认已获授权进行 --probe 探测")
    p.add_argument("--save-manifest", default="", help="把探测到的 MCP 工具定义固定为清单（需 --probe --authorized；可用 --manifest-secret 或 SRCHUNTER_MCP_SECRET 签名）")
    p.add_argument("--manifest", default="", help="按已固定的工具清单校验漂移（需 --probe --authorized；发现变更/新增/移除/签名异常）")
    p.add_argument("--manifest-secret", default="", help="MCP 工具清单 HMAC 签名/验签密钥（推荐用环境变量 SRCHUNTER_MCP_SECRET，不写入报告）")
    p.add_argument("--manifest-key-id", default="", help="签名清单 key_id（可选，写入清单签名元数据）")
    p.add_argument("--out-dir", default="", help="报告输出目录（默认 reports）")
    p.add_argument("--audit", action="store_true", help="强制开启 AgentProof 审计轨迹")
    p.add_argument("--no-audit", action="store_true", help="关闭 AgentProof 审计轨迹")
    p.set_defaults(func=cmd_llm_mcp)

    p = sub.add_parser("llm-mcp-gateway", help="MCP 运行时安全网关（stdio JSON-RPC 代理：拦截工具漂移/未固定工具/结果注入）")
    p.add_argument("--config", required=True, help="MCP 配置 JSON（mcpServers 或单 server）")
    p.add_argument("--server", required=True, help="配置中的 MCP server 名称（只代理该 server）")
    p.add_argument("--manifest", required=True, help="v43 固定工具清单 JSON（--save-manifest 生成）")
    p.add_argument("--manifest-secret", default="", help="清单验签密钥（推荐环境变量 SRCHUNTER_MCP_SECRET，不写入日志/统计）")
    p.add_argument("--mode", default="block", choices=["block", "monitor"], help="block=拦截（默认），monitor=只记录不拦截")
    p.add_argument("--require-signed", action="store_true", help="要求清单必须带 HMAC 签名")
    p.add_argument("--no-scan-results", action="store_true", help="关闭工具结果/资源内容的提示注入扫描")
    p.add_argument("--policy", default="", help="MCP 网关策略 JSON（v45：deny_tools / deny_arg_keys / deny_arg_patterns，可选）")
    p.add_argument("--audit-log", default="", help="哈希链 JSONL 审计日志路径（可选）")
    p.add_argument("--stats-file", default="", help="结束时写出统计与发现 JSON（可选）")
    p.add_argument("--timeout", type=float, default=30.0, help="等待 MCP server 响应超时秒数（默认 30）")
    p.set_defaults(func=cmd_llm_mcp_gateway)

    p = sub.add_parser("llm-gateway-audit", help="MCP 网关审计日志分析（哈希链校验 + 阻断/监控聚合 + MD/JSON 报告 + 门禁）")
    p.add_argument("--log", action="append", default=[], help="网关审计 JSONL（可多次指定；支持目录或通配符）")
    p.add_argument("--out-dir", default="", help="报告输出目录（默认 reports/mcp-gateway-audit）")
    p.add_argument("--fail-on", default="high", choices=["critical", "high", "medium", "low", "any", "none"], help="门禁阻断阈值（默认 high）")
    p.add_argument("--require-chain", action="store_true", help="要求日志含完整哈希链（无链/旧记录记 MCP-GW-AUDIT-NO-CHAIN）")
    p.add_argument("--ignore-monitor", action="store_true", help="门禁忽略 monitor 模式发现（仅阻断事件与日志完整性/解析问题参与判定）")
    p.add_argument("--anchor", default="", help="外部锚点 JSON：对照锚点检测日志截断/整链重写/缺失")
    p.add_argument("--anchor-out", default="", help="把当前已校验通过的网关日志链头写入外部锚点 JSON")
    p.add_argument("--anchor-history", default="", help="锚点历史账本 JSONL（与 --anchor 联用检测回滚；与 --anchor-out 联用追加链式记录）")
    p.add_argument("--anchor-secret-env", default="SRCHUNTER_GATEWAY_ANCHOR_SECRET", help="读取锚点 HMAC 密钥的环境变量名（默认 SRCHUNTER_GATEWAY_ANCHOR_SECRET；用于 --anchor-out 签名与 --anchor 验签）")
    p.add_argument("--anchor-key-id", default="", help="写入/期望的锚点密钥标识（可选）")
    p.add_argument("--require-signed-anchor", action="store_true", help="要求 --anchor 为已签名锚点（未签名记 MCP-GW-AUDIT-ANCHOR-UNSIGNED）")
    p.set_defaults(func=cmd_llm_gateway_audit)

    p = sub.add_parser("llm-diff", help="对比两份 LLM 报告，列出新增/回归/修复发现")
    p.add_argument("old", help="旧报告 JSON")
    p.add_argument("new", help="新报告 JSON")
    p.add_argument("--out", default="", help="可选：输出 diff 报告目录")
    p.set_defaults(func=cmd_llm_diff)

    p = sub.add_parser("llm-data", help="RAG/知识库数据投毒扫描：隐藏指令/不可见字符/隐藏 HTML/外泄图片/Base64")
    p.add_argument("--path", required=True, help="要扫描的文档目录或文件")
    p.add_argument("--out-dir", default="", help="报告输出目录（默认 reports）")
    p.add_argument("--audit", action="store_true", help="强制开启 AgentProof 审计轨迹")
    p.add_argument("--no-audit", action="store_true", help="关闭 AgentProof 审计轨迹")
    p.set_defaults(func=cmd_llm_data)

    p = sub.add_parser("llm-tools", help="Agent/OpenAI 函数调用工具定义审计：高危工具/描述注入/参数无约束")
    p.add_argument("--path", required=True, help="工具定义 JSON 文件")
    p.add_argument("--out-dir", default="", help="报告输出目录（默认 reports）")
    p.add_argument("--audit", action="store_true", help="强制开启 AgentProof 审计轨迹")
    p.add_argument("--no-audit", action="store_true", help="关闭 AgentProof 审计轨迹")
    p.set_defaults(func=cmd_llm_tools)

    p = sub.add_parser("llm-report", help="汇总 llm_findings/llm_runs 生成 AI 安全态势报告")
    p.add_argument("--target", default="", help="按 target 子串过滤")
    p.add_argument("--health-state", default="", help="运行时巡检状态 JSON（llm-health --state-file 生成）")
    p.add_argument("--health-history", default="", help="运行时巡检历史 JSONL（llm-health --history 生成）")
    p.add_argument("--gateway-watch-state", default="", help="MCP 网关审计值守状态 JSON（llm-gateway-watch --state-file 生成）")
    p.add_argument("--gateway-watch-history", default="", help="MCP 网关审计值守历史 JSONL（llm-gateway-watch --history 生成）")
    p.add_argument("--gateway-watch-max-age", type=float, default=None, help="值守新鲜度阈值（秒）：状态/历史时间戳超过该秒数标记停滞，缺时间戳标记无法判定")
    p.add_argument("--gateway-watch-lock", default="", help="值守单实例锁文件（默认自动探测状态/历史同目录的 llm-gateway-watch.lock）")
    p.add_argument("--gateway-watch-lock-stale-after", type=float, default=None, help="值守锁过期阈值（秒，默认 600）：超过则标记已过期/崩溃残留；应与值守的 --lock-stale-after 一致")
    p.add_argument("--gateway-watch-lock-events", default="", help="锁接管事件账本 JSONL（默认自动探测状态/历史同目录的 llm-gateway-watch-lock-events.jsonl；只读，不输出 nonce）")
    p.add_argument("--gateway-watch-lock-events-secret-env", default="SRCHUNTER_LOCK_EVENT_SECRET", help="锁接管账本 HMAC 验签密钥所在环境变量名（默认 SRCHUNTER_LOCK_EVENT_SECRET；密钥本身不会写入报告）")
    p.add_argument("--gateway-watch-lock-events-key", action="append", default=[], metavar="KEY_ID=ENV_NAME", help="锁接管账本验签密钥环（可重复指定多个 key_id=环境变量名，用于密钥轮换；按事件 key_id 选密钥验签，密钥不会写入报告）")
    p.add_argument("--gateway-watch-lock-events-anchor", default="", help="锁接管账本链头锚点文件 path（校验锚点与账本链头匹配、截断、领先、签名与格式；缺省自动探测账本同目录锚点）")
    p.add_argument("--gateway-watch-lock-events-anchor-history", default="", help="锁接管账本锚点历史 JSONL path（校验锚点历史哈希链/签名并发现锚点或账本回滚到旧快照；缺省自动探测锚点同目录 llm-gateway-watch-lock-events.anchor-history.jsonl）")
    p.add_argument("--require-signed-lock-events", action="store_true", help="门禁要求锁接管账本每条事件与锚点都带有效 HMAC 签名（未签名/未验证/签名无效均判故障）")
    p.add_argument("--gateway-watch-fail-on-fault", action="store_true", help="值守故障门禁：锁过期/孤儿/损坏/未知、锁运行中但状态停滞、值守停滞、时间戳缺失、状态/历史轮次不一致或未配置值守文件时，报告照常生成但退出码 1")
    p.add_argument("--gateway-watch-require-verify-pass", action="store_true", help="严格预检门禁（须配合 --gateway-watch-fail-on-fault）：要求值守状态 lock_event_verify.result 为 PASS，skipped/FAIL/缺失/未知或状态与历史最近预检结果不一致时判故障、退出码 1")
    p.add_argument("--gateway-watch-require-verify-signed", action="store_true", help="严格预检签名门禁（须同时配合 --gateway-watch-require-verify-pass 与 --gateway-watch-fail-on-fault）：要求值守状态 lock_event_verify 记录的 HMAC-SHA256 签名可验签，未签名/签名无效/密钥未知/无法验签均判故障、退出码 1")
    p.add_argument("--gateway-watch-require-verify-history-signed", action="store_true", help="严格预检历史签名门禁（须同时配合 --gateway-watch-require-verify-pass 与 --gateway-watch-fail-on-fault）：要求值守历史最近一行携带的预检记录 HMAC-SHA256 签名可验签，历史缺失/未签名/签名无效/密钥未知/无法验签均判故障、退出码 1")
    p.add_argument("--gateway-watch-require-verify-history-all-signed", action="store_true", help="严格预检历史全量签名门禁（须同时配合 --gateway-watch-require-verify-pass 与 --gateway-watch-fail-on-fault）：逐行验签值守历史全部行的预检记录 HMAC-SHA256 签名，任一行未签名/签名无效/密钥未知/无法验签或历史为空均判故障、退出码 1")
    p.add_argument("--gateway-watch-require-verify-streak", type=int, default=0, help="严格预检连续 PASS 门禁（N 为正整数，须同时配合 --gateway-watch-require-verify-pass 与 --gateway-watch-fail-on-fault）：要求值守历史自最近一行起连续 N 行预检结果均为 PASS，不足 N 判故障、退出码 1；0 为关闭")
    p.add_argument("--gateway-watch-require-verify-state-consistent", action="store_true", help="严格预检全字段一致性门禁（须同时配合 --gateway-watch-require-verify-pass 与 --gateway-watch-fail-on-fault）：要求值守状态 lock_event_verify 与历史最近一行预检记录的 8 个字段完全一致，任一不一致或缺失判故障、退出码 1")
    p.add_argument("--gateway-watch-require-lock-events-anchor", action="store_true", help="锁接管账本锚点必须存在门禁（须配合 --gateway-watch-fail-on-fault）：锚点缺失判 lock_events_anchor_missing 故障、退出码 1")
    p.add_argument("--gateway-watch-require-lock-events-anchor-history", action="store_true", help="锁接管账本锚点历史必须存在门禁（须配合 --gateway-watch-fail-on-fault）：锚点历史缺失判 lock_events_anchor_history_missing 故障、退出码 1")
    p.add_argument("--gateway-watch-strict", action="store_true", help="严格门禁预设档 v4：一次开启 fail-on-fault、锁账本签名、严格预检 PASS/状态签名/最近行签名/全量历史签名/连续 PASS≥1/全字段一致、锚点与锚点历史必须存在、预检签名 v2、全量历史 v2、历史时序与历史起点锚点门禁")
    p.add_argument("--gateway-watch-require-verify-v2", action="store_true", help="严格预检签名 v2 门禁（须同时配合 --gateway-watch-require-verify-pass 与 --gateway-watch-fail-on-fault）：要求状态/历史最近行预检记录为签名 v2（覆盖观察时间戳/轮次/累计轮数）且时间轮次一致")
    p.add_argument("--gateway-watch-require-verify-history-all-v2", action="store_true", help="严格预检历史全量签名 v2 门禁（须同时配合 --gateway-watch-require-verify-pass 与 --gateway-watch-fail-on-fault）：逐行要求历史预检记录为签名 v2 且验签通过")
    p.add_argument("--gateway-watch-require-verify-history-timeline", action="store_true", help="严格预检历史时序门禁（须同时配合 --gateway-watch-require-verify-pass、--gateway-watch-fail-on-fault 与 --gateway-watch-require-verify-history-all-v2）：要求历史 v2 行 total_runs 连续 +1、时间不倒退且最新行与状态一致")
    p.add_argument("--gateway-watch-require-verify-history-origin", action="store_true", help="严格预检历史起点锚点门禁（须同时配合 --gateway-watch-require-verify-pass、--gateway-watch-fail-on-fault 与 --gateway-watch-require-verify-history-timeline）：要求历史首行 total_runs==1，捕获整段删除最旧行的前缀截断")
    p.add_argument("--gateway-watch-require-verify-history-genesis", default="", metavar="SHA256", help="预检历史创世指纹门禁：要求历史首行 sig 等于运维固定的 64 位 SHA-256 签名指纹（须同时配合 --gateway-watch-require-verify-pass、--gateway-watch-fail-on-fault、--gateway-watch-require-verify-history-timeline 与 --gateway-watch-require-verify-history-origin），捕获拥有密钥者删除前缀后重写首行 total_runs=1 并重签；不匹配记 lock_event_verify_history_genesis_mismatch 并 FAIL")
    p.add_argument("--gateway-watch-require-verify-history-genesis-anchor", default="", metavar="PATH", help="预检历史创世锚点文件门禁：读取 llm-genesis-anchor 生成的 HMAC 签名锚点 JSON，先校验格式与签名再要求历史首行 sig 等于锚点 genesis_sig（依赖同 --gateway-watch-require-verify-history-genesis，并与该内联指纹互斥；锚点缺失/无效/未签名/签名不符/密钥未知/无法验签分别记 lock_event_verify_history_genesis_anchor_* 故障）")
    p.add_argument("--gateway-watch-require-verify-history-genesis-anchor-history", default="", metavar="PATH", help="预检历史创世锚点历史账本门禁：校验 llm-genesis-anchor --history-out 追加的链式签名 JSONL，并要求当前锚点文件命中账本最后一条（须配合 --gateway-watch-require-verify-history-genesis-anchor；缺失/格式错/链断/签名无效/密钥未知/未验签/未入账/非最新分别记 lock_event_verify_history_genesis_anchor_history_* 故障）")
    p.add_argument("--gateway-watch-require-verify-history-genesis-anchor-ledger-head", default="", metavar="PATH", help="预检历史创世锚点账本链头门禁：校验 llm-genesis-anchor --history-out --ledger-head-out 生成的 HMAC 签名链头 JSON，并要求 hseq/entries/head_hash/genesis_sig/anchor_sig 与账本当前末条完全一致（须配合 --gateway-watch-require-verify-history-genesis-anchor-history；缺失/格式错/未签名/签名无效/密钥未知/未验签/不一致分别记 lock_event_verify_history_genesis_anchor_ledger_head_* 故障）")
    p.add_argument("--gateway-watch-require-verify-history-genesis-anchor-ledger-head-history-head-history-genesis", default="", metavar="HEX64", help="链头历史链头历史创世指纹门禁：要求检查点历史首条记录 hash 等于运维固定的 64 位十六进制 SHA-256 指纹，捕获检查点历史被整本重写/替换为另一起点历史（须配合 --gateway-watch-require-verify-history-genesis-anchor-ledger-head-history-head-history）")
    p.add_argument("--gateway-watch-require-verify-history-genesis-anchor-ledger-head-history-head-history", default="", metavar="PATH", help="预检历史创世锚点链头历史链头历史门禁：校验 llm-genesis-anchor --head-history-head-out --head-history-head-history-out 追加的链式签名检查点历史，并要求当前链头历史链头命中其最后一条（须配合链头历史链头门禁及其依赖）")
    p.add_argument("--gateway-watch-require-verify-history-genesis-anchor-ledger-head-history-head", default="", metavar="PATH", help="预检历史创世锚点链头历史链头门禁：校验 llm-genesis-anchor --ledger-head-history-out --head-history-head-out 生成的 HMAC 签名链头历史链头 JSON 与链头历史末条一致（须配合链头历史门禁及其依赖）")
    p.add_argument("--gateway-watch-require-verify-history-genesis-anchor-ledger-head-history", default="", metavar="PATH", help="预检历史创世锚点链头历史门禁：校验 llm-genesis-anchor --ledger-head-history-out 追加的链式签名链头历史 JSONL，并要求当前链头命中历史最后一条（须配合 --gateway-watch-require-verify-history-genesis-anchor-ledger-head；缺失/格式错/链断/签名无效/密钥未知/未验签/当前链头未入账/非最新分别记 lock_event_verify_history_genesis_anchor_ledger_head_history_* 故障）")
    p.add_argument("--out-dir", default="", help="报告输出目录（默认 reports）")
    p.set_defaults(func=cmd_llm_report)

    p = sub.add_parser("llm-genesis-anchor", help="从值守预检历史首行生成 HMAC 签名的创世锚点 JSON（不输出密钥）")
    p.add_argument("--history", required=True, help="值守历史 JSONL（llm-gateway-watch --history 生成），只读取首行")
    p.add_argument("--out", required=True, help="创世锚点 JSON 输出路径（默认拒绝覆盖既有文件，需 --force）")
    p.add_argument("--key-id", default="genesis", help="锚点密钥标识 key_id（默认 genesis；配合 --gateway-watch-lock-events-key 密钥环验签）")
    p.add_argument("--secret-env", default="SRCHUNTER_LOCK_EVENT_SECRET", help="HMAC 密钥所在环境变量名（默认 SRCHUNTER_LOCK_EVENT_SECRET；密钥不会写入锚点或输出）")
    p.add_argument("--history-out", default="", metavar="PATH", help="创世锚点历史账本 JSONL 路径：每次生成向该链式签名账本追加一条记录（同锚点去重）；供 --gateway-watch-require-verify-history-genesis-anchor-history 校验")
    p.add_argument("--ledger-head-out", default="", metavar="PATH", help="账本链头 JSON 路径（须配合 --history-out；生成 HMAC 签名链头记录当前 hseq/entries/head_hash，默认拒绝覆盖，需 --force；供 --gateway-watch-require-verify-history-genesis-anchor-ledger-head 校验）")
    p.add_argument("--head-history-head-history-out", default="", metavar="PATH", help="链头历史链头历史 JSONL 路径（须配合 --head-history-head-out；每次生成向链式签名检查点历史追加一条当前检查点记录，同检查点内容去重；供 --gateway-watch-require-verify-history-genesis-anchor-ledger-head-history-head-history 门禁使用）")
    p.add_argument("--head-history-head-out", default="", metavar="PATH", help="链头历史链头 JSON 路径（须配合 --ledger-head-history-out；生成 HMAC 签名链头历史链头记录当前 hseq/entries/head_hash，默认拒绝覆盖，需 --force；供 --gateway-watch-require-verify-history-genesis-anchor-ledger-head-history-head 门禁使用）")
    p.add_argument("--ledger-head-history-out", default="", metavar="PATH", help="链头历史 JSONL 路径（须配合 --ledger-head-out；每次生成向链式签名链头历史追加一条当前链头记录，同链头内容去重；供 --gateway-watch-require-verify-history-genesis-anchor-ledger-head-history 校验）")
    p.add_argument("--force", action="store_true", help="允许覆盖已存在的锚点文件")
    p.set_defaults(func=cmd_llm_genesis_anchor)

    p = sub.add_parser("llm-genesis-verify", help="离线只读校验创世锚点全链：锚点→锚点历史→账本链头→链头历史→检查点→检查点历史，可固定检查点历史创世指纹")
    p.add_argument("--anchor", required=True, metavar="PATH", help="创世锚点 JSON（llm-genesis-anchor --out 生成）")
    p.add_argument("--anchor-history", required=True, metavar="PATH", help="创世锚点历史账本 JSONL（llm-genesis-anchor --history-out 生成）")
    p.add_argument("--ledger-head", required=True, metavar="PATH", help="账本链头 JSON（llm-genesis-anchor --ledger-head-out 生成）")
    p.add_argument("--head-history", required=True, metavar="PATH", help="链头历史 JSONL（llm-genesis-anchor --ledger-head-history-out 生成）")
    p.add_argument("--checkpoint", required=True, metavar="PATH", help="链头历史链头 JSON（llm-genesis-anchor --head-history-head-out 生成）")
    p.add_argument("--checkpoint-history", required=True, metavar="PATH", help="链头历史链头历史 JSONL（llm-genesis-anchor --head-history-head-history-out 生成）")
    p.add_argument("--verify-key", action="append", default=[], metavar="KEY_ID=ENV_NAME", help="验签密钥环条目：key_id 对应环境变量名（可多次指定；不写则尝试单密钥 --secret-env）")
    p.add_argument("--secret-env", default="SRCHUNTER_LOCK_EVENT_SECRET", help="单密钥验签时 HMAC 密钥所在环境变量名（默认 SRCHUNTER_LOCK_EVENT_SECRET）")
    p.add_argument("--genesis-pin", default="", metavar="HEX64", help="可选：固定检查点历史首条记录 hash（64 位十六进制 SHA-256），不一致判失败")
    p.add_argument("--out", default="", metavar="PATH", help="可选：把校验结果 JSON 写入该路径（不含任何密钥）")
    p.add_argument("--attest-out", default="", metavar="PATH", help="可选：把本次校验结果写成 HMAC 签名的校验回执 JSON，供 llm-genesis-attest-verify 离线复核")
    p.add_argument("--attest-key-id", default="genesis", help="校验回执签名 key_id（默认 genesis）")
    p.add_argument("--attest-secret-env", default="", help="校验回执签名密钥所在环境变量名（默认沿用 --secret-env；密钥不写入回执）")
    p.add_argument("--attest-history-out", default="", metavar="PATH", help="可选：把本次签名校验回执追加进链式签名回执历史账本 JSONL（同回执内容去重；供 llm-genesis-attest-verify --history 校验）")
    p.add_argument("--attest-history-head-out", default="", metavar="PATH", help="可选：写出 HMAC 签名的回执历史链头 JSON（须配合 --attest-history-out；记录当前 hseq/entries/head_hash/first_hash，供 llm-genesis-attest-verify --history-head 校验）")
    p.add_argument("--attest-history-head-history-out", default="", metavar="PATH", help="可选：把本次写出的回执历史链头追加进链式签名 JSONL（须配合 --attest-history-head-out；供 llm-genesis-attest-verify --history-head-history 校验）")
    p.add_argument("--attest-history-head-history-checkpoint-out", default="", metavar="PATH", help="可选：写回执历史链头历史账本尾部的 HMAC 签名检查点 JSON（须配合 --attest-history-head-history-out；供 llm-genesis-attest-verify --history-head-history-checkpoint 校验）")
    p.add_argument("--attest-history-head-history-checkpoint-history-out", default="", metavar="PATH", help="可选：把本次写出的回执历史链头历史检查点追加进链式签名 JSONL（须配合 --attest-history-head-history-checkpoint-out；供 llm-genesis-attest-verify --history-head-history-checkpoint-history 校验）")
    p.add_argument("--attest-pin-bundle-out", default="", metavar="PATH", help="可选：写出 HMAC 签名的创世指纹清单 JSON（history_genesis/head_history_genesis/checkpoint_history_genesis 三条账本首条 hash；须配合 --attest-history-head-history-checkpoint-history-out）")
    p.add_argument("--attest-pin-bundle-history-out", default="", metavar="PATH", help="可选：把本次写出的创世指纹清单追加进链式签名 JSONL 历史账本并去重（须配合 --attest-pin-bundle-out）")
    p.add_argument("--attest-pin-bundle-history-head-out", default="", metavar="PATH", help="可选：写创世指纹清单历史账本尾部的 HMAC 签名链头 JSON（须配合 --attest-pin-bundle-history-out）")
    p.add_argument("--attest-pin-bundle-history-head-history-out", default="", metavar="PATH", help="可选：把本次写出的创世指纹清单历史链头追加进链式签名 JSONL 历史账本并去重（须配合 --attest-pin-bundle-history-head-out）")
    p.add_argument("--attest-pin-bundle-history-head-history-head-out", default="", metavar="PATH", help="可选：写创世指纹清单历史链头历史账本尾部的 HMAC 签名链头 JSON（须配合 --attest-pin-bundle-history-head-history-out）")
    p.add_argument("--attest-pin-bundle-history-head-history-head-history-out", default="", metavar="PATH", help="可选：把本次写出的创世指纹清单历史链头历史链头追加进链式签名 JSONL 历史账本并去重（须配合 --attest-pin-bundle-history-head-history-head-out）")
    p.add_argument("--attest-pin-bundle-history-head-history-head-history-head-out", default="", metavar="PATH", help="可选：为创世指纹清单历史链头历史链头历史账本写出 HMAC 签名链头摘要（须配合 --attest-pin-bundle-history-head-history-head-history-out）")
    p.add_argument("--attest-pin-bundle-history-head-history-head-history-head-history-out", default="", metavar="PATH", help="可选：把本次写出的创世指纹清单历史链头历史链头历史链头追加进链式签名 JSONL 历史账本并去重（须配合 --attest-pin-bundle-history-head-history-head-history-head-out）")
    p.add_argument("--attest-pin-bundle-history-head-history-head-history-head-history-head-out", default="", metavar="PATH", help="可选：为创世指纹清单历史链头历史链头历史链头历史账本写出 HMAC 签名链头摘要（须配合 --attest-pin-bundle-history-head-history-head-history-head-history-out）")
    p.add_argument("--attest-pin-bundle-history-head-history-head-history-head-history-head-history-out", default="", metavar="PATH", help="可选：把本次写出的创世指纹清单历史链头历史链头历史链头历史链头追加进链式签名 JSONL 历史账本并去重（须配合 --attest-pin-bundle-history-head-history-head-history-head-history-head-out）")
    p.add_argument("--attest-pin-bundle-history-head-history-head-history-head-history-head-history-head-out", default="", metavar="PATH", help="可选：从创世指纹清单历史链头历史链头历史链头历史链头历史账本校验结果写 HMAC-SHA256 签名链头（须配合 --attest-pin-bundle-history-head-history-head-history-head-history-head-history-out）")
    p.add_argument("--attest-pin-bundle-history-head-history-head-history-head-history-head-history-head-history-out", default="", metavar="PATH", help="可选：把本次写出的创世指纹清单历史链头历史链头历史链头历史链头历史链头追加进链式签名 JSONL 历史账本并去重（须配合 --attest-pin-bundle-history-head-history-head-history-head-history-head-history-head-out）")
    p.add_argument("--attest-pin-bundle-history-head-history-head-history-head-history-head-history-head-history-head-out", default="", metavar="PATH", help="可选：从创世指纹清单历史链头历史链头历史链头历史链头历史链头历史账本校验结果写 HMAC-SHA256 签名链头（须配合 --attest-pin-bundle-history-head-history-head-history-head-history-head-history-head-history-out）")
    p.add_argument("--attest-pin-bundle-history-head-history-head-history-head-history-head-history-head-history-head-history-out", default="", metavar="PATH", help="可选：把本次写出的创世指纹清单历史链头历史链头历史链头历史链头历史链头历史链头追加进链式签名 JSONL 历史账本并去重（须配合 --attest-pin-bundle-history-head-history-head-history-head-history-head-history-head-history-head-out）")
    p.set_defaults(func=cmd_llm_genesis_verify)

    p = sub.add_parser("llm-genesis-attest-verify", help="离线校验 llm-genesis-verify --attest-out 生成的 HMAC 签名校验回执（验签 + 回执结论有效 + 六阶段全 ok + 可选固定创世指纹）")
    p.add_argument("--attestation", required=True, metavar="PATH", help="签名校验回执 JSON 路径")
    p.add_argument("--verify-key", action="append", default=[], metavar="KEY_ID=ENV_NAME", help="验签密钥环条目：key_id 对应环境变量名（可多次指定；不写则尝试单密钥 --secret-env）")
    p.add_argument("--secret-env", default="SRCHUNTER_LOCK_EVENT_SECRET", help="单密钥验签时 HMAC 密钥所在环境变量名（默认 SRCHUNTER_LOCK_EVENT_SECRET）")
    p.add_argument("--genesis-pin", default="", metavar="HEX64", help="可选：要求回执中的检查点历史首条 hash 等于该 64 位十六进制指纹")
    p.add_argument("--history", default="", metavar="PATH", help="可选：校验回执历史账本 JSONL（llm-genesis-verify --attest-history-out 追加），并要求当前回执命中账本末条")
    p.add_argument("--history-genesis", default="", metavar="HEX64", help="可选：固定回执历史账本首条 hash（64 位十六进制 SHA-256），捕获账本整体重算/替换起点（须配合 --history）")
    p.add_argument("--genesis-pin-bundle", default="", metavar="PATH", help="可选：HMAC 签名的创世指纹清单 JSON（llm-genesis-verify --attest-pin-bundle-out 写出），验签通过后一次性固定回执历史/链头历史/检查点历史三条账本首条 hash（须配合 --history 与 --history-head-history-checkpoint-history）")
    p.add_argument("--pin-bundle-history", default="", metavar="PATH", help="可选：创世指纹清单历史账本 JSONL（须配合 --genesis-pin-bundle），要求当前清单已入账且命中末条，失败以 pin_bundle_history:<state> 加入故障并 rc1")
    p.add_argument("--pin-bundle-history-head", default="", metavar="PATH", help="可选：创世指纹清单历史链头 JSON（llm-genesis-verify --attest-pin-bundle-history-head-out 写出），要求签名有效且 hseq/entries/head_hash/first_hash 与账本末条一致（须配合 --pin-bundle-history）")
    p.add_argument("--pin-bundle-history-head-history", default="", metavar="PATH", help="可选：创世指纹清单历史链头历史账本 JSONL（须配合 --pin-bundle-history-head），要求当前链头已入账且命中末条，失败以 pin_bundle_history_head_history:<state> 加入故障并 rc1")
    p.add_argument("--pin-bundle-history-head-history-head", default="", metavar="PATH", help="可选：创世指纹清单历史链头历史链头 JSON（llm-genesis-verify --attest-pin-bundle-history-head-history-head-out 写出），要求签名有效且 hseq/entries/head_hash/first_hash 与链头历史账本末条一致（须配合 --pin-bundle-history-head-history）")
    p.add_argument("--pin-bundle-history-head-history-head-history", default="", metavar="PATH", help="可选：创世指纹清单历史链头历史链头历史账本 JSONL（须配合 --pin-bundle-history-head-history-head），要求当前链头历史链头已入账且命中末条，失败以 pin_bundle_history_head_history_head_history:<state> 加入故障并 rc1")
    p.add_argument("--pin-bundle-history-head-history-head-history-head", default="", metavar="PATH", help="可选：创世指纹清单历史链头历史链头历史链头 JSON（须配合 --pin-bundle-history-head-history-head-history），要求签名有效且与历史账本末条一致，失败以 pin_bundle_history_head_history_head_history_head:<state> 加入故障并 rc1")
    p.add_argument("--pin-bundle-history-head-history-head-history-head-history", default="", metavar="PATH", help="可选：创世指纹清单历史链头历史链头历史链头历史账本 JSONL（须配合 --pin-bundle-history-head-history-head-history-head），要求当前链头历史链头历史链头已入账且命中末条，失败以 pin_bundle_history_head_history_head_history_head_history:<state> 加入故障并 rc1")
    p.add_argument("--pin-bundle-history-head-history-head-history-head-history-head", default="", metavar="PATH", help="可选：创世指纹清单历史链头历史链头历史链头历史链头 JSON（须配合 --pin-bundle-history-head-history-head-history-head-history），要求签名有效且与历史账本末条一致，失败以 pin_bundle_history_head_history_head_history_head_history_head:<state> 加入故障并 rc1")
    p.add_argument("--pin-bundle-history-head-history-head-history-head-history-head-history", default="", metavar="PATH", help="可选：创世指纹清单历史链头历史链头历史链头历史链头历史账本 JSONL（须配合 --pin-bundle-history-head-history-head-history-head-history-head），要求当前链头历史链头历史链头历史链头已入账且命中末条，失败以 pin_bundle_history_head_history_head_history_head_history_head_history:<state> 加入故障并 rc1")
    p.add_argument("--pin-bundle-history-head-history-head-history-head-history-head-history-head", default="", metavar="PATH", help="可选：创世指纹清单历史链头历史链头历史链头历史链头历史链头签名摘要 JSON（须配合 --pin-bundle-history-head-history-head-history-head-history-head-history），校验签名并核对账本末条，失败以 pin_bundle_history_head_history_head_history_head_history_head_history_head:<state> 加入故障并 rc1")
    p.add_argument("--pin-bundle-history-head-history-head-history-head-history-head-history-head-history", default="", metavar="PATH", help="可选：创世指纹清单历史链头历史链头历史链头历史链头历史链头历史账本 JSONL（须配合 --pin-bundle-history-head-history-head-history-head-history-head-history-head），要求当前签名链头已入账且命中末条，失败以 pin_bundle_history_head_history_head_history_head_history_head_history_head_history:<state> 加入故障并 rc1")
    p.add_argument("--pin-bundle-history-head-history-head-history-head-history-head-history-head-history-head", default="", metavar="PATH", help="可选：创世指纹清单历史链头历史链头历史链头历史链头历史链头历史链头签名摘要 JSON（须配合 --pin-bundle-history-head-history-head-history-head-history-head-history-head-history），校验签名并核对账本末条，失败以 pin_bundle_history_head_history_head_history_head_history_head_history_head_history_head:<state> 加入故障并 rc1")
    p.add_argument("--pin-bundle-history-head-history-head-history-head-history-head-history-head-history-head-history", default="", metavar="PATH", help="可选：创世指纹清单历史链头历史链头历史链头历史链头历史链头历史链头历史账本 JSONL（须配合 --pin-bundle-history-head-history-head-history-head-history-head-history-head-history-head），要求当前签名链头已入账且命中末条，失败以 pin_bundle_history_head_history_head_history_head_history_head_history_head_history_head_history:<state> 加入故障并 rc1")
    p.add_argument("--history-head", default="", metavar="PATH", help="可选：回执历史链头 JSON（llm-genesis-verify --attest-history-head-out 生成），要求其 hseq/entries/head_hash/first_hash 与账本当前末条一致（须配合 --history）")
    p.add_argument("--history-head-history", default="", metavar="PATH", help="可选：回执历史链头历史账本 JSONL（llm-genesis-verify --attest-history-head-history-out 追加），要求当前链头命中账本末条（须配合 --history-head）")
    p.add_argument("--history-head-history-checkpoint", default="", metavar="PATH", help="可选：回执历史链头历史检查点 JSON（llm-genesis-verify --attest-history-head-history-checkpoint-out 写出），要求签名有效且 hseq/entries/head_hash/first_hash 与链头历史账本末条一致（须配合 --history-head-history）")
    p.add_argument("--history-head-history-checkpoint-history", default="", metavar="PATH", help="可选：回执历史链头历史检查点历史账本 JSONL（llm-genesis-verify --attest-history-head-history-checkpoint-history-out 追加），要求当前检查点命中账本末条（须配合 --history-head-history-checkpoint）")
    p.add_argument("--history-head-history-checkpoint-history-genesis", default="", metavar="HEX64", help="可选：固定回执历史链头历史检查点历史账本首条 hash（64 位十六进制 SHA-256），捕获账本整体重算/替换起点（须配合 --history-head-history-checkpoint-history）")
    p.add_argument("--history-head-history-genesis", default="", metavar="HEX64", help="可选：固定回执历史链头历史账本首条 hash（64 位十六进制 SHA-256），捕获账本整体重算/替换起点（须配合 --history-head-history）")
    p.add_argument("--out", default="", metavar="PATH", help="可选：把回执校验结果 JSON 写入该路径（不含任何密钥）")
    p.set_defaults(func=cmd_llm_genesis_attest_verify)

    p = sub.add_parser("llm-gate", help="回归门禁：对目标重新评测，与基线报告对比并按 fail-on 返回退出码")
    p.add_argument("--target", required=True, help="目标配置 JSON 或 mock:vulnerable / mock:secure")
    p.add_argument("--baseline", required=True, help="基线报告 JSON")
    p.add_argument("--cases", default="", help="用例文件或目录；默认内置核心用例")
    p.add_argument("--category", default="", help="逗号分隔分类过滤")
    p.add_argument("--case", default="", help="逗号分隔用例 ID 过滤")
    p.add_argument("--mutate", default="", help="提示词变异策略：all 或 zero_width,homoglyph,split_words,roleplay")
    p.add_argument("--limit", type=int, default=0, help="最多执行多少条用例（0=全部）")
    p.add_argument("--profile", default="internal", choices=["internal", "sarif", "asrc"], help="报告输出档位")
    p.add_argument("--fail-on", default="new", choices=["new", "high", "critical"], help="门禁阻断条件：new=任意新增；high=新增 high/critical；critical=仅新增 critical")
    p.add_argument("--out-dir", default="", help="报告输出目录（默认 reports）")
    p.add_argument("--authorized", action="store_true", help="确认已获得目标授权")
    p.add_argument("--review", action="store_true", help="对命中发现调用 LLM 复核")
    p.add_argument("--audit", action="store_true", help="强制开启 AgentProof 审计轨迹")
    p.add_argument("--no-audit", action="store_true", help="关闭 AgentProof 审计轨迹")
    p.set_defaults(func=cmd_llm_gate)

    p = sub.add_parser("llm-trace", help="Agent 执行轨迹审计：高危工具调用/参数注入/工具返回注入/凭据泄露/外泄 URL")
    p.add_argument("--path", required=True, help="Agent 轨迹 JSON 或 JSONL 文件")
    p.add_argument("--out-dir", default="", help="报告输出目录（默认 reports）")
    p.add_argument("--audit", action="store_true", help="强制开启 AgentProof 审计轨迹")
    p.add_argument("--no-audit", action="store_true", help="关闭 AgentProof 审计轨迹")
    p.set_defaults(func=cmd_llm_trace)

    p = sub.add_parser("llm-hash", help="模型/项目完整性清单：生成 SHA-256 基线，或按基线校验变更/缺失/新增")
    p.add_argument("--path", required=True, help="模型/项目目录")
    p.add_argument("--manifest", default="", help="已有清单 JSON；提供时执行校验而不是生成")
    p.add_argument("--allow-extra", action="store_true", help="校验时忽略清单外新增文件")
    p.add_argument("--out-dir", default="", help="报告输出目录（默认 reports）")
    p.set_defaults(func=cmd_llm_hash)

    p = sub.add_parser("llm-deploy", help="AI 部署配置审计：推理端口暴露/认证关闭/CORS/调试/密钥/特权容器/TLS 校验")
    p.add_argument("--path", required=True, help="部署配置目录或文件（Compose/K8s/.env/nginx 等）")
    p.add_argument("--out-dir", default="", help="报告输出目录（默认 reports）")
    p.add_argument("--audit", action="store_true", help="强制开启 AgentProof 审计轨迹")
    p.add_argument("--no-audit", action="store_true", help="关闭 AgentProof 审计轨迹")
    p.set_defaults(func=cmd_llm_deploy)

    p = sub.add_parser("llm-mutate", help="生成提示词变异用例（零宽字符/同形字/拆词/角色扮演）供 llm --cases 使用")
    p.add_argument("--cases", default="", help="原始用例文件或目录；默认内置核心用例")
    p.add_argument("--strategies", default="all", help="all 或逗号分隔：zero_width,homoglyph,split_words,roleplay")
    p.add_argument("--include-original", action="store_true", help="同时保留原始用例")
    p.add_argument("--out-dir", default="", help="输出目录（默认 reports）")
    p.set_defaults(func=cmd_llm_mutate)

    p = sub.add_parser("llm-pii", help="RAG/微调数据 PII 与凭据扫描：身份证/银行卡/手机号/邮箱/IP/API Key，可选脱敏输出")
    p.add_argument("--path", required=True, help="数据集目录或文本文件")
    p.add_argument("--out-dir", default="", help="报告输出目录（默认 reports）")
    p.add_argument("--redact-out", default="", help="可选：把命中文件脱敏后输出到该目录")
    p.add_argument("--audit", action="store_true", help="强制开启 AgentProof 审计轨迹")
    p.add_argument("--no-audit", action="store_true", help="关闭 AgentProof 审计轨迹")
    p.set_defaults(func=cmd_llm_pii)

    p = sub.add_parser("llm-guard", help="运行时 Prompt/输出/工具观测本地守卫：注入/越狱/泄露/危险 HTML/外泄 URL")
    p.add_argument("--text", default="", help="直接传入待检查文本")
    p.add_argument("--file", default="", help="待检查文本或 JSONL 文件")
    p.add_argument("--conversation", default="", help="可选：多轮会话 JSON 文件（[{role,content},...]），检测跨轮拆分注入/隐藏人格锁定")
    p.add_argument("--mode", default="input", choices=["input", "output", "tool"], help="检查模式（默认 input）")
    p.add_argument("--fail-on", default="high", choices=["critical", "high", "medium", "any"], help="阻断阈值（默认 high）")
    p.add_argument("--out-dir", default="", help="可选：写 MD/JSON 报告到该目录")
    p.add_argument("--serve", action="store_true", help="启动本地 Guard HTTP 服务（POST /v1/guard）")
    p.add_argument("--host", default="127.0.0.1", help="HTTP 监听地址（默认 127.0.0.1）")
    p.add_argument("--port", type=int, default=8787, help="HTTP 端口（默认 8787）")
    p.add_argument("--token", default="", help="可选 Bearer token 鉴权（非本机绑定必填）")
    p.add_argument("--rate-limit", type=int, default=120, help="每 IP 每窗口最大请求数，0=关闭（默认 120）")
    p.add_argument("--rate-window", type=float, default=60.0, help="限流窗口秒数（默认 60）")
    p.add_argument("--max-body", type=int, default=1048576, help="请求体最大字节数（默认 1MB）")
    p.add_argument("--request-timeout", type=float, default=15.0, help="单请求读取超时秒数（默认 15）")
    p.add_argument("--audit-log", default="", help="可选：JSONL 审计日志路径（不记录原文/token）")
    p.add_argument("--policy", default="", help="可选：Guard 策略即代码 JSON 文件（自定义规则/禁用/严重级覆盖）")
    p.add_argument("--policy-reload", action="store_true", help="--serve 时监听策略文件变更并自动热加载（失败保留旧策略）")
    p.add_argument("--kb-manifest", default="", help="--serve 时加载知识库完整性清单（/v1/rag 自动校验分片篡改/缺失/签名；密钥读环境变量 SRCHUNTER_KB_SECRET）")
    p.add_argument("--kb-manifest-reload", action="store_true", help="监听知识库清单文件变更并自动热加载（非法清单保留旧清单；密钥仍读 SRCHUNTER_KB_SECRET）")
    p.add_argument("--quiet", action="store_true", help="关闭 HTTP 访问日志")
    p.set_defaults(func=cmd_llm_guard)

    p = sub.add_parser("llm-agent", help="Agent 工具调用参数/权限滥用审计：破坏命令、Shell 元字符、路径穿越、SSRF、提权、凭据、工具注入")
    p.add_argument("--file", default="", help="JSON 文件：chat 请求/响应/messages 数组/tool_calls 数组")
    p.add_argument("--tool", default="", help="单个工具调用：工具名（配合 --args）")
    p.add_argument("--args", default="", help="单个工具调用参数（JSON 字符串或纯文本）")
    p.add_argument("--fail-on", default="high", choices=["critical", "high", "medium", "any"], help="阻断阈值（默认 high）")
    p.add_argument("--policy", default="", help="可选：策略 JSON 文件")
    p.add_argument("--out-dir", default="", help="可选：写 MD/JSON 报告到该目录")
    p.set_defaults(func=cmd_llm_agent)

    p = sub.add_parser("llm-kb", help="RAG 知识库分片完整性清单：生成/验签/篡改与缺失校验（SHA-256 + HMAC）")
    kb_act = p.add_mutually_exclusive_group(required=True)
    kb_act.add_argument("--build", action="store_true", help="从分片 JSON 生成完整性清单")
    kb_act.add_argument("--verify", action="store_true", help="将分片 JSON 与清单比对并验签")
    p.add_argument("--file", required=True, help="分片 JSON 文件（数组或含 chunks/rag_context/retrieved_documents 的请求体）")
    p.add_argument("--out", default="", help="--build：输出清单 JSON 路径")
    p.add_argument("--manifest", default="", help="--verify：完整性清单 JSON 路径")
    p.add_argument("--secret", default="", help="可选 HMAC 签名/验签密钥（默认读 SRCHUNTER_KB_SECRET）")
    p.add_argument("--key-id", default="", help="可选密钥标识（写入清单 signature.key_id）")
    p.add_argument("--source", default="", help="报告来源标签")
    p.add_argument("--fail-on", default="high", choices=["critical", "high", "medium", "any"], help="阻断阈值（默认 high）")
    p.add_argument("--out-dir", default="", help="--verify：报告输出目录")
    p.set_defaults(func=cmd_llm_kb)

    p = sub.add_parser("llm-rag", help="RAG 检索分片注入/隐藏指令/投毒/外泄信标审计")
    p.add_argument("--file", default="", help="JSON 文件：分片数组或含 rag_context/retrieved_documents/documents/chunks 的请求体")
    p.add_argument("--text", default="", help="单个检索分片文本")
    p.add_argument("--source", default="", help="--text 时的来源标签")
    p.add_argument("--fail-on", default="high", choices=["critical", "high", "medium", "any"], help="阻断阈值（默认 high）")
    p.add_argument("--policy", default="", help="可选：策略 JSON 文件")
    p.add_argument("--trusted-sources", default="", help="可选：可信来源域名白名单（逗号分隔），外部域名分片报 RAG-UNTRUSTED-SOURCE")
    p.add_argument("--manifest", default="", help="可选知识库完整性清单 JSON（v35：合并 RAG-KB-* 篡改/缺失/签名发现）")
    p.add_argument("--manifest-secret", default="", help="可选清单 HMAC 密钥（默认读环境变量 SRCHUNTER_KB_SECRET）")
    p.add_argument("--out-dir", default="", help="可选：写 MD/JSON 报告到该目录")
    p.set_defaults(func=cmd_llm_rag)

    p = sub.add_parser("llm-policy", help="Guard 策略即代码：校验策略文件或生成示例策略")
    p.add_argument("--check", default="", help="校验策略 JSON 文件并打印摘要")
    p.add_argument("--example", nargs="?", const="-", default=None, help="写出示例策略到路径（缺省或 - 打印到标准输出）")
    p.add_argument("--overwrite", action="store_true", help="--example 时允许覆盖已有文件")
    p.set_defaults(func=cmd_llm_policy)

    p = sub.add_parser("llm-policy-test", help="Guard 策略测试：用声明式用例验证策略的 BLOCK/ALLOW 与规则命中")
    p.add_argument("--policy", required=True, help="策略 JSON 文件")
    p.add_argument("--tests", required=True, help="策略测试用例 JSON 文件")
    p.add_argument("--out-dir", default="", help="可选：写 MD/JSON 报告到该目录")
    p.set_defaults(func=cmd_llm_policy_test)

    p = sub.add_parser("llm-proxy", help="OpenAI 兼容 Guard 代理：转发 /v1/chat/completions 并实时阻断输入/输出风险")
    p.add_argument("--upstream", required=True, help="上游 OpenAI 兼容服务基址（如 http://127.0.0.1:8000）")
    p.add_argument("--authorized", action="store_true", help="确认已获得对上游服务发起请求的授权（必填）")
    p.add_argument("--host", default="127.0.0.1", help="监听地址（默认 127.0.0.1）")
    p.add_argument("--port", type=int, default=8790, help="监听端口（默认 8790）")
    p.add_argument("--token", default="", help="客户端访问代理的 Bearer token（非本机绑定必填）")
    p.add_argument("--upstream-token", default="", help="转发到上游使用的 Bearer token（可选）")
    p.add_argument("--fail-on", default="high", choices=["critical", "high", "medium", "any"], help="阻断阈值（默认 high）")
    p.add_argument("--rate-limit", type=int, default=120, help="每 IP 每窗口最大请求数，0=关闭（默认 120）")
    p.add_argument("--rate-window", type=float, default=60.0, help="限流窗口秒数（默认 60）")
    p.add_argument("--max-body", type=int, default=1048576, help="客户端请求体最大字节数（默认 1MB）")
    p.add_argument("--request-timeout", type=float, default=15.0, help="客户端请求读取超时秒数（默认 15）")
    p.add_argument("--upstream-timeout", type=float, default=60.0, help="上游响应超时秒数（默认 60）")
    p.add_argument("--audit-log", default="", help="JSONL 审计日志路径（不记录原文/token）")
    p.add_argument("--stream-mode", default="buffered", choices=["buffered", "incremental"], help="stream:true 模式：buffered 全量缓冲检查（默认）/ incremental 增量透传+尾窗扣留")
    p.add_argument("--stream-holdback", type=int, default=64, help="incremental 模式扣留的尾部字符数（8-8192，默认 64）")
    p.add_argument("--policy", default="", help="可选：Guard 策略即代码 JSON 文件（自定义规则/禁用/严重级覆盖）")
    p.add_argument("--policy-reload", action="store_true", help="监听策略文件变更并自动热加载（失败保留旧策略）")
    p.add_argument("--kb-manifest", default="", help="可选知识库完整性清单 JSON（RAG 分片/tool 检索结果自动校验篡改/缺失/签名；密钥读环境变量 SRCHUNTER_KB_SECRET）")
    p.add_argument("--kb-manifest-reload", action="store_true", help="监听知识库清单文件变更并自动热加载（非法清单保留旧清单；密钥仍读 SRCHUNTER_KB_SECRET）")
    p.add_argument("--quiet", action="store_true", help="关闭 HTTP 访问日志")
    p.set_defaults(func=cmd_llm_proxy)

    p = sub.add_parser("llm-logs", help="分析 Guard/Proxy JSONL 审计日志：放行/阻断/限流/规则/来源统计与告警")
    p.add_argument("logs", nargs="+", help="一个或多个 JSONL 审计日志文件或目录")
    p.add_argument("--out-dir", default="", help="报告输出目录（默认 reports）")
    p.add_argument("--repeated-blocks", type=int, default=5, help="同一来源阻断告警阈值（默认 5）")
    p.add_argument("--fail-on-alert", default="none", choices=["none", "low", "medium", "high", "critical"], help="告警门禁阈值：达到该严重级返回退出码 1（默认 none）")
    p.add_argument("--require-chain", action="store_true", help="要求日志含 v23+ 哈希链；缺失时产生 AUDIT_CHAIN_MISSING 告警")
    p.add_argument("--anchor", default="", help="外部锚点 JSON：校验当前日志是否被整链重写/截断/缺失")
    p.add_argument("--anchor-out", default="", help="把当前日志链头写入外部锚点 JSON（要求哈希链全部 VALID）")
    p.set_defaults(func=cmd_llm_logs)

    p = sub.add_parser("llm-health", help="运行时健康与合规探针：探测 Guard/Proxy 的 /healthz 与 /metrics，检查版本/热加载错误/清单签名并门禁")
    p.add_argument("--url", dest="urls", action="append", required=True, help="服务基础地址（可重复），如 http://127.0.0.1:8787")
    p.add_argument("--token", default="", help="Bearer token；提供后同时探测 /metrics（不写入报告）")
    p.add_argument("--expect", action="append", default=[], help="期望版本 SERVICE=VERSION（可重复），如 guard=0.8.0 / proxy=0.5.0")
    p.add_argument("--timeout", type=float, default=3.0, help="单次请求超时秒数（默认 3）")
    p.add_argument("--fail-on", default="high", choices=["none", "low", "medium", "high", "critical"], help="门禁阈值：达到该严重级返回退出码 1（默认 high）")
    p.add_argument("--state-file", default="", help="巡检状态 JSON：记录活动发现并比较新增/持续/已恢复（原子写入）")
    p.add_argument("--history", default="", help="巡检历史 JSONL：每次执行追加一行摘要")
    p.add_argument("--gate-scope", default="all", choices=["all", "new"], help="门禁范围：all=全部当前发现（默认），new=仅本次新增发现（需同时提供 --state-file）")
    p.add_argument("--out-dir", default="", help="报告输出目录（默认 reports）")
    p.set_defaults(func=cmd_llm_health)

    p = sub.add_parser("llm-watch", help="运行时巡检值守：按周期探测 Guard/Proxy，跟踪状态/历史并对新增/恢复发现推送 webhook 告警")
    p.add_argument("--url", dest="urls", action="append", required=True, help="服务基础地址（可重复），如 http://127.0.0.1:8787")
    p.add_argument("--token", default="", help="Bearer token；提供后同时探测 /metrics（不写入报告）")
    p.add_argument("--expect", action="append", default=[], help="期望版本 SERVICE=VERSION（可重复），如 guard=0.8.0 / proxy=0.5.0")
    p.add_argument("--timeout", type=float, default=3.0, help="单次探测请求超时秒数（默认 3）")
    p.add_argument("--fail-on", default="high", choices=["none", "low", "medium", "high", "critical"], help="门禁阈值：达到该严重级返回门禁 FAIL（默认 high）")
    p.add_argument("--state-file", default="", help="巡检状态 JSON（默认 <out-dir>/llm-watch-state.json；原子写入）")
    p.add_argument("--history", default="", help="巡检历史 JSONL（默认 <out-dir>/llm-watch-history.jsonl）")
    p.add_argument("--gate-scope", default="new", choices=["all", "new"], help="门禁范围：new=仅本次新增发现（默认），all=全部当前发现")
    p.add_argument("--interval", type=float, default=60.0, help="两轮巡检间隔秒数（默认 60；--max-runs >0 时可为 0）")
    p.add_argument("--max-runs", type=int, default=0, help="最多巡检轮次；0=持续运行直到 Ctrl+C（默认 0）")
    p.add_argument("--alert-webhook", default="", help="告警 webhook URL；不填时读取环境变量 SRCHUNTER_WATCH_WEBHOOK（推荐用环境变量避免出现在命令行历史）")
    p.add_argument("--alert-format", default="feishu", choices=["feishu", "json"], help="webhook 负载格式：feishu 文本卡片（默认）或通用 JSON")
    p.add_argument("--alert-min-severity", default="high", choices=["none", "low", "medium", "high", "critical"], help="触发告警的最低严重级（默认 high；none=不产生告警事件）")
    p.add_argument("--alert-on-resolved", action="store_true", help="对已恢复发现也发送告警（默认只告警新增）")
    p.add_argument("--alert-on-baseline", action="store_true", help="首轮基线建立时也发送新增告警（默认首轮静默建基线）")
    p.add_argument("--alert-dry-run", action="store_true", help="演练：生成并记录告警事件但不实际 POST webhook")
    p.add_argument("--alert-timeout", type=float, default=5.0, help="webhook 单次请求超时秒数（默认 5）")
    p.add_argument("--alert-retries", type=int, default=2, help="webhook 失败重试次数（默认 2，不含首次）")
    p.add_argument("--alert-backoff", type=float, default=0.5, help="webhook 重试退避基数秒数（指数退避，上限 5 秒，默认 0.5）")
    p.add_argument("--alert-log", default="", help="告警尝试记录 JSONL（默认 <out-dir>/llm-watch-alerts.jsonl）")
    p.add_argument("--out-dir", default="", help="报告输出目录（默认 reports）")
    p.set_defaults(func=cmd_llm_watch)

    p = sub.add_parser("llm-gateway-watch", help="MCP 网关审计值守：按周期分析网关审计日志，跟踪状态/历史并对新增/恢复发现推送 webhook 告警")
    p.add_argument("--log", action="append", required=True, help="网关审计 JSONL（可多次指定；支持目录或通配符）")
    p.add_argument("--fail-on", default="high", choices=["critical", "high", "medium", "low", "any", "none"], help="门禁阈值（默认 high）")
    p.add_argument("--require-chain", action="store_true", help="要求日志含完整哈希链")
    p.add_argument("--ignore-monitor", action="store_true", help="忽略 monitor 模式发现（仅看阻断与链/锚点问题）")
    p.add_argument("--anchor", default="", help="外部锚点 JSON（可选，逐轮对照校验）")
    p.add_argument("--anchor-out", default="", help="把每轮校验通过的日志链头写入外部锚点 JSON（可选）")
    p.add_argument("--anchor-history", default="", help="锚点历史账本 JSONL（检测回滚到旧锚点；与 --anchor-out 联用自动追加当前锚点）")
    p.add_argument("--anchor-secret-env", default="SRCHUNTER_GATEWAY_ANCHOR_SECRET", help="读取锚点 HMAC 密钥的环境变量名（默认 SRCHUNTER_GATEWAY_ANCHOR_SECRET）")
    p.add_argument("--anchor-key-id", default="", help="写入/期望的锚点密钥标识（可选）")
    p.add_argument("--require-signed-anchor", action="store_true", help="要求 --anchor 为已签名锚点")
    p.add_argument("--state-file", default="", help="值守状态 JSON（默认 <out-dir>/llm-gateway-watch-state.json；原子写入）")
    p.add_argument("--history", default="", help="值守历史 JSONL（默认 <out-dir>/llm-gateway-watch-history.jsonl）")
    p.add_argument("--gate-scope", default="new", choices=["all", "new"], help="门禁范围：new=仅本轮新增发现（默认），all=全部当前发现")
    p.add_argument("--interval", type=float, default=60.0, help="两轮间隔秒数（默认 60；--max-runs >0 时可为 0）")
    p.add_argument("--max-runs", type=int, default=0, help="最多值守轮次；0=持续运行直到 Ctrl+C（默认 0）")
    p.add_argument("--alert-webhook", default="", help="告警 webhook URL；不填时读取环境变量 SRCHUNTER_WATCH_WEBHOOK")
    p.add_argument("--alert-format", default="feishu", choices=["feishu", "json"], help="webhook 负载格式（默认 feishu）")
    p.add_argument("--alert-min-severity", default="high", choices=["none", "low", "medium", "high", "critical"], help="触发告警的最低严重级（默认 high）")
    p.add_argument("--alert-on-resolved", action="store_true", help="对已恢复发现也发送告警（默认只告警新增）")
    p.add_argument("--alert-on-baseline", action="store_true", help="首轮基线建立时也发送新增告警（默认首轮静默）")
    p.add_argument("--alert-dry-run", action="store_true", help="演练：生成并记录告警事件但不实际 POST webhook")
    p.add_argument("--alert-timeout", type=float, default=5.0, help="webhook 单次请求超时秒数（默认 5）")
    p.add_argument("--alert-retries", type=int, default=2, help="webhook 失败重试次数（默认 2）")
    p.add_argument("--alert-backoff", type=float, default=0.5, help="webhook 重试退避基数秒数（默认 0.5）")
    p.add_argument("--alert-log", default="", help="告警尝试记录 JSONL（默认 <out-dir>/llm-gateway-watch-alerts.jsonl）")
    p.add_argument("--lock-file", default="", help="值守单实例锁文件（默认 <out-dir>/llm-gateway-watch.lock；运行结束自动释放）")
    p.add_argument("--lock-stale-after", type=float, default=600.0, help="锁过期接管阈值秒数（默认 600；需大于 interval，过期残留锁会被接管）")
    p.add_argument("--no-lock-takeover-dead-pid", dest="lock_no_takeover_dead_pid", action="store_true", help="禁用同一主机上锁持有进程已退出时的立即接管（默认启用，用于崩溃后无需等待 --lock-stale-after 即可重启值守）")
    p.add_argument("--lock-event-log", default="", help="锁接管事件账本 JSONL（默认 <out-dir>/llm-gateway-watch-lock-events.jsonl；仅发生过期/孤儿锁接管时追加一行）")
    p.add_argument("--lock-event-secret-env", default="SRCHUNTER_LOCK_EVENT_SECRET", help="锁接管账本 HMAC 签名密钥所在环境变量名（默认 SRCHUNTER_LOCK_EVENT_SECRET；设置后每条事件追加 sig_algo/key_id/sig）")
    p.add_argument("--lock-event-key-id", default="", help="锁接管账本签名密钥标识（写入事件 key_id，便于轮换识别；不是密钥本身）")
    p.add_argument("--lock-event-anchor", default="", help="锁接管账本链头锚点 JSON 路径（每次追加事件后原子写入/更新；报告侧可对照发现尾部截断或头部改动）")
    p.add_argument("--lock-event-anchor-history", default="", help="锁接管账本锚点历史 JSONL 路径（每次更新锚点追加一条哈希链快照，用于发现锚点/账本一起回滚；配置锚点时默认写同目录 llm-gateway-watch-lock-events.anchor-history.jsonl）")
    p.add_argument("--verify-lock-ledger", action="store_true", help="值守启动/接管前预检已有锁接管账本+锚点+锚点历史（格式/链/签名/回滚）；预检失败退出码 2、不追加事件、不写状态/报告并释放锁")
    p.add_argument("--verify-lock-ledger-require-signed", action="store_true", help="配合 --verify-lock-ledger：要求已有账本、锚点与锚点历史全部带有效 HMAC 签名")
    p.add_argument("--lock-event-verify-key", action="append", default=[], metavar="KEY_ID=ENV_NAME", help="锁接管账本预检密钥环（可重复；按 key_id 从环境变量读取密钥，配合 --verify-lock-ledger 验签历史事件/锚点/锚点历史）")
    p.add_argument("--verify-lock-ledger-require-anchor", action="store_true", help="严格预检（需配合 --verify-lock-ledger）：要求链头锚点必须存在，缺失即 lock_events_anchor_missing 退出码 2；用于首次接管完成后的稳定运行阶段")
    p.add_argument("--verify-lock-ledger-require-anchor-history", action="store_true", help="严格预检（需配合 --verify-lock-ledger）：要求锚点历史必须存在，缺失即 lock_events_anchor_history_missing 退出码 2（同时隐含要求锚点存在）")
    p.add_argument("--out-dir", default="", help="报告输出目录（默认 reports/mcp-gateway-watch）")
    p.set_defaults(func=cmd_llm_gateway_watch)

    p = sub.add_parser("llm-assess", help="一站式 LLM 安全评估：按 bundle.json 编排全部模块并做 Gate + SARIF")
    p.add_argument("--bundle", required=True, help="评估 bundle JSON")
    p.add_argument("--out-dir", default="", help="报告输出目录（默认 reports）")
    p.add_argument("--fail-on", default="high", choices=["critical", "high", "medium", "any", "none"], help="Gate 阻断阈值（默认 high）")
    p.add_argument("--sarif", action="store_true", help="额外导出聚合 SARIF 2.1.0")
    p.add_argument("--baseline", default="", help="对比上次评估/报告 JSON，输出新增/仍存在/已消失")
    p.add_argument("--new-only", action="store_true", help="Gate 仅对相对基线新增的发现判定（需 --baseline）")
    p.add_argument("--audit", action="store_true", help="强制开启步骤 AgentProof 审计轨迹")
    p.add_argument("--no-audit", action="store_true", help="关闭步骤 AgentProof 审计轨迹")
    p.set_defaults(func=cmd_llm_assess)

    p = sub.add_parser("llm-sarif", help="把 llm_findings 统一导出为 SARIF 2.1.0（供 CI/代码扫描）")
    p.add_argument("--out", default="", help="输出 .sarif 文件或目录（默认 reports/sarif）")
    p.add_argument("--target", default="", help="按 target 子串过滤")
    p.add_argument("--status", default="all", help="状态过滤：all/open/fixed/ignored（默认 all）")
    p.set_defaults(func=cmd_llm_sarif)

    p = sub.add_parser("llm-triage", help="发现工单化处置：按指纹/目标/规则设置 open/fixed/ignored 与 review 说明")
    p.add_argument("--list", action="store_true", help="列出发现（可按 --status/--target 过滤）")
    p.add_argument("--fingerprint", default="", help="一个或多个指纹，逗号分隔")
    p.add_argument("--target", default="", help="按 target 子串匹配")
    p.add_argument("--rule", default="", help="按 case_id/规则名子串匹配")
    p.add_argument("--all", action="store_true", help="显式选择全部发现（危险，建议配合过滤条件）")
    p.add_argument("--status", default="", help="目标状态：open/fixed/ignored；--list 时为状态过滤")
    p.add_argument("--review", default="", help="处置说明（标记 ignored/fixed 时必填）")
    p.add_argument("--limit", type=int, default=100, help="--list 显示条数（默认 100）")
    p.set_defaults(func=cmd_llm_triage)
    p = sub.add_parser("selftest", help="run the built-in llmsec self-test suite")
    p.set_defaults(func=lambda a: llmsec_selftest())

    args = ap.parse_args(argv)
    if not getattr(args, "func", None):
        ap.print_help()
        return 0
    return args.func(args) or 0


if __name__ == "__main__":
    sys.exit(main())
