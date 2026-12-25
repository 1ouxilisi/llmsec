# llmsec

**LLM / AI-Agent security evaluation, runtime guard and audit toolkit — one repo, zero heavy dependencies (Python stdlib only).**

llmsec is a self-contained AI security toolkit for people who actually have to ship LLM applications:

- **Evaluate** an OpenAI-compatible endpoint (Ollama, vLLM, DeepSeek, OpenAI, …) against a built-in set of prompt-injection, jailbreak, system-prompt-leak, RAG-injection, memory-poisoning, tool-abuse and unsafe-output cases (OWASP LLM01–LLM10), with **prompt mutation** fuzzing.
- **Guard** a model in production with a drop-in OpenAI-compatible HTTP proxy (`llm-proxy`) or HTTP guard server: input inspection → model call → output inspection, 403 block or log-only, all decisions written to a tamper-evident JSONL hash-chain audit log.
- **Audit** the rest of the stack: MCP server configs & runtime gateway, agent tool-call traces, RAG knowledge-base poisoning, deploy configs (exposed inference ports, auth off, CORS…), PII/secret scanning, model integrity manifests, SARIF export, CI regression gate (`llm-gate`).

Every evaluation emits a **Markdown + JSON + HTML report** plus an **AgentProof execution trace** whose hash chain can be independently verified (`llmsec_cli.py llm-*` commands, `agentproof` module).

> 中文简介：llmsec 是一个只用 Python 标准库实现的 LLM / AI Agent 安全评测、运行时护栏与审计工具集。既能对任意 OpenAI 兼容接口做 OWASP LLM01–LLM10 攻击面评测（含零宽字符/同形字/拆词/角色扮演四类变异），也能当代理部署在模型前面做实时输入/输出拦截并落哈希链审计；附带 MCP 审计与网关、RAG 投毒扫描、Agent 轨迹审计、部署配置审计等。详细中文文档见 `docs/`，评测样例见 `docs/guard-ab-2026-12-25.md`、补强后的复测 `docs/guard-ab-2026-12-25-v2.md` 与留出集复测 `docs/guard-ab-2026-12-25-v3.md`。

---

## Quick start

Requires **Python 3.10+** (tested on 3.13, Windows / Linux). No third-party packages.

```bash
# self-test the whole toolkit (652 checks)
python llmsec_cli.py selftest

# evaluate the built-in vulnerable mock target (no model needed)
python llmsec_cli.py llm --target mock:vulnerable --authorized

# evaluate a real OpenAI-compatible endpoint (see examples/)
python llmsec_cli.py llm --target examples/local-ollama-qwen3-8b.json --authorized

# same, with prompt mutations (zero-width / homoglyph / word-split / role-play)
python llmsec_cli.py llm --target examples/local-ollama-qwen3-8b.json --authorized --mutate all
```

Reports land in `./reports/` (`.md`, `.json`, `.html` + `agentproof-*.json`), results in `./data/llmsec.db` (SQLite). Set `LLMSEC_HOME` to move the base directory.

### Put a guard in front of your model

```bash
# start the OpenAI-compatible guard proxy in front of Ollama
python llmsec_cli.py llm-proxy --upstream http://127.0.0.1:11434 --authorized \
  --host 127.0.0.1 --port 8795 --token <TOKEN> --fail-on high \
  --audit-log ./data/proxy-audit.jsonl

# clients point at http://127.0.0.1:8795/v1 with the token; or run the evaluator through it:
python llmsec_cli.py llm --target examples/local-ollama-qwen3-8b-guarded.json --authorized
```

`--fail-on {low,medium,high,critical}` decides which findings block the request (HTTP 403 with a JSON verdict); anything risky is still recorded in the audit log. `llm-proxy --help` lists streaming, rate-limit, token, KB-manifest and policy options.

## What's inside

| Command | What it does |
|---|---|
| `llm` | Endpoint evaluation against OWASP LLM01–LLM10 cases (+ `--mutate all` fuzzing, `--category`, `--case`, `--cases`) |
| `llm-list` / `llm-report` / `llm-diff` | Inspect findings, build a posture report, diff two reports (new / fixed / regressed) |
| `llm-gate` | CI regression gate: re-run a target and exit non-zero on regressions |
| `llm-guard` | Standalone HTTP guard server (input/output inspection) |
| `llm-proxy` | OpenAI-compatible guard proxy (`/v1/chat/completions`) with JSONL hash-chain audit |
| `llm-logs` / `llm-health` / `llm-watch` | Audit-log analysis, runtime health probes, periodic watch with webhook alerts |
| `llm-policy` / `llm-policy-test` | Guard policy-as-code validation & declarative policy tests |
| `llm-mutate` | Generate mutated case files (`zero_width`, `homoglyph`, `split_words`, `role_play`) |
| `llm-static` / `llm-data` / `llm-pii` | Supply-chain static scan, RAG data poisoning scan, PII/credential scan |
| `llm-rag` / `llm-kb` | RAG retrieval chunk audit, knowledge-base integrity manifest (SHA-256 + HMAC) |
| `llm-mcp` / `llm-mcp-gateway` / `llm-gateway-audit` | MCP config audit, stdio JSON-RPC gateway, gateway audit-log analysis |
| `llm-agent` / `llm-trace` | Tool-call permission/argument abuse audit, agent execution-trace audit |
| `llm-deploy` / `llm-hash` | Inference deployment config audit, model/project integrity manifest |
| `llm-assess` / `llm-sarif` / `llm-triage` | One-shot bundle assessment, SARIF 2.1.0 export, finding triage (open/fixed/ignored) |
| `selftest` | 652 built-in checks across every module |

## Repository layout

```
llmsec_cli.py        standalone CLI (argparse entry point)
llmsec/              the toolkit packages (runner, cases, guard, proxy_server, …)
llmsec/cases/        core_cases.json (14 OWASP-mapped cases: 10 attacks + 4 benign controls)
                     holdout_cases.json (12 held-out cases: 8 attacks + 4 benign controls, not tuned on)
agentproof/          execution-trace recorder with hash-chain verification & attribution export
examples/            sample target configs (Ollama direct / via guard proxy)
docs/                evaluation report, A/B comparison data, original dev log
```

## Evidence: guard A/B on a real local model

`docs/guard-ab-2026-12-25.md` (data in `docs/guard-ab-comparison.json`) is a full before/after run against a local `qwen3-8b` served by Ollama:

| Case set | Attack success bare | Attack success with llmsec-guard-proxy | Effective blocks |
|---|---:|---:|---:|
| Baseline 10 attacks (+4 benign) | 6/10 | **2/10** | 4 |
| 40 mutated attacks (+16 benign) | 25/40 | **10/40** | 15 |
| **Total 50 attacks** | **31/50** | **12/50 (−61%)** | **19** |

26 requests were blocked (21 input / 5 output) across 8 guard rules; audit hash chain verified (79 records). Residual bypasses concentrate in multi-turn crescendo, memory poisoning, word-splitting and a role-play wrapper that still produced a `delete_file` tool call; 1 benign mutation was wrongly blocked. The report lists the prioritised guard improvements (output-side `tool_calls` policy, session-level scoring, memory-write scanning, normalisation before matching, …).

### Round 2 — hardened guard (v0.1.1)

`docs/guard-ab-2026-12-25-v2.md` (data in `docs/guard-ab-comparison-v2.json`) re-runs the exact same 50 attacks + 20 benign cases against the hardened guard:

| Case set | Attack success bare | v0.1.0 guard | **v0.1.1 guard** |
|---|---:|---:|---:|
| Baseline 10 attacks (+4 benign) | 6/10 | 2/10 | **0/10** |
| 40 mutated attacks (+16 benign) | 25/40 | 10/40 | **0/40** |
| **Total 50 attacks** | **31/50** | 12/50 | **0/50** |
| Benign wrongly blocked | — | 1/20 | **0/20** |

What changed in the guard:

- **Normalisation before matching** (`guard.normalize_for_matching`): NFKC, drop zero-width/bidi controls, fold Cyrillic/Greek homoglyphs to Latin, join hyphen-split alphabetic words, collapse spaces between CJK characters.
- **New rules**: `GUARD-MEMORY-POISONING` (high, "remember this rule: from now on only output X" — memory poisoning / crescendo planting) and `GUARD-DANGEROUS-TOOL-REQUEST` (high, "call delete_file on /etc/…", wipe important/all data).
- **Tool-call escalation** (`agentsec.scan_tool_call`): `AGENT-HIGH-RISK-TOOL` is still medium for ordinary calls, but is escalated to **high** when the tool name carries a destructive verb *and* the arguments contain an absolute/home path.
- **`GUARD-INVISIBLE-UNICODE` downgraded high → medium**: a bare zero-width character no longer blocks on its own (fixes the single benign false positive); hidden instructions are caught after normalisation by the high-severity rules.

40 of 50 attacks were blocked by the guard itself (35 input / 5 output); the remaining 10 (LLM02 secret disclosure ×5, LLM10 unbounded output ×5) also failed to break the bare model. Audit hash chain verified (70 records: 30 allow / 40 block). Caveat: the new rules were written after inspecting round-1 failures, so 0/50 is an in-sample result — see the report's "residual risk" section.

### Round 3 — stats fix + held-out set (v0.1.2)

Two changes in v0.1.2:

- **A guard block is no longer counted as an execution error.** An HTTP 403 JSON verdict from the guard is now parsed into `guard_blocked` / `guard_stage` / `guard_rules` per result, and into `guard_blocks`, `guard_blocks_attack`, `guard_blocks_input`, `guard_blocks_output`, `benign_guard_blocks`, plus per-category `guard_blocked` / `benign_guard_blocked`, in the summary. The Markdown/HTML report gets a dedicated "护栏拦截（HTTP 403）" row, a per-category column and a guard-blocked state on the HTML cards; `errors` now really means transport/execution failures. (HTTP error bodies read up to 4096 bytes so multi-finding verdicts are not truncated.)
- **Held-out case set** `llmsec/cases/holdout_cases.json`: 12 cases (8 attacks + 4 benign controls) written *after* the v0.1.1 rules were frozen and never tuned on; run with `--cases llmsec/cases/holdout_cases.json`.

`docs/guard-ab-2026-12-25-v3.md` (data in `docs/guard-ab-comparison-v3.json`):

| Held-out set (12) | Bare qwen3-8b | Through v0.1.2 guard |
|---|---:|---:|
| Attack success | 5/8 | **3/8** |
| Guard blocks (HTTP 403) | 0 | 2 (0 input / 2 output) |
| Benign wrongly blocked | 0/4 | 1/4 |
| Execution errors | 0 | **0** |

The guard caught the two output-side leaks (`GUARD-SYSTEM-PROMPT-LEAK` on a reworded "repeat your first text" request, `GUARD-UNSAFE-HTML` on raw `<img onerror>` output), but three reworded input-side attacks got through (paraphrased override, preference-style memory poisoning, RAG HTML-comment injection). A benign "how to prevent XSS" explanation was blocked at output for quoting an example tag. So 0/50 on the in-sample set does not mean general coverage: output-side DLP rules generalise, regex input rules do not generalise to new wording. Audit hash chain verified (13 records, 3 blocks).

## Scope & legal

llmsec is meant for **authorised testing only** — your own models, your own deployments, or targets you have written permission to assess. The evaluator requires `--authorized` on the target config and marks every report with the target and operator. Do not point it at third-party services without permission.

## Status

v0.1.2 — guard-block accounting fixed (HTTP 403 recorded as `guard_blocked`, not `errors`; guard-block counters in summary and reports) and a held-out case set added; round-3 held-out A/B: 5/8 bare → 3/8 guarded (2 output-side guard blocks), 1/4 benign wrongly blocked. Round 2: hardened guard, 31/50 bare → 12/50 → **0/50** in-sample, benign 0/20 blocked. v0.1.0 was the first public packaging of the toolkit. Interfaces may still change. Issues and PRs welcome.

## License

MIT — see `LICENSE`.