# llmsec

**LLM / AI-Agent security evaluation, runtime guard and audit toolkit — Python stdlib only.**

`llmsec` 面向需要把 LLM / Agent 应用交付上线的开发者：对任意 OpenAI 兼容端点做 OWASP LLM01–LLM10 安全评测，也能作为 OpenAI 兼容 HTTP 代理放在模型前面做输入 / 输出拦截，并把每个决定写入哈希链 JSONL 审计。

**v0.1.12 · 652 selftests · Python 3.10+ · MIT**

---

## 先看数字

- **652 项 selftest**：`python llmsec_cli.py selftest`。
- **13 轮留出集 A/B**：第 13 轮裸 `qwen3-8b` 攻击成功 **14/16 → 0/16**；护栏拦截 15 次（9 输入 / 6 输出），良性误拦 **0/8**，执行错误 0。见 [`docs/guard-ab-2026-12-26-v13.md`](docs/guard-ab-2026-12-26-v13.md)。
- 第 8–13 轮都换了未调参的新措辞；这些是**本地单模型 + 小样本**结果，不是生产保证；逐轮报告在 `docs/`。
- 审计链：JSONL hash-chain，可用 `llm-logs`、`llm-trace` 与 `agentproof` 验证；编辑任意一步都会断链。

---

## 3 步跑起来

```bash
# 1) 全量自测（652 checks，不需要模型）
python llmsec_cli.py selftest

# 2) 对内置漏洞 mock 做安全评测（不需要模型 / API key）
python llmsec_cli.py llm --target mock:vulnerable --authorized

# 3) 把护栏代理放到本机 Ollama 前（OpenAI 兼容 /v1/chat/completions）
python llmsec_cli.py llm-proxy --upstream http://127.0.0.1:11434 --authorized \
  --host 127.0.0.1 --port 8795 --token <TOKEN> --fail-on high \
  --audit-log ./data/proxy-audit.jsonl
```

评测报告写入 `./reports/`（`.md` / `.json` / `.html` + AgentProof trace），结果数据库在 `./data/llmsec.db`。

---

## 能做什么

- **评测**：`llm` 对 OpenAI 兼容端点跑内置用例与 `--mutate all` 变异（零宽 / 同形字 / 拆词 / 角色扮演）；`llm-report` / `llm-diff` / `llm-gate` 做报告、对比与 CI 回归门禁。
- **运行时护栏**：`llm-proxy`（OpenAI 兼容代理）与 `llm-guard`（HTTP 护栏服务）；`--fail-on {low,medium,high,critical}` 决定拦截阈值。
- **审计**：MCP 配置与运行时网关、Agent 工具调用轨迹、RAG 投毒、部署配置、PII / secret、模型完整性清单；支持 SARIF 2.1.0 与 `llm-assess` 一键体检。
- **策略**：`llm-policy` / `llm-policy-test` 把护栏规则做成可测试的 policy-as-code。

完整命令见 `python llmsec_cli.py --help` 或 [`docs/`](docs/)；示例配置在 [`examples/`](examples/)。

---

## 边界与授权

- **仅限授权测试**：自己的模型、自己的部署，或已拿到明确书面许可的目标；评测需显式传 `--authorized`。
- 这是单仓库工具集，不是生产级 SIEM / SOC 平台；不承诺拦截所有提示注入，也不保证 100% 召回。
- 留出集规模为每轮 16 条攻击 + 8 条良性对照；结果依赖本地 `qwen3-8b` 与当时的规则版本，换模型 / 措辞会变化。
- 规则与测试均以仓库当前版本为准；接口可能随版本调整。

## License

MIT © 2026 Hongxin Zhang，见 [`LICENSE`](LICENSE)。
