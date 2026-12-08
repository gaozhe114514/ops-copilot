# 值守（OpsCopilot）· 高危变更受控的研发故障应急 Agent

> 面向线上故障排查与高危运维变更的**受控执行型 Agent**：只读排查自动执行，高危写操作强制经 **LangGraph `interrupt()` 人工审批 + RBAC 双层权限隔离 + ETag 版本绑定防漂移 + 幂等键防重 + SQLite WAL 不可变审计**，内置 8 类微服务故障演练靶场，并支持通过 MCP 对接「言据」查询企业故障 SLA 规范。

## 快速启动

```bash
# 使用 Python 3.11 启动交互式故障演练控制台
E:\venvs\yanju311\Scripts\python.exe -m uvicorn api.app:app --host 127.0.0.1 --port 8020 --reload
# 浏览器打开 http://127.0.0.1:8020/

# 运行全量单元测试
E:\venvs\yanju311\Scripts\python.exe -m unittest discover -s tests -t . -v

# 运行 98 次故障注入与可靠性基准评测（零 API Key 一键复现）
E:\venvs\yanju311\Scripts\python.exe scripts/eval_ops.py
```

## 核心工程能力

| 能力 | 机制 |
|---|---|
| **LangGraph HITL 中断审批** | 读操作（`get_metrics` / `query_logs` / `get_deploy_history` / `query_runbook`）自动执行；高危写操作（`rollback_release` / `set_rate_limit` / `restart_service`）经 `interrupt()` 挂起等待人工拍板 |
| **RBAC 双层权限隔离** | `intern` 角色在 Tool Schema 层即隐藏写工具，执行层二次校验角色，防止模型越权调用或伪造审批 |
| **ETag 版本绑定防漂移** | 审批单创建时锁定服务 `config_version`，等待期间若外部变更配置导致 ETag 漂移，执行前硬拦截 `version_conflict` |
| **幂等键防重执行** | 每次受控变更生成唯一 `idempotency_key` 持久化回执，弱网重试或人工误双击批准均直接重放原回执，零重复变更 |
| **高保真故障演练靶场** | 内置 4 个模拟微服务与 8 类故障剧本（含跨服务级联故障、误报抑制与版本漂移演练） |

详见 [docs/架构设计.md](docs/架构设计.md)。
