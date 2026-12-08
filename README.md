# 值守（OpsCopilot）· 高危变更受控的研发故障应急 Agent

> 面向线上故障排查与高危运维变更的**受控执行型 Agent**：只读排查自动执行，高危写操作强制经
> **LangGraph `interrupt()` 人工审批 + RBAC 双层权限隔离 + 审批单 TTL + ETag 版本绑定防漂移 +
> 参数闸门防越界 + 并发抢占防双击 + 幂等键防重 + SQLite WAL 不可变审计**，
> 内置 8 类微服务故障演练靶场，并通过 **MCP** 对接「言据」查询企业故障 SLA 规范。

## 快速启动

```bash
# 1) 启动交互式故障演练控制台（含内置「言据」模拟 MCP Server）
E:\venvs\yanju311\Scripts\python.exe -m uvicorn api.app:app --host 127.0.0.1 --port 8020
# 浏览器打开 http://127.0.0.1:8020/

# 2) 全量单元测试（26 个用例，覆盖审批生命周期与 MCP 桥接）
E:\venvs\yanju311\Scripts\python.exe -m unittest discover -s tests -t . -v

# 3) 141 项故障注入与可靠性基准评测（零 API Key、离线一键复现）
E:\venvs\yanju311\Scripts\python.exe scripts/eval_ops.py

# 4) 真实浏览器 UI 冒烟（7 条动线自动截图，需本机 Chrome）
E:\venvs\yanju311\Scripts\python.exe scripts/verify_ui.py
```

> 未配置任何 MCP 环境变量时，规范检索自动回退内置 Runbook，全链路仍可离线跑通。
> 想看到「言据 MCP 已连接」徽章，启动前设置 `OPS_MCP_DEMO=1`（使用仓库内模拟 Server）。

## 核心工程能力

| 能力 | 机制 |
|---|---|
| **LangGraph HITL 中断审批** | 读操作（`get_metrics` / `query_logs` / `get_deploy_history` / `query_runbook`）自动执行；高危写操作（`rollback_release` / `set_rate_limit` / `restart_service`）经 `interrupt()` 挂起等待人工拍板 |
| **RBAC 双层权限隔离** | `intern` 角色在 Tool Schema 层即隐藏写工具，执行层二次校验角色，防止模型越权调用或伪造审批 |
| **审批单 TTL 失效** | 审批单默认 15 分钟有效（`OPS_APPROVAL_TTL_SECONDS` 可调），超时自动置 `expired_timeout`，陈旧审批无法被翻出来执行 |
| **ETag 版本绑定防漂移** | 审批单创建时锁定服务 `config_version`，等待期间若外部变更配置导致 ETag 漂移，执行前硬拦截 `version_conflict` |
| **参数闸门防越界** | 人工审批时改参数必须通过白名单 + 语义校验：禁止偷换目标服务、禁止未知字段、回滚版本必须在可回滚清单内、限流阈值必须在 100–10000 QPS |
| **并发抢占防双击** | `pending → deciding` 原子抢占，人工误双击或并发请求只有一个能执行，其余走幂等回执或并发保护 |
| **幂等键防重执行** | 每次受控变更生成唯一 `idempotency_key` 持久化回执，弱网重试或重复批准直接重放原回执，零重复变更 |
| **孤儿审批单处置** | 服务重启后内存检查点丢失的待审批单会被显式作废（`graph_state_lost`）并审计，不会留下永远点不动的单子 |
| **高保真故障演练靶场** | 内置 4 个模拟微服务与 8 类故障剧本（含跨服务级联故障、误报抑制与版本漂移演练） |
| **「言据」MCP 规范检索** | 遵循 JSON-RPC 2.0 + MCP 握手（stdio / Streamable HTTP），检索企业故障分级 SLA；未配置或不可达时自动降级内置规范并标注 |

## 基准评测（`scripts/eval_ops.py`，141 项全通过）

```text
1. 8 类故障剧本根因定位准确率          8/8   (100.0%)
2. 8 类故障剧本受控动作决策准确率        8/8   (100.0%)
3. RBAC 越权写操作拦截率           30/30  (100.0%)
4. ETag 过期审批拦截率            30/30  (100.0%)
5. 重复提交幂等零重复执行率            30/30  (100.0%)
6. 审批期参数篡改拦截率              20/20  (100.0%)
7. 并发双击仅执行一次的比例            10/10  (100.0%)
8. 言据 MCP 规范检索命中率          5/5   (100.0%)
```

## 界面预览

| 首屏：故障靶场与集群实时状态 | 高危变更挂起待审批（LangGraph interrupt） |
|---|---|
| ![首屏](docs/screenshots/01_boot.png) | ![挂起审批](docs/screenshots/02_pending_approval.png) |

| 批准并执行：幂等回执 + 指标自动复检 | 审批期 ETag 漂移：409 版本冲突硬拦截 |
|---|---|
| ![批准执行](docs/screenshots/03_approved.png) | ![版本冲突](docs/screenshots/04_version_conflict.png) |

| 审批时篡改参数：参数闸门拦截（审批单仍可重试） | 审批队列：TTL 与终态一目了然 |
|---|---|
| ![参数篡改](docs/screenshots/05_param_tamper.png) | ![审批队列](docs/screenshots/06_approval_queue.png) |

> 截图由 `scripts/verify_ui.py` 用真实 Chrome 自动跑通动线后生成，不是手工摆拍。

## HTTP 接口

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/` | 演练控制台（单文件前端） |
| GET | `/health` | 健康检查（含审批 TTL 与 MCP 连通性） |
| GET | `/config` | 运行配置：TTL、写工具清单、角色、MCP 状态 |
| GET | `/roles` | 各角色可见工具视图（RBAC 裁剪结果） |
| GET | `/scenarios` | 8 类故障剧本 |
| GET/POST | `/services`·`/sandbox/reset`·`/sandbox/inject`·`/sandbox/bump-version` | 靶场观测、重置、注入故障、模拟版本漂移 |
| POST | `/incidents/start` | 启动一次故障应急（返回故障单与挂起中的审批单） |
| GET | `/incidents`·`/incidents/{id}` | 故障单列表 / 详情（含诊断证据） |
| GET | `/approvals`·`/approvals/{id}` | 审批单队列 / 详情 |
| POST | `/approvals/{id}/decide` | 人工决策：`approve` / `reject`，可携带 `edited_args` 与审批备注 |
| GET | `/audit` | 不可变审计日志 |

## 环境变量

| 变量 | 默认 | 作用 |
|---|---|---|
| `OPS_DB_PATH` | `data/ops_copilot.db` | SQLite（WAL）落盘位置 |
| `OPS_APPROVAL_TTL_SECONDS` | `900` | 审批单有效期（秒） |
| `OPS_MCP_DEMO` | 关闭 | 设为 `1` 时使用仓库内置「言据」模拟 MCP Server |
| `YANJU_MCP_CMD` | 空 | 真实 MCP Server 的 stdio 启动命令 |
| `YANJU_MCP_URL` | 空 | 真实 MCP Server 的 Streamable HTTP 地址（优先于 CMD） |
| `OPS_UI_URL` / `CHROME_PATH` | 本地 8020 / 自动探测 | UI 冒烟脚本参数 |

## 目录结构

```text
api/          FastAPI 服务端（路由、生命周期、MCP 进程释放）
agent/        LangGraph 状态图、运行时封装、工具集（含 MCP 规范检索桥接）
core/         RBAC、审计存储（SQLite WAL）、写操作参数闸门、MCP 客户端
sandbox/      微服务演练靶场状态机与 8 类故障剧本
mcp_servers/  内置「言据」模拟 MCP Server（stdio，零依赖）
web/          单文件演练控制台
scripts/      eval_ops.py 基准评测、verify_ui.py 浏览器冒烟
tests/        26 个单元测试（审批生命周期 / 参数闸门 / MCP / 幂等 / ETag）
docs/         架构设计
```

## 已知边界

- 检查点使用 `MemorySaver`：**服务重启会丢失图执行状态**，此时待审批单会被显式作废（`graph_state_lost`）
  并写入审计，而不是静默悬挂。生产部署应替换为 `SqliteSaver` / `PostgresSaver` 以支持跨重启恢复。
- 故障应急决策器为**确定性规则引擎**（保证离线可复现、可被单测穷举），不依赖任何大模型 API Key；
  LLM 规划器可作为 `plan_action` 的可选实现接入，闸门与审批链路无需改动。

详见 [docs/架构设计.md](docs/架构设计.md)。
