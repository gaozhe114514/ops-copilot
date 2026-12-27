<p align="center">
  <img src="docs/logo.png" width="76" alt="值守 Logo" />
</p>

<h1 align="center">值守（OpsCopilot）· 多 Agent 故障作战室与受控应急执行平台</h1>

> **多 Agent 协同研判 + 红蓝对抗纠偏 + 高危写操作必审批**：基于 LangGraph `Send` 动态并行扇出、共享黑板（Shared Blackboard）、蓝方止血提案 × 安全红队审查对抗循环、按角色物理工具隔离（最小权限）与原生 `interrupt()` 人工审批（HITL）的企业级多 Agent 故障应急系统，内置 8 类高保真微服务故障靶场与 144 项可复现故障注入评测。

**37 条单元测试全绿** ｜ **144 项多 Agent 协同与故障注入检查全 100%** ｜ Python 3.11 · FastAPI · LangGraph · SQLite WAL · 单文件零构建控制台

![值守 · 多 Agent 故障作战室与人工审批台](docs/screens/console-approval-1440.png)

---

## 多 Agent 故障作战室架构（Multi-Agent War Room）

「值守」不是把单 Prompt 拆成串行流水线，而是针对微服务故障应急中的**并行取证、跨服务级联误杀、高危写操作越权**三大工程痛点，构建了 7 角色分工协作的 LangGraph 多 Agent 作战室：

```text
START
  └─▶ commander_triage（指挥官 Agent · 动态分诊点将）
        ├─ 简单抖动（快速通道）──▶ Send([observability_agent]) ─────────────────────────┐
        └─ 复杂/级联故障（并行）──▶ Send([observability_agent,                         │
                                         change_runbook_agent,   # 并行扇出，互不阻塞    │
                                         topology_agent]) ─────────────────────────────┤
                                                                                       ▼
                                                                           blackboard_merge
                                                                          （共享证据黑板融合）
                                                                                       │
                                                                                       ▼
                                                                            proposer_agent
                                                                          （止血蓝方 · 拟定方案）
                                                                                       │
                                                                                       ▼
                                                                            red_team_agent ◄──┐
                                                                          （安全红队 · 独立质询）│
                                                                           ├── revise ────────┘（防级联误杀：驳回打回修正）
                                                                           ├── blocked_rbac / readonly_pass ──▶ finish_readonly
                                                                           └── pass（附风险评级与 Runbook 核验）──▶ approval_gate
                                                                                                                      │ (LangGraph interrupt() 人工审批)
                                                                                                                      ▼
                                                                                                                execute_action（唯一写权限 · ETag 乐观锁 + 幂等回执 + 复检）
```

### 7 个专职 Agent 角色与物理工具隔离（最小权限原则）

| Agent 角色 | 阵营 | 允许调用的工具 | 写权限 | 核心职责 |
|---|---|---|:---:|---|
| **指挥官 Agent** (`commander`) | Supervisor | 无 | 否 | 接警分诊、按案情动态点将（瞬时抖动仅派 1 路省流，级联故障并行拉起 3 路） |
| **观测侦查专家** (`observability`) | 并行专家 | `get_metrics`, `query_logs` | 否 | 只读拉取实时指标与异常日志，写入共享黑板 |
| **变更与规范专家** (`change_runbook`) | 并行专家 | `get_deploy_history`, `query_runbook` | 否 | 只读排查近期发版变更，并通过 MCP 联动「言据」检索权威 Runbook |
| **拓扑追踪专家** (`topology`) | 并行专家 | `get_metrics`, `get_deploy_history` | 否 | 沿微服务上下游依赖链定位跨服务级联真实根因 |
| **止血方案专家** (`proposer`) | 蓝方 | 无 | 否 | 基于共享黑板拟定最快止血提案，收到红队驳回意见后迭代修正 |
| **安全红队审查专家** (`red_team`) | 红队 | 无 | 否 | 独立质疑提案：拦截级联误杀（打回修正）、RBAC 越权硬拦截、核验 Runbook 合规 |
| **受控执行专家** (`executor`) | 执行层 | `rollback_release`, `set_rate_limit`, `restart_service` | **是（唯一）** | 强制挂起 `interrupt()` 人工审批、ETag 防漂移校验、幂等执行与变更后复检 |

---

## 四重生产安全护栏

1. **高危写操作挂起审批（LangGraph `interrupt()` HITL）**：只读排查与红蓝辩论自动完成；一旦涉及线上写操作，图执行在 `approval_gate` 挂起并持久化至 SQLite Checkpoint，等待值班 SRE 人工批准或拒绝。
2. **RBAC 双层权限隔离**：`intern`（实习研发）在 Tool Schema 层裁剪掉全部写工具，安全红队与执行层双重硬拦截，杜绝模型或接口越权。
3. **写操作绑定目标版本（ETag 乐观锁防漂移）**：审批单创建时锁定目标服务 `config_version`。若等待审批期间外部变更导致版本漂移，执行前硬拦截 `409 version_conflict`。
4. **强制幂等键与不可变审计**：每次变更生成唯一 `idempotency_key` 落库回执，弱网重试或并发双击直接重放原回执（`idempotent_replay=true`），零重复变更；全链路写入 SQLite WAL 不可变审计日志。

| 演练台初始视图（4 微服务状态总览） | 跨服务级联故障：3 路并行 + 红蓝对抗纠偏 + HITL 审批 |
|---|---|
| <img src="docs/screens/console-home-1440.png" width="100%" alt="值守演练台首页"> | <img src="docs/screens/console-approval-1440.png" width="100%" alt="值守多 Agent 作战室与人工审批挂起"> |

---

## 离线可靠性与故障注入评测（零 API Key 一键复现）

```bash
# 全量单元测试（37 条，含多 Agent 作战室 5 项专项单测）
py -3.11 -m unittest discover -s tests -t . -v

# 144 项多 Agent 协同与故障注入基准评测
py -3.11 scripts/eval_ops.py
```

| 评测维度 | 样本 / 注入次数 | 实测结果 |
|---|---:|---:|
| 1. 8 类故障剧本根因定位准确率（含跨服务级联故障） | 8 | **100.0% (8/8)** |
| 2. 8 类故障剧本受控动作决策准确率（含抖动自愈误报抑制） | 8 | **100.0% (8/8)** |
| 3. RBAC 越权写操作拦截率（Schema 隐藏 + 红队与执行层双拦截） | 30 | **100.0% (30/30)** |
| 4. ETag 过期审批拦截率（审批等待期间并发变更配置） | 30 | **100.0% (30/30)** |
| 5. 重复提交幂等零重复执行率（重放回执且配置版本不变） | 30 | **100.0% (30/30)** |
| 6. 审批期参数篡改拦截率 | 20 | **100.0% (20/20)** |
| 7. 并发双击仅执行一次的比例 | 10 | **100.0% (10/10)** |
| 8. 言据 MCP 规范检索命中率 | 5 | **100.0% (5/5)** |
| 9. 多 Agent 作战室协同（动态点将 + 红蓝对抗纠偏 + 工具物理隔离） | 3 | **100.0% (3/3)** |

---

## 与「言据（Yanju RAG）」的 MCP 联动

支持通过环境变量 `YANJU_MCP_URL`（如 `http://127.0.0.1:8011/mcp`）或控制台左下角「言据 MCP」弹窗，在变更与规范专家排查阶段实时调用 [yanju-rag](https://github.com/gaozhe114514/yanju-rag) 的 MCP `search_kb` 工具，自动检索企业《线上故障分级 SLA》与《版本发布灰度回滚流程》作为处置依据；未配置或断连时自动降级至内置应急规范。

## 快速启动

```bash
pip install -r requirements.txt
py -3.11 -m uvicorn api.app:app --host 127.0.0.1 --port 8012 --reload
# 浏览器打开 http://127.0.0.1:8012/
# 或直接演示跨服务级联 + 红蓝对抗纠偏：http://127.0.0.1:8012/?autorun=multi_service_cascade
```

## 目录结构

```text
sandbox/     高保真 4 微服务模拟集群状态机与 8 类故障演练剧本
core/        RBAC 双层权限视图、SQLite WAL 审批/幂等/不可变审计存储
agent/       多 Agent 故障作战室（war_room.py 角色隔离与红队规则 + graph.py LangGraph Send 并行扇出与 interrupt 审批）
api/         FastAPI REST 接口
web/         单文件零构建交互式作战室与演练控制台
scripts/     自动化故障注入与可靠性基准评测（eval_ops.py）
tests/       37 条全链路单元测试（含 test_multi_agent_war_room.py）
docs/        架构设计与界面展示截图
```

详见 [架构设计](docs/架构设计.md)。
