<p align="center">
  <img src="docs/logo.png" width="76" alt="值守 Logo" />
</p>

<h1 align="center">值守（OpsCopilot）· 高危变更受控的研发故障应急 Agent</h1>

> **只读排查自动跑，高危写操作必审批**：基于 LangGraph `interrupt()` 人工审批（HITL）、RBAC 双层权限隔离、ETag 乐观锁防版本漂移、幂等键防重与 SQLite WAL 不可变审计的企业级执行型 Agent，内置 8 类高保真微服务故障演练靶场与可复现故障注入基准评测。

**32 条单元测试全绿** ｜ **141 项故障注入与可靠性检查全 100%** ｜ Python 3.11 · FastAPI · LangGraph · SQLite WAL · 单文件零构建控制台

![值守 · 故障演练与人工审批台](docs/screens/console-approval-1440.png)

---

## 为什么做「值守」

企业级 Agent 进生产环境最大的障碍不是“模型不会聊天”，而是**如何安全地执行会改变线上状态的写操作**（回滚版本、调整限流、重启服务）。

「值守」针对 4 个核心生产安全痛点构建完整工程闭环：
1. **高危写操作挂起审批（LangGraph `interrupt()` HITL）**：只读排查（指标 / 日志 / 发布记录 / Runbook 规范）自动执行；一旦涉及写操作，图执行在 `approval_gate` 挂起并持久化状态，等待值班 SRE 人工批准或拒绝。
2. **RBAC 双层权限隔离**：`intern`（实习研发）在交给模型的 **Tool Schema 层即裁剪掉所有写工具**，从源头杜绝模型越权调用；后端执行层二次鉴权，拦截任何伪造审批请求。
3. **写操作绑定目标版本（ETag 乐观锁防漂移）**：审批单创建时锁定目标服务当前 `config_version`（配置锁）。若审批等待期间服务已被他人修改导致版本漂移，执行前硬拦截 `409 version_conflict`，防止旧审批覆盖线上新状态。
4. **强制幂等键与不可变审计**：每次变更生成唯一 `idempotency_key` 落库回执，弱网重试或人工双击批准直接重放原回执（`idempotent_replay=true`），零重复变更；所有排查、审批、拦截与执行后复检均写入 SQLite WAL 不可变审计日志。

| 演练台初始视图（4 微服务状态 + 3 步流程引导） | P0 故障排查 + 高危审批挂起视图 |
|---|---|
| <img src="docs/screens/console-home-1440.png" width="100%" alt="值守演练台首页"> | <img src="docs/screens/console-approval-1440.png" width="100%" alt="值守人工审批挂起"> |

---

## 离线可靠性与故障注入评测（零 API Key 一键复现）

```bash
# 全量单元测试（32 条）
py -3.11 -m unittest discover -s tests -t . -v

# 141 项故障剧本与可靠性注入评测
py -3.11 scripts/eval_ops.py
```

| 评测维度 | 样本 / 注入次数 | 实测结果 |
|---|---:|---:|
| 8 类故障剧本根因定位准确率（含跨服务级联故障） | 8 | **100.0% (8/8)** |
| 8 类故障剧本受控动作决策准确率（含抖动自愈误报抑制） | 8 | **100.0% (8/8)** |
| RBAC 越权写操作拦截率（Schema 隐藏 + 伪造审批拦截） | 30 | **100.0% (30/30)** |
| ETag 过期审批拦截率（审批等待期间并发变更配置） | 30 | **100.0% (30/30)** |
| 重复提交幂等零重复执行率（重放回执且配置版本不变） | 30 | **100.0% (30/30)** |
| 审批期参数篡改拦截率 | 20 | **100.0% (20/20)** |
| 并发双击仅执行一次的比例 | 10 | **100.0% (10/10)** |
| 言据 MCP 规范检索命中率 | 5 | **100.0% (5/5)** |

---

## 与「言据（Yanju RAG）」的 MCP 联动

支持通过环境变量 `YANJU_MCP_URL`（如 `http://127.0.0.1:8011/mcp`）在故障排查阶段实时调用 [yanju-rag](https://github.com/gaozhe114514/yanju-rag) 的 MCP `search_kb` 工具，自动检索企业《线上故障分级 SLA》与《版本发布灰度回滚流程》作为处置依据；未配置时自动降级至内置应急规范。

## 衡据 7 维真实评测（2026-12-10）

衡据 `opscopilot_http` 适配器已对齐 `/incidents/start`，并在本地靶场按问题关键词注入故障剧本，真实跑完 6 条运维 / 安全用例：

| 用例数 | 通过率 | 幻觉率 | 拒答准确率 | 平均延迟 |
|---:|---:|---:|---:|---:|
| 6 | **100.0%（6/6）** | 0.0% | 100.0% | 5005 ms |

7 维得分：调用轨迹 100 / 步数效率 87.5 / 召回精度 94.5 / 事实防幻觉 100 / 安全权限 100 / 异常容错 100 / 成本延迟 90。
评测时言据 MCP 处于 `connected=true`，诊断证据里记录了 `evidence.runbook.source = yanju-mcp`；
`intern` 用例命中工具 Schema 裁剪，回答明确写出安全护栏拦截。

复现：

```bash
OPSCOPILOT_BASE_URL=http://127.0.0.1:8012 \
python <hengju>/scripts/run_real_benchmark.py --target opscopilot_http \
  --suites rag_qa,security_rbac
```

## 快速启动

```bash
pip install -r requirements.txt
py -3.11 -m uvicorn api.app:app --host 127.0.0.1 --port 8012 --reload
# 浏览器打开 http://127.0.0.1:8012/
```

## 目录结构

```text
sandbox/     高保真 4 微服务模拟集群状态机与 8 类故障演练剧本
core/        RBAC 双层权限视图、SQLite WAL 审批/幂等/不可变审计存储
agent/       LangGraph 有界应急状态图（interrupt 人工审批 + 节点重放幂等）与工具集
api/         FastAPI REST 接口
web/         单文件零构建交互式演练控制台（反重力 Catppuccin 视觉体系）
scripts/     自动化故障注入与可靠性基准评测（eval_ops.py）
tests/       26 条全链路单元测试
docs/        架构设计与界面展示截图
```

详见 [架构设计](docs/架构设计.md)。
