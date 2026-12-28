# 值守（OpsCopilot）v2.0 项目进度与收尾记录

更新日期：2026-12-28

## 已完成项

1. **真实 HTTP 监测闭环（只读）**
   - 后台周期调度器（`monitoring/scheduler.py`），FastAPI `lifespan` 托管、SQLite 租约防重、重启后自动恢复启用的服务，不依赖浏览器页面打开。
   - 异步 HTTP 探活（`monitoring/probe.py`），不跟随重定向、默认拦截未放行私网地址、区分超时/连接失败/状态码不符/缓慢。
   - 统一事件生命周期与去重（`incidents/manager.py`）：连续失败自动建单、同一持续故障去重、观察恢复期、恢复失败回退、连续成功自动标为已恢复。
   - 真实环境严格只读：不伪造慢 SQL/OOM/发布根因，不混入模拟指标，不提供线上变更执行按钮。
2. **故障演练与多 Agent 作战室（受控写操作）**
   - 7 角色 LangGraph 状态图（`agent/graph.py` + `agent/war_room.py`）：动态点将、`Send` 并行扇出、共享证据黑板、蓝方 × 安全红队对抗纠偏（防级联误杀）。
   - 四重护栏：LangGraph `interrupt()` 人工审批（SQLite Checkpoint 支持重启恢复）、RBAC 双层防线、ETag 乐观锁防版本漂移、参数闸门、强幂等回执与并发双击保护、演练重置自动作废旧审批。
3. **七视图原生零构建工作台与本轮收尾修复**
   - 修复 `core/present.py` 中 `RBAC 权限红线` 翻译为 `角色权限 权限红线` 的重复措辞，并补齐 `tests/test_v2_api.py` 对原始诊断与中文标签的双重校验（69/69 全绿）。
   - 优化 `web/assets/app-incidents.js` 事件详情页首屏：在「事件概览」直出安全红队关键纠偏摘要与跳转链接，默认折叠事件时间线避免撑爆首屏；审批执行后右侧面板立即展示执行前后复检指标对比（错误率 / P99 / 状态）。
   - 同步更新 `README.md`、`docs/架构设计.md` 并新增本进度文件。

## 验证命令与本轮实测结果

```powershell
# 单元测试：69/69 通过
& E:\venvs\yanju311\Scripts\python.exe -m unittest discover -s tests -t . -v

# 故障注入基准评测：144/144 (100.0%) 通过
& E:\venvs\yanju311\Scripts\python.exe scripts/eval_ops.py

# Chrome 端到端浏览器验收：54/54 通过，0 失败（桌面 1440×900 + 手机 390×844）
& E:\venvs\yanju311\Scripts\python.exe scripts/verify_v2_e2e.py
```

截图输出位置：`data/v2_shots/`（含 `report.json` 与保留的对照文件 `report_prev.json`，按仓库规范不提交）。

## 未实测 / 限制说明

- **外部飞书群 Webhook 与外部真实 LLM API**：依赖管理员环境变量（`OPS_FEISHU_WEBHOOK`、`OPS_LLM_API_KEY`），本轮仅在本地隔离环境用模拟接收端与未配置密钥分支验证，未向外部发消息或消耗外部模型额度。
- **真实监测数据源**：当前仅接入真实 HTTP/HTTPS 健康检查，尚未接入真实日志中心、APM 或发布系统；真实诊断已按此边界做诚实声明。
- **未提交截图保留**：工作区原有未提交修改的 `docs/screens/console-home-1440.png` 与 `docs/screens/console-approval-1440.png` 已原样保留，未覆盖或提交。

## 下一步可选方向

1. 在本地服务启动后，将你自己的「言据」健康检查地址（如公网 `http://101.42.26.64/health`）添加到「服务监测」，并按需在「系统设置 → 知识库」接入真实言据 MCP。
2. 若需要公网演示 v2.0，可用最新 `data/v2_shots/` 中的关键截图替换 `docs/screens/` 并单独提交。
