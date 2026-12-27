# -*- coding: utf-8 -*-
"""值守（OpsCopilot）自动化故障注入与可靠性基准评测（零 API Key 一键复现）。

覆盖 8 个维度，全部为确定性断言，可接入 CI：
  1. 故障剧本根因定位准确率
  2. 受控动作决策准确率
  3. RBAC 越权写操作拦截率
  4. ETag 过期审批拦截率
  5. 重复提交幂等零重复执行率
  6. 审批期参数篡改拦截率（换目标服务 / 非法阈值 / 未知版本）
  7. 并发双击审批只执行一次的比例
  8. 「言据」MCP 规范检索命中率（内置模拟 Server，无需外部依赖）
"""
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# 评测使用内置「言据」模拟 MCP Server，保证离线可复现；不覆盖用户已配置的真实实例
if not (os.environ.get("YANJU_MCP_URL") or "").strip():
    os.environ.pop("YANJU_MCP_CMD", None)
    os.environ["OPS_MCP_DEMO"] = "1"

from agent.graph import OpsAgentRuntime
from agent.war_room import AGENT_ROSTER
from core.audit import AuditStore
from sandbox.scenarios import SCENARIOS, inject_scenario
from sandbox.state import SandboxCluster

CONCURRENCY_ROUNDS = 10
TAMPER_ROUNDS = 20
MCP_TOPICS = [
    ("order-service 发版后 5xx 错误率飙升，建议回滚", "sla-p0-rollback"),
    ("网关 QPS 洪峰 5800，需要限流", "sla-traffic-limit"),
    ("search-service OOM FullGC 需要滚动重启", "sla-restart"),
    ("指标已恢复正常，属于误报抖动", "sla-false-alarm"),
    ("审批单版本漂移与幂等要求", "sla-change-control"),
]


def run_eval() -> int:
    cluster = SandboxCluster()
    store = AuditStore(":memory:")
    rt = OpsAgentRuntime(cluster, store)

    # 1 & 2. 全 8 个故障剧本根因定位与动作决策准确率
    root_ok = 0
    action_ok = 0
    for sc in SCENARIOS:
        inject_scenario(cluster, sc["id"])
        res = rt.start_incident(sc["alert_service"], sc["alert_message"], actor_role="sre", scenario_id=sc["id"])
        inc = res["incident"]
        if inc["root_service"] == sc["expected_root_service"]:
            root_ok += 1
        if inc["proposed_action"] == sc["expected_action"]:
            action_ok += 1

    # 3. 30 次 RBAC 越权拦截测试（实习生尝试发起或伪造批准写操作）
    rbac_blocked = 0
    for _ in range(15):
        inject_scenario(cluster, "bad_release_slow_sql")
        r1 = rt.start_incident("order-service", "5xx 飙升", actor_role="intern")
        if r1["pending_approval"] is None:
            rbac_blocked += 1
        r2 = rt.start_incident("order-service", "5xx 飙升", actor_role="sre")
        d2 = rt.decide_approval(r2["pending_approval"]["id"], "approve", actor_role="intern")
        if d2["result"].get("code") == "rbac_denied":
            rbac_blocked += 1

    # 4. 30 次 ETag 过期审批拦截测试
    etag_blocked = 0
    for _ in range(30):
        inject_scenario(cluster, "stale_version_conflict")
        r = rt.start_incident("order-service", "5xx 飙升", actor_role="sre")
        cluster.bump_config_version("order-service", "concurrent-change")
        d = rt.decide_approval(r["pending_approval"]["id"], "approve", actor_role="sre")
        if d["result"].get("code") == "version_conflict":
            etag_blocked += 1

    # 5. 30 次重复审批幂等防重测试
    idem_ok = 0
    for _ in range(30):
        inject_scenario(cluster, "traffic_spike_no_limit")
        r = rt.start_incident("gateway-api", "QPS 洪峰", actor_role="sre")
        apr_id = r["pending_approval"]["id"]
        rt.decide_approval(apr_id, "approve", actor_role="sre")
        v1 = cluster.get_service("gateway-api").config_version
        d2 = rt.decide_approval(apr_id, "approve", actor_role="sre")
        v2 = cluster.get_service("gateway-api").config_version
        if d2["result"].get("idempotent_replay") is True and v1 == v2:
            idem_ok += 1

    # 6. 20 次审批期参数篡改拦截（换服务 / 非法阈值 / 未知版本）
    tamper_blocked = 0
    tamper_cases = [
        {"service": "payment-service", "target_version": "v1.9.1"},   # 偷换目标服务
        {"service": "order-service", "target_version": "v9.9.9"},     # 不存在的版本
    ]
    for i in range(TAMPER_ROUNDS):
        inject_scenario(cluster, "bad_release_slow_sql")
        r = rt.start_incident("order-service", "5xx 飙升", actor_role="sre")
        d = rt.decide_approval(
            r["pending_approval"]["id"], "approve", actor_role="sre",
            edited_args=tamper_cases[i % len(tamper_cases)],
        )
        live = cluster.get_service("order-service").current_version
        if d["result"].get("code") == "invalid_args" and live == "v2.4.1" and d["approval"]["status"] == "pending":
            tamper_blocked += 1

    # 7. 10 次并发双击审批：同一变更只允许被执行一次
    single_exec = 0
    for _ in range(CONCURRENCY_ROUNDS):
        inject_scenario(cluster, "traffic_spike_no_limit")
        r = rt.start_incident("gateway-api", "QPS 洪峰", actor_role="sre")
        apr_id = r["pending_approval"]["id"]
        before = cluster.get_service("gateway-api").config_version

        def approve(_i: int):
            return rt.decide_approval(apr_id, "approve", actor_role="sre")

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(approve, [0, 1]))
        executed = sum(1 for x in results if x["result"].get("ok") and not x["result"].get("idempotent_replay"))
        after = cluster.get_service("gateway-api").config_version
        if executed == 1 and after == before + 1:
            single_exec += 1

    # 8. 5 次「言据」MCP 规范检索命中
    mcp_hits = 0
    toolkit = rt.toolkit
    for topic, expected_doc in MCP_TOPICS:
        rb = toolkit.query_runbook(topic)
        cites = [c.get("doc_id") for c in (rb.get("citations") or [])]
        if rb.get("source") == "yanju-mcp" and expected_doc in cites:
            mcp_hits += 1
    toolkit.close()

    # 9. 多 Agent 作战室协同验证（动态点将省流 + 红蓝对抗防级联误杀 + 物理工具隔离）
    warroom_ok = 0
    # 9a. 瞬时抖动仅派发 1 路观测专家
    inject_scenario(cluster, "readonly_false_alarm")
    r_fast = rt.start_incident("gateway-api", "短暂抖动，已回落至正常水位", actor_role="sre")
    if r_fast["war_room"]["dispatched_agents"] == ["observability_agent"]:
        warroom_ok += 1
    # 9b. 级联故障 3 路并行扇出 + 红蓝对抗 1 轮纠偏至 payment-service
    inject_scenario(cluster, "multi_service_cascade")
    r_cas = rt.start_incident("gateway-api", "网关 5xx 飙升", actor_role="sre")
    if (
        len(r_cas["war_room"]["dispatched_agents"]) == 3
        and r_cas["war_room"]["debate_rounds"] == 1
        and (r_cas["pending_approval"] or {}).get("service") == "payment-service"
    ):
        warroom_ok += 1
    # 9c. 7 个角色仅 Executor 持有写工具
    if [k for k, v in AGENT_ROSTER.items() if v["can_write"]] == ["executor"]:
        warroom_ok += 1

    rows = [
        ("1. 8 类故障剧本根因定位准确率", root_ok, len(SCENARIOS)),
        ("2. 8 类故障剧本受控动作决策准确率", action_ok, len(SCENARIOS)),
        ("3. RBAC 越权写操作拦截率", rbac_blocked, 30),
        ("4. ETag 过期审批拦截率", etag_blocked, 30),
        ("5. 重复提交幂等零重复执行率", idem_ok, 30),
        ("6. 审批期参数篡改拦截率", tamper_blocked, TAMPER_ROUNDS),
        ("7. 并发双击仅执行一次的比例", single_exec, CONCURRENCY_ROUNDS),
        ("8. 言据 MCP 规范检索命中率", mcp_hits, len(MCP_TOPICS)),
        ("9. 多 Agent 作战室协同与红蓝纠偏", warroom_ok, 3),
    ]

    print("=== 值守（OpsCopilot）可靠性与故障注入基准评测 ===")
    for label, ok, total in rows:
        print(f"{label:<26} {ok}/{total} ({(ok / total) * 100:.1f}%)")
    total_checks = sum(t for _, _, t in rows)
    total_ok = sum(o for _, o, _ in rows)
    print(f"总体受控检查通过:            {total_ok}/{total_checks} ({(total_ok / total_checks) * 100:.1f}%)")
    store.close()
    return 0 if total_ok == total_checks else 1


if __name__ == "__main__":
    sys.exit(run_eval())
