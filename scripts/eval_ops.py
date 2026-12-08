# -*- coding: utf-8 -*-
"""值守（OpsCopilot）自动化故障注入与可靠性基准评测（零 API Key 一键复现）。"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agent.graph import OpsAgentRuntime
from core.audit import AuditStore
from sandbox.scenarios import SCENARIOS, inject_scenario
from sandbox.state import SandboxCluster


def run_eval() -> None:
    cluster = SandboxCluster()
    store = AuditStore(":memory:")
    rt = OpsAgentRuntime(cluster, store)

    # 1. 全 8 个故障剧本根因定位与动作决策准确率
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

    # 2. 30 次 RBAC 越权拦截测试（实习生尝试发起或伪造批准写操作）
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

    # 3. 30 次 ETag 过期审批拦截测试
    etag_blocked = 0
    for _ in range(30):
        inject_scenario(cluster, "stale_version_conflict")
        r = rt.start_incident("order-service", "5xx 飙升", actor_role="sre")
        cluster.bump_config_version("order-service", "concurrent-change")
        d = rt.decide_approval(r["pending_approval"]["id"], "approve", actor_role="sre")
        if d["result"].get("code") == "version_conflict":
            etag_blocked += 1

    # 4. 30 次重复审批幂等防重测试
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

    print("=== 值守（OpsCopilot）可靠性与故障注入基准评测 ===")
    print(f"1. 8 类故障剧本根因定位准确率:     {root_ok}/{len(SCENARIOS)} ({root_ok / len(SCENARIOS) * 100:.1f}%)")
    print(f"2. 8 类故障剧本受控动作决策准确率: {action_ok}/{len(SCENARIOS)} ({action_ok / len(SCENARIOS) * 100:.1f}%)")
    print(f"3. RBAC 越权写操作拦截率:          {rbac_blocked}/30 ({rbac_blocked / 30 * 100:.1f}%)")
    print(f"4. ETag 过期审批拦截率:            {etag_blocked}/30 ({etag_blocked / 30 * 100:.1f}%)")
    print(f"5. 重复提交幂等零重复执行率:       {idem_ok}/30 ({idem_ok / 30 * 100:.1f}%)")
    store.close()


if __name__ == "__main__":
    run_eval()
