# -*- coding: utf-8 -*-
"""多 Agent 故障作战室（Multi-Agent War Room）核心特性单元测试。

覆盖：
1. 动态点将路由（简单抖动快速通道 vs 级联故障全员扇出）
2. LangGraph Send 并行扇出与共享黑板聚合
3. 红蓝对抗辩论闭环（级联误杀拦截 -> 驳回 -> 蓝方修正 -> 红队放行）
4. 按角色物理工具隔离（最小权限原则：仅 Executor 持有写工具）
5. 安全红队 RBAC 权限红线硬拦截
"""
import unittest

from agent.graph import OpsAgentRuntime
from agent.war_room import AGENT_ROSTER
from core.audit import AuditStore
from sandbox.scenarios import inject_scenario
from sandbox.state import SandboxCluster


class MultiAgentWarRoomTest(unittest.TestCase):
    def setUp(self) -> None:
        self.cluster = SandboxCluster()
        self.store = AuditStore(":memory:")
        self.rt = OpsAgentRuntime(self.cluster, self.store)

    def tearDown(self) -> None:
        self.rt.toolkit.close()
        self.store.close()

    def test_dynamic_routing_fast_path_for_false_alarm(self) -> None:
        """简单瞬时抖动：指挥官仅派发观测专家 1 路，不拉起变更与拓扑专家。"""
        inject_scenario(self.cluster, "readonly_false_alarm")
        res = self.rt.start_incident("gateway-api", "短暂波动告警，已回落至正常水位", actor_role="sre")
        wr = res["war_room"]
        self.assertEqual(wr["dispatched_agents"], ["observability_agent"])
        self.assertEqual(wr["debate_rounds"], 0)
        self.assertEqual(wr["red_team_verdict"], "readonly_pass")
        self.assertIsNone(res["pending_approval"])
        self.assertEqual(res["incident"]["status"], "diagnosed_readonly")

    def test_parallel_fanout_and_shared_blackboard_for_cascade(self) -> None:
        """跨服务级联故障：指挥官通过 Send 并行扇出 3 路专家，并写入共享黑板。"""
        inject_scenario(self.cluster, "multi_service_cascade")
        res = self.rt.start_incident(
            "gateway-api", "网关 5xx 飙升 14%，疑似下游依赖超载", actor_role="sre"
        )
        wr = res["war_room"]
        ev = res["incident"]["evidence"]
        self.assertEqual(
            sorted(wr["dispatched_agents"]),
            ["change_runbook_agent", "observability_agent", "topology_agent"],
        )
        self.assertIn("topology", ev)
        self.assertEqual(ev["topology"].get("suspected_root"), "payment-service")
        self.assertGreaterEqual(ev["parallel_stats"]["agents_dispatched"], 3)

    def test_red_team_adversarial_debate_prevents_cascade_mistarget(self) -> None:
        """红蓝对抗辩论：蓝方首轮误指向 gateway-api，红队驳回打回，蓝方二轮修正至 payment-service。"""
        inject_scenario(self.cluster, "multi_service_cascade")
        res = self.rt.start_incident(
            "gateway-api", "网关入口报错飙升", actor_role="sre"
        )
        wr = res["war_room"]
        self.assertEqual(wr["debate_rounds"], 1)
        self.assertEqual(wr["red_team_verdict"], "pass")

        msgs = wr["messages"]
        proposer_msgs = [m for m in msgs if m["agent_id"] == "proposer"]
        red_msgs = [m for m in msgs if m["agent_id"] == "red_team"]
        self.assertEqual(len(proposer_msgs), 2)
        self.assertEqual(len(red_msgs), 2)
        self.assertEqual(red_msgs[0]["verdict"], "revise")
        self.assertIn("防级联误杀", red_msgs[0]["content"])
        self.assertEqual(red_msgs[1]["verdict"], "pass")

        # 最终审批单必须精准指向真实下游根因 payment-service
        apr = res["pending_approval"]
        self.assertIsNotNone(apr)
        self.assertEqual(apr["service"], "payment-service")
        self.assertEqual(apr["tool_name"], "rollback_release")

    def test_strict_per_agent_tool_isolation(self) -> None:
        """物理工具隔离：7 个角色中仅 Executor 持有写权限，其余 6 个角色严禁持有写工具。"""
        write_tools = {"rollback_release", "set_rate_limit", "restart_service"}
        writers = [k for k, v in AGENT_ROSTER.items() if v["can_write"]]
        self.assertEqual(writers, ["executor"])
        for role_id, meta in AGENT_ROSTER.items():
            if role_id == "executor":
                self.assertEqual(set(meta["allowed_tools"]), write_tools)
            else:
                self.assertFalse(set(meta["allowed_tools"]) & write_tools, f"{role_id} 不应持有写工具")

    def test_red_team_rbac_hard_block(self) -> None:
        """安全红队 RBAC 硬拦截：实习生角色直接被红队拦截并降级只读，不生成审批单。"""
        inject_scenario(self.cluster, "bad_release_slow_sql")
        res = self.rt.start_incident("order-service", "5xx 飙升", actor_role="intern")
        wr = res["war_room"]
        self.assertEqual(wr["red_team_verdict"], "blocked_rbac")
        self.assertIsNone(res["pending_approval"])
        self.assertEqual(res["incident"]["status"], "diagnosed_readonly")


if __name__ == "__main__":
    unittest.main()
