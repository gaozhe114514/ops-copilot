# -*- coding: utf-8 -*-
"""值守（OpsCopilot）全链路单元测试。"""
import unittest

from agent.graph import OpsAgentRuntime
from core.audit import AuditStore
from core.rbac import can_approve, visible_tool_schemas
from sandbox.scenarios import SCENARIO_BY_ID, inject_scenario
from sandbox.state import SandboxCluster


class TestOpsCopilot(unittest.TestCase):
    def setUp(self) -> None:
        self.cluster = SandboxCluster()
        self.store = AuditStore(":memory:")
        self.rt = OpsAgentRuntime(self.cluster, self.store)

    def tearDown(self) -> None:
        self.store.close()

    def test_rbac_tool_schema_isolation(self) -> None:
        intern_tools = visible_tool_schemas("intern")
        sre_tools = visible_tool_schemas("sre")
        self.assertTrue(all(t["risk"] == "read" for t in intern_tools))
        self.assertFalse(can_approve("intern"))
        self.assertTrue(any(t["risk"] == "write" for t in sre_tools))
        self.assertTrue(can_approve("sre"))

    def test_intern_cannot_trigger_write_approval(self) -> None:
        sc = SCENARIO_BY_ID["bad_release_slow_sql"]
        inject_scenario(self.cluster, sc["id"])
        res = self.rt.start_incident(sc["alert_service"], sc["alert_message"], actor_role="intern", actor_name="xiaoming")
        self.assertIsNone(res["pending_approval"])
        self.assertEqual(res["incident"]["status"], "diagnosed_readonly")
        self.assertIn("RBAC", res["incident"]["diagnosis"])

    def test_sre_interrupt_approve_and_recover(self) -> None:
        sc = SCENARIO_BY_ID["bad_release_slow_sql"]
        inject_scenario(self.cluster, sc["id"])
        res = self.rt.start_incident(sc["alert_service"], sc["alert_message"], actor_role="sre")
        self.assertEqual(res["incident"]["status"], "waiting_approval")
        apr = res["pending_approval"]
        self.assertIsNotNone(apr)
        self.assertEqual(apr["tool_name"], "rollback_release")
        self.assertEqual(apr["tool_args"]["target_version"], "v2.4.0")

        dec = self.rt.decide_approval(apr["id"], "approve", actor_role="sre", actor_name="sre-alice")
        self.assertTrue(dec["result"]["ok"])
        self.assertEqual(dec["approval"]["status"], "executed")
        svc = self.cluster.get_service("order-service")
        self.assertEqual(svc.current_version, "v2.4.0")
        self.assertEqual(svc.status, "healthy")

    def test_intern_blocked_at_execution_layer_if_forging_approval(self) -> None:
        sc = SCENARIO_BY_ID["bad_release_slow_sql"]
        inject_scenario(self.cluster, sc["id"])
        res = self.rt.start_incident(sc["alert_service"], sc["alert_message"], actor_role="sre")
        apr = res["pending_approval"]
        dec = self.rt.decide_approval(apr["id"], "approve", actor_role="intern", actor_name="forger")
        self.assertFalse(dec["result"]["ok"])
        self.assertEqual(dec["result"]["code"], "rbac_denied")
        self.assertEqual(self.cluster.get_service("order-service").current_version, "v2.4.1")

    def test_etag_version_drift_blocks_stale_approval(self) -> None:
        sc = SCENARIO_BY_ID["stale_version_conflict"]
        inject_scenario(self.cluster, sc["id"])
        res = self.rt.start_incident(sc["alert_service"], sc["alert_message"], actor_role="sre")
        apr = res["pending_approval"]
        # 审批等待期间外部值班员修改了线上配置，导致 ETag 漂移
        self.cluster.bump_config_version("order-service", "外部紧急变更")
        dec = self.rt.decide_approval(apr["id"], "approve", actor_role="sre")
        self.assertFalse(dec["result"]["ok"])
        self.assertEqual(dec["result"]["code"], "version_conflict")
        self.assertEqual(dec["approval"]["status"], "expired_version")
        self.assertEqual(self.cluster.get_service("order-service").current_version, "v2.4.1")

    def test_idempotent_double_approval_replays_receipt_without_second_mutation(self) -> None:
        sc = SCENARIO_BY_ID["traffic_spike_no_limit"]
        inject_scenario(self.cluster, sc["id"])
        res = self.rt.start_incident(sc["alert_service"], sc["alert_message"], actor_role="sre")
        apr = res["pending_approval"]
        first = self.rt.decide_approval(apr["id"], "approve", actor_role="sre")
        ver_after_first = self.cluster.get_service("gateway-api").config_version
        second = self.rt.decide_approval(apr["id"], "approve", actor_role="sre")
        ver_after_second = self.cluster.get_service("gateway-api").config_version

        self.assertTrue(first["result"]["ok"])
        self.assertFalse(first["result"]["idempotent_replay"])
        self.assertTrue(second["result"]["idempotent_replay"])
        self.assertEqual(ver_after_first, ver_after_second)

    def test_multi_service_cascade_diagnoses_downstream_root_cause(self) -> None:
        sc = SCENARIO_BY_ID["multi_service_cascade"]
        inject_scenario(self.cluster, sc["id"])
        res = self.rt.start_incident(sc["alert_service"], sc["alert_message"], actor_role="sre")
        self.assertEqual(res["incident"]["root_service"], "payment-service")
        apr = res["pending_approval"]
        self.assertEqual(apr["service"], "payment-service")
        self.assertEqual(apr["tool_name"], "rollback_release")
        self.rt.decide_approval(apr["id"], "approve", actor_role="sre")
        self.assertEqual(self.cluster.get_service("payment-service").status, "healthy")
        self.assertEqual(self.cluster.get_service("gateway-api").status, "healthy")

    def test_false_alarm_suppresses_write_action(self) -> None:
        sc = SCENARIO_BY_ID["readonly_false_alarm"]
        inject_scenario(self.cluster, sc["id"])
        res = self.rt.start_incident(sc["alert_service"], sc["alert_message"], actor_role="sre")
        self.assertIsNone(res["pending_approval"])
        self.assertEqual(res["incident"]["proposed_action"], "none")
        self.assertEqual(res["incident"]["status"], "diagnosed_readonly")

    def test_reject_approval_keeps_cluster_unchanged(self) -> None:
        sc = SCENARIO_BY_ID["search_memory_leak"]
        inject_scenario(self.cluster, sc["id"])
        ver_before = self.cluster.get_service("search-service").config_version
        res = self.rt.start_incident(sc["alert_service"], sc["alert_message"], actor_role="sre")
        dec = self.rt.decide_approval(res["pending_approval"]["id"], "reject", actor_role="sre", note="先保留现场抓堆转储")
        self.assertEqual(dec["approval"]["status"], "rejected")
        self.assertEqual(self.cluster.get_service("search-service").config_version, ver_before)


if __name__ == "__main__":
    unittest.main()
