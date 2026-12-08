# -*- coding: utf-8 -*-
"""值守（OpsCopilot）全链路单元测试。"""
import os
import sys
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agent.graph import OpsAgentRuntime
from agent.tools import OpsToolkit
from core.audit import AuditStore
from core.guard import ArgValidationError, validate_write_args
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


class TestApprovalLifecycleGuards(unittest.TestCase):
    """审批生命周期加固：参数闸门、TTL 失效、终态回放、并发双击防重。"""

    def setUp(self) -> None:
        self.cluster = SandboxCluster()
        self.store = AuditStore(":memory:")
        self.rt = OpsAgentRuntime(self.cluster, self.store)

    def tearDown(self) -> None:
        self.store.close()

    def _pending(self, scenario_id: str = "bad_release_slow_sql", actor_role: str = "sre"):
        sc = SCENARIO_BY_ID[scenario_id]
        inject_scenario(self.cluster, scenario_id)
        res = self.rt.start_incident(sc["alert_service"], sc["alert_message"], actor_role=actor_role)
        return res["pending_approval"]

    def test_edited_args_cannot_swap_target_service(self) -> None:
        apr = self._pending()
        dec = self.rt.decide_approval(
            apr["id"], "approve", actor_role="sre",
            edited_args={"service": "payment-service", "target_version": "v1.9.1"},
        )
        self.assertFalse(dec["result"]["ok"])
        self.assertEqual(dec["result"]["code"], "invalid_args")
        self.assertEqual(dec["result"]["field"], "service")
        # 订单服务不应被回滚，支付服务也不应被这单审批波及
        self.assertEqual(self.cluster.get_service("order-service").current_version, "v2.4.1")
        self.assertEqual(self.cluster.get_service("payment-service").current_version, "v1.9.2")
        self.assertEqual(dec["approval"]["status"], "pending")

    def test_invalid_rate_limit_is_rejected_then_retry_succeeds(self) -> None:
        apr = self._pending("traffic_spike_no_limit")
        bad = self.rt.decide_approval(apr["id"], "approve", actor_role="sre",
                                      edited_args={"service": "gateway-api", "max_qps": 999999})
        self.assertEqual(bad["result"]["code"], "invalid_args")
        self.assertEqual(bad["approval"]["status"], "pending")
        self.assertEqual(self.cluster.get_service("gateway-api").rate_limit_qps, 9000)

        ok = self.rt.decide_approval(apr["id"], "approve", actor_role="sre",
                                     edited_args={"service": "gateway-api", "max_qps": 1200})
        self.assertTrue(ok["result"]["ok"])
        self.assertEqual(self.cluster.get_service("gateway-api").rate_limit_qps, 1200)
        self.assertEqual(ok["approval"]["status"], "executed")
        self.assertEqual(ok["approval"]["tool_args"]["max_qps"], 1200)

    def test_rollback_version_must_be_known_and_not_current(self) -> None:
        apr = self._pending()
        unknown = self.rt.decide_approval(apr["id"], "approve", actor_role="sre",
                                          edited_args={"service": "order-service", "target_version": "v9.9.9"})
        self.assertEqual(unknown["result"]["code"], "invalid_args")
        self.assertEqual(self.cluster.get_service("order-service").current_version, "v2.4.1")

        same = self.rt.decide_approval(apr["id"], "approve", actor_role="sre",
                                       edited_args={"service": "order-service", "target_version": "v2.4.1"})
        self.assertEqual(same["result"]["code"], "invalid_args")
        self.assertEqual(self.cluster.get_service("order-service").current_version, "v2.4.1")

    def test_unknown_edited_field_is_rejected(self) -> None:
        apr = self._pending()
        dec = self.rt.decide_approval(
            apr["id"], "approve", actor_role="sre",
            edited_args={"service": "order-service", "target_version": "v2.4.0", "force": True},
        )
        self.assertEqual(dec["result"]["code"], "invalid_args")
        self.assertEqual(self.cluster.get_service("order-service").current_version, "v2.4.1")

    def test_terminal_approval_only_replays_original_conclusion(self) -> None:
        apr = self._pending()
        first = self.rt.decide_approval(apr["id"], "reject", actor_role="sre", note="先抓现场")
        self.assertEqual(first["approval"]["status"], "rejected")
        ver = self.cluster.get_service("order-service").config_version

        again = self.rt.decide_approval(apr["id"], "approve", actor_role="sre")
        self.assertFalse(again["result"]["ok"])
        self.assertTrue(again["result"].get("terminal"))
        self.assertEqual(again["result"]["code"], "rejected")
        self.assertEqual(again["approval"]["status"], "rejected")
        self.assertEqual(self.cluster.get_service("order-service").config_version, ver)

    def test_approval_expires_after_ttl(self) -> None:
        old = os.environ.get("OPS_APPROVAL_TTL_SECONDS")
        os.environ["OPS_APPROVAL_TTL_SECONDS"] = "1"
        try:
            apr = self._pending()
            time.sleep(1.15)
            dec = self.rt.decide_approval(apr["id"], "approve", actor_role="sre")
            self.assertEqual(dec["result"]["code"], "approval_expired")
            self.assertEqual(dec["approval"]["status"], "expired_timeout")
            self.assertEqual(self.cluster.get_service("order-service").current_version, "v2.4.1")
            self.assertEqual(dec["incident"]["status"], "expired_timeout")
        finally:
            if old is None:
                os.environ.pop("OPS_APPROVAL_TTL_SECONDS", None)
            else:
                os.environ["OPS_APPROVAL_TTL_SECONDS"] = old

    def test_sweep_marks_overdue_pending_approvals(self) -> None:
        apr = self._pending()
        expired = self.store.expire_due_approvals(now="2999-01-01T00:00:00Z")
        self.assertEqual([a["id"] for a in expired], [apr["id"]])
        self.assertEqual(self.store.get_approval(apr["id"])["status"], "expired_timeout")
        # 再扫一次不会重复处理
        self.assertEqual(self.store.expire_due_approvals(now="2999-01-01T00:00:00Z"), [])

    def test_concurrent_double_click_executes_only_once(self) -> None:
        apr = self._pending("traffic_spike_no_limit")
        ver_before = self.cluster.get_service("gateway-api").config_version

        def approve(_: int):
            return self.rt.decide_approval(apr["id"], "approve", actor_role="sre")

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(approve, [0, 1]))

        ok_count = sum(1 for r in results if r["result"].get("ok") and not r["result"].get("idempotent_replay"))
        replay_count = sum(1 for r in results if r["result"].get("idempotent_replay"))
        in_progress = sum(1 for r in results if r["result"].get("code") == "approval_in_progress")
        self.assertEqual(ok_count, 1, f"并发双击不得重复执行: {[r['result'] for r in results]}")
        self.assertEqual(replay_count + in_progress, 1, f"另一请求必须被幂等或并发保护拦下: {results}")
        self.assertEqual(self.cluster.get_service("gateway-api").config_version, ver_before + 1)
        self.assertEqual(self.store.get_approval(apr["id"])["status"], "executed")

    def test_approval_orphaned_after_restart_is_abandoned(self) -> None:
        apr = self._pending()
        # 新 runtime 模拟服务重启：共享同一 SQLite，但 MemorySaver 检查点是全新的
        restarted = OpsAgentRuntime(self.cluster, self.store)
        dec = restarted.decide_approval(apr["id"], "approve", actor_role="sre")
        self.assertEqual(dec["result"]["code"], "graph_state_lost")
        self.assertEqual(dec["approval"]["status"], "failed")
        self.assertEqual(dec["incident"]["status"], "graph_state_lost")
        self.assertEqual(self.cluster.get_service("order-service").current_version, "v2.4.1")

        # 再次决策只回放终态，不会无限重试恢复
        again = restarted.decide_approval(apr["id"], "approve", actor_role="sre")
        self.assertTrue(again["result"].get("terminal"))
        self.assertEqual(again["approval"]["status"], "failed")

    def test_incident_evidence_persists_runbook_and_logs(self) -> None:
        sc = SCENARIO_BY_ID["bad_release_slow_sql"]
        inject_scenario(self.cluster, sc["id"])
        res = self.rt.start_incident(sc["alert_service"], sc["alert_message"], actor_role="sre")
        inc = self.rt.store.get_incident(res["incident"]["id"])
        self.assertIn("runbook", inc["evidence"])
        self.assertIn(inc["evidence"]["runbook"]["source"], ("builtin-runbook", "yanju-mcp"))
        self.assertTrue(inc["evidence"]["logs"]["order-service"])


class TestWriteArgGuard(unittest.TestCase):
    """参数闸门本身的边界校验。"""

    def setUp(self) -> None:
        self.cluster = SandboxCluster()
        inject_scenario(self.cluster, "bad_release_slow_sql")

    def test_rate_limit_bounds(self) -> None:
        ok = validate_write_args("set_rate_limit", {"service": "gateway-api", "max_qps": "1500"}, self.cluster)
        self.assertEqual(ok["max_qps"], 1500)
        for bad in (99, 10001, "abc", True, None):
            with self.assertRaises(ArgValidationError):
                validate_write_args("set_rate_limit", {"service": "gateway-api", "max_qps": bad}, self.cluster)

    def test_unknown_tool_and_service_rejected(self) -> None:
        with self.assertRaises(ArgValidationError):
            validate_write_args("drop_database", {"service": "order-service"}, self.cluster)
        with self.assertRaises(ArgValidationError):
            validate_write_args("restart_service", {"service": "ghost"}, self.cluster)

    def test_locked_service_is_enforced(self) -> None:
        with self.assertRaises(ArgValidationError) as ctx:
            validate_write_args(
                "restart_service", {"service": "payment-service"}, self.cluster, locked_service="order-service"
            )
        self.assertEqual(ctx.exception.field, "service")


class TestYanjuMCPBridge(unittest.TestCase):
    """「言据」MCP 规范检索：真实 JSON-RPC 握手、命中与降级回退。"""

    def setUp(self) -> None:
        self._env_backup = {k: os.environ.get(k) for k in ("OPS_MCP_DEMO", "YANJU_MCP_URL", "YANJU_MCP_CMD")}
        os.environ.pop("YANJU_MCP_URL", None)
        os.environ.pop("YANJU_MCP_CMD", None)
        self.toolkit = None

    def tearDown(self) -> None:
        if self.toolkit is not None:
            self.toolkit.close()
        for key, value in self._env_backup.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    def test_mcp_search_kb_hit_returns_citations(self) -> None:
        os.environ["OPS_MCP_DEMO"] = "1"
        self.toolkit = OpsToolkit(SandboxCluster())
        rb = self.toolkit.query_runbook("order-service 发版后 5xx 错误率飙升，建议回滚")
        self.assertEqual(rb["source"], "yanju-mcp")
        self.assertEqual(rb["server"], "yanju-mock")
        self.assertEqual(rb["citations"][0]["doc_id"], "sla-p0-rollback")
        self.assertIn("回滚", rb["text"])

        status = self.toolkit.mcp_status()
        self.assertTrue(status["configured"])
        self.assertTrue(status["connected"])
        self.assertEqual(status["server"], "yanju-mock")

    def test_mcp_traffic_topic_hits_rate_limit_doc(self) -> None:
        os.environ["OPS_MCP_DEMO"] = "1"
        self.toolkit = OpsToolkit(SandboxCluster())
        rb = self.toolkit.query_runbook("网关 QPS 洪峰 5800 需要限流")
        self.assertEqual(rb["citations"][0]["doc_id"], "sla-traffic-limit")

    def test_unreachable_mcp_degrades_to_builtin(self) -> None:
        os.environ["YANJU_MCP_CMD"] = str(ROOT / "mcp_servers" / "no_such_server.exe")
        self.toolkit = OpsToolkit(SandboxCluster())
        rb = self.toolkit.query_runbook("rollback")
        self.assertEqual(rb["source"], "builtin-runbook")
        self.assertTrue(rb.get("degraded"))
        self.assertTrue(rb.get("degrade_reason"))

    def test_default_env_uses_builtin_without_mcp(self) -> None:
        self.toolkit = OpsToolkit(SandboxCluster())
        rb = self.toolkit.query_runbook("restart")
        self.assertEqual(rb["source"], "builtin-runbook")
        self.assertFalse(self.toolkit.mcp_status()["configured"])


if __name__ == "__main__":
    unittest.main()
