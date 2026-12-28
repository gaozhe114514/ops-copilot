# -*- coding: utf-8 -*-
"""v2.0 API 验收测试：真实监测接口、事件详情、审批恢复、演练重置、系统设置、审计脱敏。"""
import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from api.app import create_app
from core import guard, planner
from tests.support import ControlledTarget, MiniOpenAIServer, WebhookReceiver

ENV_KEYS = (
    "OPS_MONITOR_ALLOW_PRIVATE", "OPS_MONITOR_ALLOWED_HOSTS", "OPS_FEISHU_WEBHOOK",
    "OPS_LLM_MODE", "OPS_LLM_API_KEY", "OPS_LLM_MODEL", "OPS_LLM_BASE_URL",
    "OPS_MCP_DEMO", "YANJU_MCP_URL", "YANJU_MCP_CMD", "YANJU_MCP_TOKEN",
    "OPS_APPROVAL_TTL_SECONDS", "OPS_MONITOR_TICK",
)


def _parse(iso: str) -> datetime:
    return datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


class _ApiBase(unittest.TestCase):
    def setUp(self) -> None:
        self._env = {k: os.environ.get(k) for k in ENV_KEYS}
        for k in ENV_KEYS:
            os.environ.pop(k, None)
        os.environ["OPS_MONITOR_ALLOW_PRIVATE"] = "1"
        os.environ["OPS_MONITOR_TICK"] = "3600"  # 接口测试用手动 check-now，避免后台调度引入时序抖动
        guard.set_runtime_approval_ttl(None)
        planner.set_runtime_config(None)
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "api_test.db")

    def tearDown(self) -> None:
        guard.set_runtime_approval_ttl(None)
        planner.set_runtime_config(None)
        for k, v in self._env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self.tmp.cleanup()

    def client(self, db: str = ""):
        return TestClient(create_app(db or self.db))

    def drill(self, c: TestClient, scenario_id: str, role: str = "sre", name: str = "值班 SRE"):
        r = c.post("/api/drill/run", json={"scenario_id": scenario_id, "actor_role": role, "actor_name": name})
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()


class TestOverviewAndEnvironmentIsolation(_ApiBase):
    def test_empty_overview_and_sandbox_never_pollutes_real_stats(self) -> None:
        with self.client() as c:
            ov = c.get("/api/overview").json()
            self.assertEqual(ov["summary"]["monitored_services"], 0)
            self.assertEqual(ov["summary"]["pending_incidents"], 0)
            self.assertEqual(ov["services"], [])
            self.assertEqual(ov["recent_events"], [])
            self.assertTrue(ov["real_data_only"])

            res = self.drill(c, "bad_release_slow_sql")
            inc = res["incident"]
            self.assertEqual(inc["environment"], "sandbox")
            self.assertEqual(inc["environment_label"], "故障演练")
            self.assertEqual(inc["lifecycle"], "waiting_approval")
            self.assertEqual(inc["lifecycle_label"], "等待审批")
            self.assertIsNotNone(res["pending_approval"])

            # 演练事件绝不进入真实监测统计
            ov2 = c.get("/api/overview").json()
            self.assertEqual(ov2["summary"]["monitored_services"], 0)
            self.assertEqual(ov2["summary"]["healthy_services"], 0)
            self.assertEqual(ov2["summary"]["abnormal_services"], 0)
            self.assertEqual(ov2["summary"]["pending_incidents"], 0)
            self.assertEqual(ov2["summary"]["pending_approvals"], 1)
            self.assertEqual(ov2["services"], [])
            self.assertTrue(any(e["environment"] == "sandbox" for e in ov2["recent_events"]))
            self.assertTrue(all(e["environment_label"] == "故障演练" for e in ov2["recent_events"]))

            self.assertEqual(c.get("/api/incidents", params={"environment": "real"}).json()["items"], [])
            sandbox_items = c.get("/api/incidents", params={"environment": "sandbox"}).json()["items"]
            self.assertEqual([i["id"] for i in sandbox_items], [inc["id"]])
            # 演练四个模拟服务不会出现在真实监测服务列表
            self.assertEqual(c.get("/api/monitor/services").json()["items"], [])

    def test_drill_scenarios_metadata(self) -> None:
        with self.client() as c:
            data = c.get("/api/drill/scenarios").json()
            names = [i["display_name"] for i in data["items"]]
            self.assertEqual(len(names), 8)
            self.assertIn("订单发版出错", names)
            self.assertIn("审批期间配置被改", names)
            self.assertEqual(len(data["sandbox_services"]["services"]), 4)
            self.assertIn("search-service", data["sandbox_services"]["services"])


class TestRealMonitoringApi(_ApiBase):
    def setUp(self) -> None:
        super().setUp()
        self.target = ControlledTarget()

    def tearDown(self) -> None:
        self.target.stop()
        super().tearDown()

    def test_real_service_add_check_pause_resume_detail_delete(self) -> None:
        with self.client() as c:
            defaults = c.get("/api/monitor/services").json()
            self.assertEqual(defaults["defaults"]["interval_seconds"], 30)
            self.assertEqual(defaults["defaults"]["failure_threshold"], 3)
            self.assertTrue(defaults["private_targets_allowed"])

            body = {
                "name": "订单服务健康检查", "description": "本地隔离靶标", "env_label": "测试",
                "url": self.target.url, "method": "GET", "expected_status": 200,
                "interval_seconds": 30, "timeout_ms": 1500, "latency_threshold_ms": 700,
                "failure_threshold": 2, "recovery_threshold": 2, "enabled": True,
            }
            test = c.post("/api/monitor/test-connection", json=body)
            self.assertEqual(test.status_code, 200)
            self.assertTrue(test.json()["ok"])
            self.assertEqual(c.get("/api/monitor/services").json()["items"], [])

            created = c.post("/api/monitor/services", json=body)
            self.assertEqual(created.status_code, 200, created.text)
            svc = created.json()["service"]
            sid = svc["id"]
            self.assertEqual(svc["status"], "pending")
            self.assertEqual(svc["status_label"], "等待首次检测")
            self.assertIsNone(svc["availability_24h"])  # 无样本不展示 0 或 100
            self.assertEqual(svc["trend"], [])

            checked = c.post(f"/api/monitor/services/{sid}/check-now").json()
            self.assertTrue(checked["check"]["ok"])
            self.assertEqual(checked["check"]["http_status"], 200)
            self.assertEqual(checked["service"]["status"], "healthy")
            self.assertIsNone(checked["latest_incident"])

            detail = c.get(f"/api/monitor/services/{sid}").json()["service"]
            self.assertEqual(detail["availability_24h"], 100.0)
            self.assertEqual(detail["samples_24h"], 1)
            self.assertEqual(len(detail["recent_checks"]), 1)
            self.assertEqual(len(detail["trend"]), 1)
            self.assertIsNotNone(detail["latency_24h"])
            self.assertEqual(detail["incidents"], [])

            paused = c.post(f"/api/monitor/services/{sid}/pause", json={"actor_name": "运维操作员", "actor_role": "admin"}).json()["service"]
            self.assertFalse(paused["enabled"])
            self.assertEqual(paused["status"], "paused")
            blocked = c.post(f"/api/monitor/services/{sid}/check-now")
            self.assertEqual(blocked.status_code, 400)
            self.assertEqual(blocked.json()["detail"]["code"], "paused")

            resumed = c.post(f"/api/monitor/services/{sid}/resume", json={"actor_name": "运维操作员", "actor_role": "admin"}).json()["service"]
            self.assertTrue(resumed["enabled"])
            self.assertEqual(resumed["status"], "pending")

            # 真实故障自动事件 + 恢复
            self.target.set_mode("error")
            for _ in range(2):
                r = c.post(f"/api/monitor/services/{sid}/check-now").json()
            self.assertIn("down", r["events"])
            self.assertIsNotNone(r["latest_incident"])
            inc_id = r["latest_incident"]["id"]
            self.assertEqual(r["latest_incident"]["environment"], "real")
            self.assertEqual(r["latest_incident"]["lifecycle"], "awaiting_human")

            inc = c.get(f"/api/incidents/{inc_id}").json()["incident"]
            self.assertIn("不足以判断具体根因", inc["diagnosis_label"])
            self.assertIsNone(inc["approval"])
            self.assertNotIn("metrics", inc["evidence"])
            self.assertGreaterEqual(len(inc["war_room_view"]), 4)
            self.assertTrue(all("`" not in m["content"] for m in inc["war_room_view"]))
            # 真实环境右侧只提供人工处置，不存在任何执行入口所需的审批单
            self.assertEqual(inc["proposed_action"], "none")

            ack = c.post(f"/api/incidents/{inc_id}/ack", json={"actor_role": "sre", "actor_name": "值班 SRE", "note": "开始排查"}).json()["incident"]
            self.assertEqual(ack["owner"], "值班 SRE")
            note = c.post(f"/api/incidents/{inc_id}/note", json={"actor_role": "sre", "actor_name": "值班 SRE", "note": "已查看日志"}).json()["incident"]
            self.assertEqual(len(note["notes"]), 2)

            self.target.set_mode("ok")
            first = c.post(f"/api/monitor/services/{sid}/check-now").json()
            self.assertEqual(first["service"]["status"], "recovering")
            second = c.post(f"/api/monitor/services/{sid}/check-now").json()
            self.assertEqual(second["service"]["status"], "healthy")
            recovered = c.get(f"/api/incidents/{inc_id}").json()["incident"]
            self.assertEqual(recovered["lifecycle"], "recovered")

            ov = c.get("/api/overview").json()
            self.assertEqual(ov["summary"]["monitored_services"], 1)
            self.assertEqual(ov["summary"]["healthy_services"], 1)
            self.assertEqual(ov["summary"]["pending_incidents"], 0)
            self.assertEqual(len(ov["services"]), 1)
            self.assertTrue(any(e["kind"] == "recovery" and e["environment"] == "real" for e in ov["recent_events"]))

            closed = c.post(f"/api/incidents/{inc_id}/close", json={"actor_role": "sre", "actor_name": "值班 SRE", "note": "已确认恢复"}).json()["incident"]
            self.assertEqual(closed["lifecycle"], "closed")

            deleted = c.delete(f"/api/monitor/services/{sid}").json()
            self.assertTrue(deleted["ok"])
            self.assertEqual(c.get(f"/api/monitor/services/{sid}").status_code, 404)

    def test_invalid_service_payload_rejected(self) -> None:
        with self.client() as c:
            bad = c.post("/api/monitor/services", json={"name": "", "url": "ftp://x"})
            self.assertEqual(bad.status_code, 400)
            self.assertEqual(bad.json()["detail"]["code"], "invalid_config")
            bad_url = c.post("/api/monitor/services", json={"name": "x", "url": "ftp://example.com/a"})
            self.assertEqual(bad_url.status_code, 400)
            self.assertEqual(bad_url.json()["detail"]["code"], "invalid_url")


class TestSettingsCenter(_ApiBase):
    def test_settings_persist_validate_and_take_effect(self) -> None:
        with self.client() as c:
            s = c.get("/api/settings").json()
            self.assertEqual(s["general"]["home_view"], "overview")
            self.assertEqual(s["monitoring"]["interval_seconds"], 30)
            self.assertEqual(s["approval"]["ttl_seconds"], 900)
            self.assertEqual(s["approval"]["bounds"]["rate_limit_qps"], [100, 10000])
            self.assertEqual(s["model"]["mode"], "rule")
            self.assertFalse(s["secrets"]["llm_api_key"])
            self.assertIn("mcp", s)

            r = c.put("/api/settings/general", json={"values": {"home_view": "incidents", "time_display": "utc", "retention_days": 14}})
            self.assertEqual(r.status_code, 200)
            self.assertEqual(r.json()["settings"]["general"]["home_view"], "incidents")
            r = c.put("/api/settings/monitoring", json={"values": {"interval_seconds": 15, "failure_threshold": 4, "latency_threshold_ms": 900}})
            self.assertEqual(r.json()["settings"]["monitoring"]["interval_seconds"], 15)
            r = c.put("/api/settings/approval", json={"values": {"ttl_seconds": 120}})
            self.assertEqual(r.status_code, 200)
            self.assertEqual(r.json()["settings"]["approval"]["ttl_seconds"], 120)
            self.assertEqual(guard.approval_ttl_seconds(), 120)

            bad = c.put("/api/settings/approval", json={"values": {"ttl_seconds": 1}})
            self.assertEqual(bad.status_code, 400)
            self.assertEqual(bad.json()["detail"]["code"], "invalid_setting")
            self.assertEqual(guard.approval_ttl_seconds(), 120)
            self.assertEqual(c.put("/api/settings/unknown", json={"values": {}}).status_code, 404)
            self.assertEqual(c.put("/api/settings/mcp", json={"values": {"mode": "demo"}}).status_code, 400)
            unknown_key = c.put("/api/settings/general", json={"values": {"evil": 1}})
            self.assertEqual(unknown_key.status_code, 400)

            # 审批有效期真实作用于新建审批单
            before = datetime.now(timezone.utc)
            res = self.drill(c, "bad_release_slow_sql")
            apr = res["pending_approval"]
            delta = (_parse(apr["expires_at"]) - before).total_seconds()
            self.assertTrue(105 <= delta <= 135, f"审批有效期未按 120 秒生效: {delta}")
            # 新建监测服务的默认值来自监测策略
            defaults = c.get("/api/monitor/services").json()["defaults"]
            self.assertEqual(defaults["interval_seconds"], 15)
            self.assertEqual(defaults["failure_threshold"], 4)

        # 重启（新 app 实例，同一数据库）后设置仍然生效
        with self.client() as c2:
            s2 = c2.get("/api/settings").json()
            self.assertEqual(s2["general"]["home_view"], "incidents")
            self.assertEqual(s2["general"]["time_display"], "utc")
            self.assertEqual(s2["general"]["retention_days"], 14)
            self.assertEqual(s2["monitoring"]["interval_seconds"], 15)
            self.assertEqual(s2["monitoring"]["failure_threshold"], 4)
            self.assertEqual(s2["approval"]["ttl_seconds"], 120)
            self.assertEqual(guard.approval_ttl_seconds(), 120)

    def test_model_configuration_connection_test_and_llm_mode(self) -> None:
        mini = MiniOpenAIServer()
        try:
            with self.client() as c:
                no_key = c.post("/api/settings/model/test", json={}).json()
                self.assertFalse(no_key["ok"])
                self.assertIn("OPS_LLM_API_KEY", no_key["error"])
                # 切到 LLM 模式但未配置密钥：明确降级并说明原因
                r = c.put("/api/settings/model", json={"values": {"mode": "llm", "base_url": mini.base_url, "model": "mock-model"}})
                self.assertEqual(r.status_code, 200)
                s = r.json()["settings"]
                self.assertEqual(s["model"]["mode"], "llm")
                self.assertEqual(s["runtime"]["planner"]["mode"], "rule")
                self.assertIn("OPS_LLM_API_KEY", s["runtime"]["planner"]["degrade_reason"])
                res = self.drill(c, "bad_release_slow_sql")
                self.assertEqual(res["incident"]["evidence"]["planner"]["source"], "rule")  # 未配置密钥时明确走离线规则，不发起模型调用

                os.environ["OPS_LLM_API_KEY"] = "local-test-key"
                os.environ["OPS_LLM_MODEL"] = "env-model-should-not-win"
                test_res = c.post("/api/settings/model/test", json={"base_url": mini.base_url, "model": "mock-model"}).json()
                self.assertTrue(test_res["ok"], test_res)
                self.assertEqual(test_res["model"], "mock-model")
                self.assertGreaterEqual(len(mini.received), 1)
                self.assertEqual(mini.received[-1]["model"], "mock-model")
                # 不泄露密钥
                self.assertNotIn("local-test-key", c.get("/api/settings").text)
                self.assertTrue(c.get("/api/settings").json()["secrets"]["llm_api_key"])

                res2 = self.drill(c, "bad_release_slow_sql")
                ev = res2["incident"]["evidence"]
                self.assertEqual(ev["planner"]["source"], "llm:mock-model")
                self.assertIn("大模型诊断", ev["planner"]["diagnosis"] if "diagnosis" in ev["planner"] else res2["incident"]["diagnosis_label"])
                self.assertTrue(res2["incident"]["diagnosis_label"].startswith("大模型诊断"))
        finally:
            mini.stop()

    def test_knowledge_base_mcp_modes_and_persistence(self) -> None:
        with self.client() as c:
            # 管理员未配置 YANJU_MCP_CMD：拒绝执行任意本地命令
            denied = c.post("/api/settings/mcp/connect", json={"mode": "stdio"}).json()
            self.assertFalse(denied["ok"])
            self.assertIn("YANJU_MCP_CMD", denied["error"])
            self.assertEqual(denied["status"]["connected"], False)

            demo = c.post("/api/settings/mcp/connect", json={"mode": "demo"}).json()
            self.assertTrue(demo["ok"], demo)
            self.assertIn("search_kb", demo["tools"])
            self.assertEqual(demo["settings"]["mcp"]["mode"], "demo")
            self.assertEqual(demo["status"]["server"], "yanju-mock")
            self.assertEqual(demo["status"]["has_token"], False)
            res = self.drill(c, "bad_release_slow_sql")
            rb = res["incident"]["evidence"]["runbook"]
            self.assertEqual(rb["source"], "yanju-mcp")
            self.assertEqual(rb["server"], "yanju-mock")
        # 重启后演示模式自动恢复
        with self.client() as c2:
            s = c2.get("/api/settings").json()
            self.assertEqual(s["mcp"]["mode"], "demo")
            self.assertTrue(s["runtime"]["mcp"]["connected"])
            off = c2.post("/api/settings/mcp/connect", json={"mode": "off"}).json()
            self.assertTrue(off["ok"])
            self.assertEqual(off["settings"]["mcp"]["mode"], "off")
            self.assertFalse(off["status"]["connected"])

    def test_notification_settings_and_real_test_message(self) -> None:
        with self.client() as c:
            no_hook = c.post("/api/settings/notifications/test").json()
            self.assertFalse(no_hook["ok"])
            self.assertIn("OPS_FEISHU_WEBHOOK", no_hook["error"])
            hook = WebhookReceiver()
            try:
                os.environ["OPS_FEISHU_WEBHOOK"] = hook.url
                s = c.get("/api/settings").json()
                self.assertTrue(s["notifications"]["feishu_configured"])
                self.assertFalse(s["notifications"]["feishu_enabled"])
                self.assertNotIn(hook.url, c.get("/api/settings").text)  # 不回显 Webhook 地址
                r = c.put("/api/settings/notifications", json={"values": {"feishu_enabled": True}})
                self.assertTrue(r.json()["settings"]["notifications"]["feishu_enabled"])
                sent = c.post("/api/settings/notifications/test").json()
                self.assertTrue(sent["ok"], sent)
                self.assertEqual(len(hook.received), 1)
                self.assertIn("测试通知", hook.received[0]["content"]["text"])
            finally:
                hook.stop()
                os.environ.pop("OPS_FEISHU_WEBHOOK", None)


class TestIncidentDetailApprovalAndRecovery(_ApiBase):
    def test_event_detail_refresh_restart_and_approval_recovery(self) -> None:
        with self.client() as c:
            res = self.drill(c, "multi_service_cascade")
            inc = res["incident"]
            apr = res["pending_approval"]
            inc_id, apr_id = inc["id"], apr["id"]
            self.assertEqual(inc["root_service"], "支付服务")
            self.assertEqual(apr["service"], "payment-service")
            self.assertEqual(apr["tool_label"], "回滚版本")
            self.assertEqual(apr["change_summary"], "v1.9.3 → v1.9.2")
            self.assertTrue(apr["impact_text"])
            self.assertTrue(apr["risk_text"])

            detail = c.get(f"/api/incidents/{inc_id}").json()["incident"]
            self.assertEqual(detail["lifecycle"], "waiting_approval")
            self.assertEqual(detail["approval"]["id"], apr_id)
            self.assertEqual(detail["approval"]["status"], "pending")
            self.assertEqual(len(detail["timeline"]), len(inc["timeline"]))
            self.assertTrue(all(t["node_label"] for t in detail["timeline"]))
            phases = [m["phase"] for m in detail["war_room_view"]]
            self.assertIn("propose_r1", phases)
            self.assertIn("review_r1", phases)
            self.assertIn("propose_r2", phases)
            self.assertIn("review_r2", phases)
            self.assertTrue(any(m["verdict"] == "revise" and m["verdict_label"] == "驳回修正" for m in detail["war_room_view"]))
            self.assertTrue(all("`" not in m["content"] for m in detail["war_room_view"]))
            self.assertTrue(any(m["verdict_label"] == "审查通过" for m in detail["war_room_view"]))
            self.assertNotIn("payment-service", detail["diagnosis_label"])
            self.assertNotIn("rollback_release", detail["diagnosis_label"])

        # 关闭首个 app 后重启：事件、待审批单、Checkpoint 都从 SQLite 恢复
        with self.client() as c2:
            self.assertEqual(c2.get(f"/api/incidents/{inc_id}").json()["incident"]["lifecycle"], "waiting_approval")
            a = c2.get(f"/api/approvals/{apr_id}").json()["approval"]
            self.assertEqual(a["status"], "pending")
            self.assertEqual(a["category"], "pending")
            dec = c2.post(f"/approvals/{apr_id}/decide", json={"decision": "approve", "actor_role": "sre", "actor_name": "值班 SRE", "note": "同意回滚"}).json()
            self.assertTrue(dec["result"]["ok"], dec["result"])
            self.assertEqual(dec["approval"]["status"], "executed")
            detail2 = c2.get(f"/api/incidents/{inc_id}").json()["incident"]
            self.assertEqual(detail2["lifecycle"], "recovered")
            self.assertEqual(detail2["approval"]["category"], "executed")
            self.assertEqual(detail2["approval"]["decided_by"], "值班 SRE")
            receipt = detail2["result"]
            self.assertIn("pre_verification", receipt)
            self.assertIn("post_verification", receipt)
            self.assertEqual(receipt["execution"]["to_version"], "v1.9.2")
            # 重复提交走幂等回执
            again = c2.post(f"/approvals/{apr_id}/decide", json={"decision": "approve", "actor_role": "sre", "actor_name": "值班 SRE"}).json()
            self.assertTrue(again["result"]["idempotent_replay"])
            self.assertEqual(again["approval"]["status"], "executed")

            counts = c2.get("/api/approvals").json()["counts"]
            self.assertEqual(counts["pending"], 0)
            self.assertEqual(counts["executed"], 1)
            self.assertEqual(c2.get("/api/overview").json()["summary"]["pending_approvals"], 0)

    def test_intern_rbac_version_conflict_param_guard_and_reset_invalidation(self) -> None:
        with self.client() as c:
            # 1) 实习研发只读：不产生审批单
            intern_res = self.drill(c, "bad_release_slow_sql", role="intern", name="实习研发")
            self.assertIsNone(intern_res["pending_approval"])
            self.assertEqual(intern_res["incident"]["status"], "diagnosed_readonly")
            self.assertIn("RBAC", intern_res["incident"]["diagnosis"])
            self.assertIn("角色权限", intern_res["incident"]["diagnosis_label"])
            self.assertEqual(intern_res["incident"]["lifecycle"], "awaiting_human")

            # 2) 版本漂移：409 硬拦截，事件回到待人工处理（审批失败 ≠ 服务已恢复）
            stale = self.drill(c, "stale_version_conflict")
            apr = stale["pending_approval"]
            c.post("/sandbox/bump-version", json={"service": "order-service", "reason": "并发变更"})
            dec = c.post(f"/approvals/{apr['id']}/decide", json={"decision": "approve", "actor_role": "sre", "actor_name": "值班 SRE"}).json()
            self.assertEqual(dec["result"]["code"], "version_conflict")
            self.assertEqual(dec["approval"]["status"], "expired_version")
            self.assertEqual(dec["incident"]["status"], "blocked_version_conflict")
            self.assertEqual(dec["incident"]["lifecycle"], "awaiting_human")
            vc = c.get("/api/approvals", params={"category": "version_conflict"}).json()
            self.assertTrue(any(a["id"] == apr["id"] for a in vc["items"]))
            self.assertGreaterEqual(vc["counts"]["version_conflict"], 1)

            # 3) 审批参数闸门：非法阈值被拒绝且审批单保持待审批
            spike = self.drill(c, "traffic_spike_no_limit")
            apr2 = spike["pending_approval"]
            bad = c.post(f"/approvals/{apr2['id']}/decide", json={"decision": "approve", "actor_role": "sre", "actor_name": "值班 SRE", "edited_args": {"max_qps": 999999}}).json()
            self.assertEqual(bad["result"]["code"], "invalid_args")
            self.assertEqual(bad["approval"]["status"], "pending")
            good = c.post(f"/approvals/{apr2['id']}/decide", json={"decision": "approve", "actor_role": "sre", "actor_name": "值班 SRE", "edited_args": {"service": "gateway-api", "max_qps": 1400}}).json()
            self.assertTrue(good["result"]["ok"])
            self.assertEqual(good["approval"]["tool_args"]["max_qps"], 1400)

            # 4) 演练重置：旧审批必须失效，且不能作用于重置后的新靶场
            res = self.drill(c, "bad_release_slow_sql")
            apr3 = res["pending_approval"]
            inc3 = res["incident"]["id"]
            self.assertEqual(c.get("/services").json()["services"]["order-service"]["current_version"], "v2.4.1")
            c.post("/sandbox/reset")
            ap = c.get(f"/api/approvals/{apr3['id']}").json()["approval"]
            self.assertEqual(ap["status"], "failed")
            self.assertEqual(ap["status_label"], "演练重置失效")
            self.assertEqual(ap["receipt"]["code"], "sandbox_reset")
            old_inc = c.get(f"/api/incidents/{inc3}").json()["incident"]
            self.assertEqual(old_inc["lifecycle"], "closed")
            stale_dec = c.post(f"/approvals/{apr3['id']}/decide", json={"decision": "approve", "actor_role": "sre", "actor_name": "值班 SRE"}).json()
            self.assertFalse(stale_dec["result"]["ok"])
            self.assertEqual(stale_dec["result"]["code"], "sandbox_reset")
            self.assertTrue(stale_dec["result"].get("terminal"))
            svc = c.get("/services").json()["services"]["order-service"]
            self.assertEqual(svc["config_version"], 1)
            self.assertEqual(svc["status"], "healthy")
            logs = c.get("/api/audit", params={"category": "drill"}).json()["items"]
            self.assertTrue(any(a["event"] == "approval_invalidated_on_reset" for a in logs))
            # 新一轮演练可以正常挂起新审批单
            fresh = self.drill(c, "bad_release_slow_sql")
            self.assertNotEqual(fresh["pending_approval"]["id"], apr3["id"])
            self.assertEqual(fresh["pending_approval"]["status"], "pending")


class TestAuditApi(_ApiBase):
    def test_audit_chinese_summary_filters_and_masking(self) -> None:
        with self.client() as c:
            res = self.drill(c, "bad_release_slow_sql")
            inc_id = res["incident"]["id"]
            store = c.app.state.store
            store.append_audit(
                actor="运维操作员", role="admin", event="settings_changed",
                detail={"section": "notifications", "section_label": "通知渠道", "changed": ["token", "webhook"], "token": "super-secret-token", "webhook": "http://hook.example/secret"},
                environment="system",
            )
            items = c.get("/api/audit").json()["items"]
            self.assertTrue(items)
            self.assertTrue(all(i["summary"] for i in items))
            self.assertTrue(all(i["category_label"] for i in items))
            # 审计摘要为自然中文，不直接暴露英文事件名
            requested = next(i for i in items if i["event"] == "approval_requested")
            self.assertIn("提交高危变更审批", requested["summary"])
            self.assertIn("回滚版本", requested["summary"])
            self.assertIn("订单服务", requested["summary"])
            self.assertEqual(requested["environment_label"], "故障演练")
            # 分类筛选
            approval_logs = c.get("/api/audit", params={"category": "approval"}).json()["items"]
            self.assertTrue(all(i["category"] == "approval" for i in approval_logs))
            self.assertTrue(any(i["event"] == "approval_requested" for i in approval_logs))
            # 环境筛选
            sys_logs = c.get("/api/audit", params={"environment": "system"}).json()["items"]
            self.assertTrue(all(i["environment"] == "system" for i in sys_logs))
            # 脱敏：原始数据默认折叠由前端控制，接口返回的原始明细已对敏感字段脱敏
            settings_log = next(i for i in sys_logs if i["event"] == "settings_changed")
            self.assertEqual(settings_log["raw_detail"]["token"], "（已脱敏）")
            self.assertEqual(settings_log["raw_detail"]["webhook"], "（已脱敏）")
            self.assertNotIn("super-secret-token", c.get("/api/audit").text)
            # 按事件关联事件编号过滤
            scoped = c.get("/api/audit", params={"limit": 200}).json()["items"]
            self.assertTrue(any(i["incident_id"] == inc_id for i in scoped))


if __name__ == "__main__":
    unittest.main()
