# -*- coding: utf-8 -*-
"""v2.0 真实监测全链路测试：本地隔离 HTTP 靶标（正常/超时/错误/缓慢/恢复）+ 故障事件生命周期。"""
import asyncio
import os
import tempfile
import time
import unittest
from pathlib import Path

from agent.graph import OpsAgentRuntime
from agent.war_room import red_team_audit
from core import guard, planner
from core.notify import Notifier
from core.platform import PlatformStore
from core.rbac import can_execute_tool
from incidents.manager import IncidentError, IncidentManager
from monitoring.engine import MonitorEngine, MonitorError
from monitoring.evaluator import evaluate_check
from monitoring.probe import probe_once
from monitoring.scheduler import MonitorScheduler
from monitoring.targets import TargetBlocked, TargetInvalid, validate_target
from monitoring.telemetry import build_telemetry
from tests.support import ControlledTarget, WebhookReceiver

ENV_KEYS = ("OPS_MONITOR_ALLOW_PRIVATE", "OPS_MONITOR_ALLOWED_HOSTS", "OPS_FEISHU_WEBHOOK", "OPS_LLM_MODE", "OPS_LLM_API_KEY", "OPS_LLM_MODEL")


def _forbidden_fabrications(text: str):
    low = (text or "").lower()
    return [w for w in ("内存泄漏", "outofmemory", "慢 sql", "慢sql", "连接池耗尽", "fullgc", "数据库连接池", "线程池耗尽", "oom") if w in low]


class _BaseMonitorTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._env = {k: os.environ.get(k) for k in ENV_KEYS}
        os.environ["OPS_MONITOR_ALLOW_PRIVATE"] = "1"
        for k in ("OPS_MONITOR_ALLOWED_HOSTS", "OPS_FEISHU_WEBHOOK", "OPS_LLM_MODE", "OPS_LLM_API_KEY", "OPS_LLM_MODEL"):
            os.environ.pop(k, None)
        guard.set_runtime_approval_ttl(None)
        planner.set_runtime_config(None)
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.tmp.name) / "monitor_test.db")
        self.cluster = OpsAgentRuntime.__mro__[0] and __import__("sandbox.state", fromlist=["SandboxCluster"]).SandboxCluster()
        self.store = PlatformStore(self.db_path)
        self.notifier = Notifier(self.store)
        self.runtime = OpsAgentRuntime(self.cluster, self.store, notifier=self.notifier)
        self.manager = IncidentManager(self.store, self.runtime, self.notifier)
        self.engine = MonitorEngine(self.store)
        self.engine.on_events = self.manager.handle_monitor_events
        self.target = ControlledTarget()

    async def asyncTearDown(self) -> None:
        self.target.stop()
        try:
            self.runtime.close()
        except Exception:
            pass
        try:
            self.store.close()
        except Exception:
            pass
        self.tmp.cleanup()
        for k, v in self._env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        guard.set_runtime_approval_ttl(None)
        planner.set_runtime_config(None)

    def payload(self, **over) -> dict:
        data = {
            "name": "订单服务健康检查", "description": "本地隔离靶标", "env_label": "测试",
            "url": self.target.url, "method": "GET", "expected_status": 200,
            "interval_seconds": 30, "timeout_ms": 800, "latency_threshold_ms": 600,
            "failure_threshold": 2, "recovery_threshold": 2, "enabled": True, "dependencies": [],
        }
        data.update(over)
        return data

    async def drain(self, service_id: str, times: int, mode: str = "") -> dict:
        if mode:
            self.target.set_mode(mode)
        res = {}
        for _ in range(times):
            res = await self.engine.run_check(service_id, force=True)
        return res or {}


class TestServiceConfigAndValidation(_BaseMonitorTest):
    async def test_add_service_persists_and_audits(self) -> None:
        svc = self.engine.create_service(self.payload(), actor="运维操作员", role="admin")
        self.assertTrue(svc["id"].startswith("svc-"))
        self.assertEqual(svc["status"], "pending")
        self.assertTrue(svc["enabled"])
        self.assertEqual(svc["url"], self.target.url)
        again = self.store.get_service(svc["id"])
        self.assertEqual(again["name"], "订单服务健康检查")
        logs = self.store.list_audit_logs(limit=5, environment="real")
        self.assertEqual(logs[0]["event"], "service_added")
        self.assertIn(svc["id"], logs[0]["detail"]["service_id"])

    async def test_invalid_or_unapproved_targets_are_rejected(self) -> None:
        # 默认不允许内网与环回地址
        os.environ.pop("OPS_MONITOR_ALLOW_PRIVATE", None)
        with self.assertRaises(TargetBlocked):
            validate_target("http://127.0.0.1:8010/health")
        with self.assertRaises(TargetBlocked):
            validate_target("http://10.0.0.5/health")
        with self.assertRaises(MonitorError) as ctx:
            self.engine.create_service(self.payload())
        self.assertEqual(ctx.exception.code, "blocked_target")
        # 明确放行后允许访问本机，但云元数据地址永远禁止
        os.environ["OPS_MONITOR_ALLOW_PRIVATE"] = "1"
        self.assertTrue(validate_target("http://127.0.0.1:8010/health")["host"] == "127.0.0.1")
        with self.assertRaises(TargetBlocked):
            validate_target("http://169.254.169.254/latest/meta-data/")
        # 非法协议、内嵌凭据
        with self.assertRaises(TargetInvalid):
            validate_target("ftp://example.com/health")
        with self.assertRaises(TargetInvalid):
            validate_target("http://user:pass@example.com/health")
        self.assertEqual(self.store.list_services(), [])

    async def test_redirect_is_not_followed(self) -> None:
        res = await probe_once(f"http://127.0.0.1:{self.target.port}/redirect", "GET", 1000, 200)
        self.assertFalse(res["ok"])
        self.assertEqual(res["http_status"], 302)
        self.assertEqual(res["failure_kind"], "http_status")

    async def test_update_resets_runtime_and_pause_resume(self) -> None:
        svc = self.engine.create_service(self.payload())
        await self.drain(svc["id"], 1, "ok")
        self.assertEqual(self.store.get_service(svc["id"])["status"], "healthy")
        updated = self.engine.update_service(svc["id"], {"timeout_ms": 400}, actor="运维操作员", role="admin")
        self.assertEqual(updated["timeout_ms"], 400)
        self.assertEqual(updated["status"], "pending")  # 探测配置变化后重新评估

        paused = self.engine.pause_service(svc["id"])
        self.assertFalse(paused["enabled"])
        self.assertEqual(paused["status"], "paused")
        with self.assertRaises(MonitorError) as ctx:
            await self.engine.run_check(svc["id"], force=True)
        self.assertEqual(ctx.exception.code, "paused")
        resumed = self.engine.resume_service(svc["id"])
        self.assertTrue(resumed["enabled"])
        self.assertEqual(resumed["status"], "pending")
        res = await self.engine.run_check(svc["id"], force=True)
        self.assertTrue(res["check"]["ok"])
        events = [a["event"] for a in self.store.list_audit_logs(limit=20, environment="real")]
        for expected in ("service_updated", "service_paused", "service_resumed"):
            self.assertIn(expected, events)

    async def test_connection_test_does_not_persist(self) -> None:
        res = await self.engine.test_connection(self.payload(method="HEAD"))
        self.assertTrue(res["ok"])
        self.assertEqual(res["http_status"], 200)
        self.assertEqual(self.store.list_services(), [])
        self.assertEqual(self.store.count_samples(), 0)


class TestRealMonitoringLifecycle(_BaseMonitorTest):
    async def test_normal_http_check_records_real_sample(self) -> None:
        svc = self.engine.create_service(self.payload())
        res = await self.engine.run_check(svc["id"], force=True)
        check = res["check"]
        self.assertTrue(check["ok"])
        self.assertFalse(check["slow"])
        self.assertEqual(check["http_status"], 200)
        self.assertIsInstance(check["latency_ms"], int)
        self.assertEqual(res["service"]["status"], "healthy")
        self.assertEqual(self.store.count_samples(svc["id"]), 1)
        avail = self.store.availability(svc["id"], "2000-01-01T00:00:00Z")
        self.assertEqual(avail["total"], 1)
        self.assertEqual(avail["availability_pct"], 100.0)
        self.assertEqual(self.store.open_incidents(svc["id"]), [])

    async def test_timeout_and_error_status_are_classified(self) -> None:
        svc = self.engine.create_service(self.payload(failure_threshold=5, timeout_ms=400))
        first = await self.drain(svc["id"], 1, "timeout")
        self.assertFalse(first["check"]["ok"])
        self.assertEqual(first["check"]["failure_kind"], "timeout")
        self.assertIsNone(first["check"]["http_status"])
        second = await self.drain(svc["id"], 1, "error")
        self.assertFalse(second["check"]["ok"])
        self.assertEqual(second["check"]["failure_kind"], "http_status")
        self.assertEqual(second["check"]["http_status"], 503)
        self.assertEqual(second["service"]["status"], "pending")  # 未达 5 次阈值
        self.assertEqual(self.store.open_incidents(svc["id"]), [])

    async def test_consecutive_failures_create_single_incident_with_honest_diagnosis(self) -> None:
        svc = self.engine.create_service(self.payload())
        r1 = await self.drain(svc["id"], 1, "timeout")
        self.assertEqual(r1["events"], [])
        self.assertEqual(self.store.open_incidents(svc["id"]), [])
        r2 = await self.drain(svc["id"], 1, "timeout")
        self.assertIn("down", r2["events"])
        self.assertEqual(r2["service"]["status"], "down")
        open_incs = self.store.open_incidents(svc["id"], environment="real")
        self.assertEqual(len(open_incs), 1)
        inc = open_incs[0]
        self.assertEqual(inc["environment"], "real")
        self.assertEqual(inc["kind"], "unavailable")
        self.assertEqual(inc["lifecycle"], "awaiting_human")
        self.assertEqual(inc["proposed_action"], "none")
        self.assertIn("订单服务健康检查", inc["title"])
        self.assertIn("响应超时", inc["diagnosis"])
        self.assertIn("不足以判断具体根因", inc["diagnosis"])
        self.assertEqual(_forbidden_fabrications(inc["diagnosis"]), [])
        ev = inc["evidence"]
        self.assertEqual(ev["environment"], "real")
        self.assertNotIn("metrics", ev)  # 不混入模拟指标
        self.assertEqual(ev["real"]["incident"]["kind"], "unavailable")
        self.assertEqual(ev["real"]["latest"]["failure_kind"], "timeout")
        self.assertGreaterEqual(ev["real"]["window"]["failure_breakdown"]["timeout"], 2)
        self.assertTrue(ev["suggestions"])
        self.assertEqual(ev["war_room"]["red_team_verdict"], "readonly_pass")
        self.assertTrue(ev["war_room"]["readonly_environment"])
        dispatched = ev["war_room"]["dispatched_agents"]
        self.assertIn("observability_agent", dispatched)
        self.assertIn("change_runbook_agent", dispatched)
        self.assertNotIn("executor", [m["agent_id"] for m in ev["war_room"]["messages"]])
        self.assertIsNone(self.runtime.store.get_approval_by_incident(inc["id"]))
        self.assertEqual(inc["result"].get("environment"), "real")
        self.assertTrue(inc["result"].get("ok"))

        # 持续异常：继续检测不会重复创建事件
        for _ in range(3):
            rn = await self.engine.run_check(svc["id"], force=True)
            self.assertEqual(rn["events"], [])
        self.assertEqual(len(self.store.list_incidents(limit=50, service_id=svc["id"], environment="real")), 1)
        events = [a["event"] for a in self.store.list_audit_logs(limit=60, environment="real")]
        self.assertEqual(events.count("real_incident_created"), 1)
        self.assertEqual(events.count("check_anomaly_confirmed"), 1)

    async def test_http_status_failure_diagnosis_mentions_status_not_fake_root_cause(self) -> None:
        svc = self.engine.create_service(self.payload())
        await self.drain(svc["id"], 2, "error")
        inc = self.store.open_incidents(svc["id"], environment="real")[0]
        self.assertIn("HTTP 503", inc["diagnosis"])
        self.assertIn("不足以判断具体根因", inc["diagnosis"])
        self.assertEqual(_forbidden_fabrications(inc["diagnosis"]), [])

    async def test_recovery_confirmation_updates_incident(self) -> None:
        svc = self.engine.create_service(self.payload())
        await self.drain(svc["id"], 2, "error")
        inc = self.store.open_incidents(svc["id"], environment="real")[0]
        first_ok = await self.drain(svc["id"], 1, "ok")
        self.assertEqual(first_ok["service"]["status"], "recovering")
        self.assertIn("recovering_started", first_ok["events"])
        self.assertEqual(self.store.get_incident(inc["id"])["lifecycle"], "observing")
        second_ok = await self.engine.run_check(svc["id"], force=True)
        self.assertIn("recovered", second_ok["events"])
        self.assertEqual(second_ok["service"]["status"], "healthy")
        done = self.store.get_incident(inc["id"])
        self.assertEqual(done["lifecycle"], "recovered")
        self.assertEqual(done["status"], "recovered")
        self.assertTrue(done["resolved_at"])
        self.assertEqual(self.store.open_incidents(svc["id"], environment="real"), [])
        third_ok = await self.engine.run_check(svc["id"], force=True)
        self.assertEqual(third_ok["events"], [])
        self.assertEqual(len(self.store.list_incidents(limit=50, service_id=svc["id"], environment="real")), 1)
        logs = [a["event"] for a in self.store.list_audit_logs(limit=80, environment="real")]
        self.assertIn("incident_recovering", logs)
        self.assertIn("incident_recovered", logs)

    async def test_recovery_can_fail_and_return_to_down_without_new_incident(self) -> None:
        svc = self.engine.create_service(self.payload())
        await self.drain(svc["id"], 2, "error")
        inc = self.store.open_incidents(svc["id"], environment="real")[0]
        await self.drain(svc["id"], 1, "ok")
        self.assertEqual(self.store.get_incident(inc["id"])["lifecycle"], "observing")
        failed = await self.drain(svc["id"], 1, "error")
        self.assertIn("recovery_failed", failed["events"])
        self.assertEqual(failed["service"]["status"], "down")
        self.assertEqual(self.store.get_incident(inc["id"])["lifecycle"], "awaiting_human")
        self.assertEqual(len(self.store.open_incidents(svc["id"], environment="real")), 1)

    async def test_slow_response_creates_slow_incident_and_recovers(self) -> None:
        svc = self.engine.create_service(self.payload(timeout_ms=2500, latency_threshold_ms=600))
        first = await self.drain(svc["id"], 1, "slow")
        self.assertTrue(first["check"]["ok"])
        self.assertTrue(first["check"]["slow"])
        self.assertEqual(first["service"]["status"], "healthy")
        second = await self.drain(svc["id"], 1, "slow")
        self.assertEqual(second["service"]["status"], "slow")
        self.assertIn("slow", second["events"])
        incs = self.store.open_incidents(svc["id"], environment="real")
        self.assertEqual(len(incs), 1)
        self.assertEqual(incs[0]["kind"], "slow")
        self.assertIn("响应缓慢", incs[0]["diagnosis"])
        self.assertIn("不足以判断具体根因", incs[0]["diagnosis"])
        self.assertEqual(_forbidden_fabrications(incs[0]["diagnosis"]), [])
        self.assertNotIn("metrics", incs[0]["evidence"])

        fast1 = await self.drain(svc["id"], 1, "ok")
        self.assertEqual(fast1["service"]["status"], "slow")  # 连续快速响应未达恢复阈值
        fast2 = await self.engine.run_check(svc["id"], force=True)
        self.assertIn("slow_recovered", fast2["events"])
        self.assertEqual(fast2["service"]["status"], "healthy")
        self.assertEqual(self.store.get_incident(incs[0]["id"])["lifecycle"], "recovered")

    async def test_real_diagnosis_never_calls_llm_or_sandbox_metrics(self) -> None:
        os.environ["OPS_LLM_MODE"] = "llm"
        os.environ["OPS_LLM_API_KEY"] = "should-not-be-used"

        def _boom(*_a, **_k):
            raise AssertionError("真实环境只读诊断不应调用大模型或沙箱指标")

        self.runtime._llm_caller = _boom
        # 故意让靶场处于 critical，确认真实事件不会引用它
        from sandbox.scenarios import inject_scenario

        inject_scenario(self.cluster, "bad_release_slow_sql")
        svc = self.engine.create_service(self.payload())
        await self.drain(svc["id"], 2, "timeout")
        inc = self.store.open_incidents(svc["id"], environment="real")[0]
        self.assertEqual(inc["proposed_action"], "none")
        self.assertEqual(inc["evidence"]["war_room"]["dispatched_agents"], ["observability_agent", "change_runbook_agent"])
        self.assertNotIn("order-service", inc["diagnosis"])
        self.assertNotIn("metrics", inc["evidence"])
        # 演练事件仍归 sandbox，不受真实监测影响
        sandbox = self.store.list_incidents(limit=50, environment="sandbox")
        self.assertEqual(sandbox, [])

    async def test_ack_note_and_close(self) -> None:
        svc = self.engine.create_service(self.payload())
        await self.drain(svc["id"], 2, "error")
        inc = self.store.open_incidents(svc["id"], environment="real")[0]
        acked = self.manager.acknowledge(inc["id"], actor_name="值班 SRE", actor_role="sre", note="已联系负责人排查")
        self.assertEqual(acked["owner"], "值班 SRE")
        self.assertTrue(acked["ack_at"])
        self.assertEqual(len(acked["notes"]), 1)
        noted = self.manager.add_note(inc["id"], actor_name="值班 SRE", actor_role="sre", note="怀疑上游变更，继续观察")
        self.assertEqual(len(noted["notes"]), 2)
        with self.assertRaises(IncidentError):
            self.manager.add_note(inc["id"], actor_name="值班 SRE", actor_role="sre", note="   ")
        closed = self.manager.close(inc["id"], actor_name="值班 SRE", actor_role="sre", note="已人工处理")
        self.assertEqual(closed["lifecycle"], "closed")
        self.assertEqual(closed["status"], "closed")
        self.assertTrue(closed["closed_at"])
        with self.assertRaises(IncidentError):
            self.manager.acknowledge(inc["id"], actor_name="值班 SRE", actor_role="sre")
        events = [a["event"] for a in self.store.list_audit_logs(limit=40, environment="real")]
        for expected in ("incident_acknowledged", "incident_note_added", "incident_closed"):
            self.assertIn(expected, events)

    async def test_notification_sent_to_configured_webhook(self) -> None:
        hook = WebhookReceiver()
        try:
            os.environ["OPS_FEISHU_WEBHOOK"] = hook.url
            self.store.set_settings_section("notifications", {"feishu_enabled": True})
            svc = self.engine.create_service(self.payload(failure_threshold=1))
            self.target.set_mode("error")
            await self.engine.run_check(svc["id"], force=True)
            self.assertGreaterEqual(len(hook.received), 1)
            payload = hook.received[0]
            self.assertEqual(payload.get("msg_type"), "text")
            text = payload["content"]["text"]
            self.assertIn("值守 OpsCopilot", text)
            self.assertIn("订单服务健康检查", text)
            logs = [a["event"] for a in self.store.list_audit_logs(limit=60, environment="system")]
            self.assertIn("notification_sent", logs)
        finally:
            hook.stop()
            os.environ.pop("OPS_FEISHU_WEBHOOK", None)

    async def test_scheduler_runs_in_background_without_duplicate_dispatch(self) -> None:
        svc = self.engine.create_service(self.payload(interval_seconds=60))
        sched = MonitorScheduler(self.engine, self.store, poll_seconds=0.05, max_concurrency=4)
        await sched.start()
        try:
            deadline = time.time() + 4
            while time.time() < deadline and self.store.count_samples(svc["id"]) < 1:
                await asyncio.sleep(0.05)
            await asyncio.sleep(0.25)  # 间隔未到，不应重复检测
            self.assertEqual(self.store.count_samples(svc["id"]), 1)
            self.assertEqual(self.target.requests(), 1)
            self.assertTrue(sched.status()["running"])
            self.assertEqual(self.store.get_service(svc["id"])["status"], "healthy")
        finally:
            await sched.stop()
        self.assertFalse(sched.status()["running"])
        self.assertEqual(sched.status()["lease_held"], False)


class TestRestartAndSettingsPersistence(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._env = {k: os.environ.get(k) for k in ENV_KEYS}
        os.environ["OPS_MONITOR_ALLOW_PRIVATE"] = "1"
        for k in ("OPS_MONITOR_ALLOWED_HOSTS", "OPS_FEISHU_WEBHOOK", "OPS_LLM_MODE", "OPS_LLM_API_KEY", "OPS_LLM_MODEL"):
            os.environ.pop(k, None)
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.tmp.name) / "restart.db")
        self.target = ControlledTarget()
        self.target.set_mode("ok")

    async def asyncTearDown(self) -> None:
        self.target.stop()
        self.tmp.cleanup()
        for k, v in self._env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def _stack(self):
        from sandbox.state import SandboxCluster

        store = PlatformStore(self.db_path)
        runtime = OpsAgentRuntime(SandboxCluster(), store)
        manager = IncidentManager(store, runtime, Notifier(store))
        engine = MonitorEngine(store)
        engine.on_events = manager.handle_monitor_events
        return store, runtime, manager, engine

    async def test_monitor_config_and_enabled_tasks_resume_after_restart(self) -> None:
        store1, rt1, _m1, eng1 = self._stack()
        svc = eng1.create_service({
            "name": "重启恢复测试服务", "url": self.target.url, "interval_seconds": 1, "timeout_ms": 500,
            "latency_threshold_ms": 200, "failure_threshold": 2, "recovery_threshold": 2, "enabled": True,
        })
        store1.set_settings_section("general", {"retention_days": 5})
        store1.set_settings_section("approval", {"ttl_seconds": 180})
        rt1.close()
        store1.close()

        # 模拟进程重启：全新 store / runtime / engine / scheduler，共用同一数据库
        store2, rt2, _m2, eng2 = self._stack()
        restored = store2.get_service(svc["id"])
        self.assertIsNotNone(restored)
        self.assertTrue(restored["enabled"])
        self.assertEqual(restored["interval_seconds"], 1)
        self.assertEqual(restored["name"], "重启恢复测试服务")
        self.assertEqual(store2.get_setting("general", "retention_days"), 5)
        self.assertEqual(store2.get_setting("approval", "ttl_seconds"), 180)
        sched = MonitorScheduler(eng2, store2, poll_seconds=0.05, max_concurrency=4)
        await sched.start()
        try:
            deadline = time.time() + 5
            while time.time() < deadline and store2.count_samples(svc["id"]) < 1:
                await asyncio.sleep(0.05)
            self.assertGreaterEqual(store2.count_samples(svc["id"]), 1)
            self.assertEqual(store2.get_service(svc["id"])["status"], "healthy")
        finally:
            await sched.stop()
            rt2.close()
            store2.close()

    async def test_scheduler_lease_single_owner_and_sample_retention(self) -> None:
        store, rt, _m, eng = self._stack()
        try:
            self.assertTrue(store.acquire_scheduler_lease("proc-a", ttl_seconds=10, now=1000.0))
            self.assertFalse(store.acquire_scheduler_lease("proc-b", ttl_seconds=10, now=1001.0))
            self.assertTrue(store.acquire_scheduler_lease("proc-a", ttl_seconds=10, now=1002.0))
            # 租约过期后可被接管（旧进程崩溃场景）
            self.assertTrue(store.acquire_scheduler_lease("proc-b", ttl_seconds=10, now=1020.0))
            store.release_scheduler_lease("proc-b")
            self.assertTrue(store.acquire_scheduler_lease("proc-a", ttl_seconds=10, now=1021.0))

            svc = eng.create_service({"name": "保留期测试", "url": self.target.url, "enabled": True})
            await eng.run_check(svc["id"], force=True)
            old = "2020-01-01T00:00:00Z"
            with store._lock:
                store._conn.execute(
                    "INSERT INTO check_samples(service_id, checked_at, ok, slow, latency_ms, http_status, failure_kind, error, consecutive_failures, consecutive_successes) VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (svc["id"], old, 1, 0, 12, 200, "", "", 0, 1),
                )
                store._conn.commit()
            self.assertEqual(store.count_samples(svc["id"]), 2)
            deleted = store.prune_samples(7)
            self.assertEqual(deleted, 1)
            self.assertEqual(store.count_samples(svc["id"]), 1)
        finally:
            rt.close()
            store.close()


class TestEvaluationRules(unittest.TestCase):
    def test_state_machine_boundaries(self) -> None:
        cfg = {"failure_threshold": 3, "recovery_threshold": 2, "latency_threshold_ms": 100}
        st = {"status": "pending", "consecutive_failures": 0, "consecutive_successes": 0, "consecutive_slow": 0, "consecutive_fast": 0}
        r = evaluate_check(st, {"ok": True, "latency_ms": 20}, cfg)
        self.assertEqual(r["status"], "healthy")
        self.assertEqual(r["events"], ["healthy"])
        for _ in range(2):
            r = evaluate_check(r, {"ok": False, "latency_ms": None}, cfg)
            self.assertNotIn("down", r["events"])
        r = evaluate_check(r, {"ok": False, "latency_ms": None}, cfg)
        self.assertEqual(r["status"], "down")
        self.assertIn("down", r["events"])
        r = evaluate_check(r, {"ok": True, "latency_ms": 20}, cfg)
        self.assertEqual(r["status"], "recovering")
        r = evaluate_check(r, {"ok": True, "latency_ms": 20}, cfg)
        self.assertEqual(r["status"], "healthy")
        self.assertIn("recovered", r["events"])

    def test_real_readonly_guards(self) -> None:
        audit = red_team_audit(
            alert_service="订单服务", root_service="订单服务", proposed_action="restart_service",
            proposed_args={"service": "订单服务"}, actor_role="sre", blackboard={}, debate_round=0,
            can_execute_fn=can_execute_tool, environment="real",
        )
        self.assertEqual(audit["verdict"], "blocked_readonly_env")
        ok = red_team_audit(
            alert_service="订单服务", root_service="订单服务", proposed_action="none",
            proposed_args={}, actor_role="sre", blackboard={}, debate_round=0,
            can_execute_fn=can_execute_tool, environment="real",
        )
        self.assertEqual(ok["verdict"], "readonly_pass")


class TestWriteBlockingInRealEnvironment(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._env = {k: os.environ.get(k) for k in ENV_KEYS}
        os.environ["OPS_MONITOR_ALLOW_PRIVATE"] = "1"
        self.tmp = tempfile.TemporaryDirectory()
        from sandbox.state import SandboxCluster

        self.store = PlatformStore(str(Path(self.tmp.name) / "guard.db"))
        self.cluster = SandboxCluster()
        self.runtime = OpsAgentRuntime(self.cluster, self.store)
        self.target = ControlledTarget()

    async def asyncTearDown(self) -> None:
        self.target.stop()
        self.runtime.close()
        self.store.close()
        self.tmp.cleanup()
        for k, v in self._env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    async def test_real_environment_blocks_sandbox_write_attempts(self) -> None:
        # 1) 图执行节点对真实环境硬拒绝
        out = self.runtime._execute_action_node({"environment": "real", "incident_id": "inc-x", "timeline": []})
        self.assertEqual(out["status"], "blocked_readonly_env")
        self.assertEqual(out["result"]["code"], "readonly_environment")
        # 2) 即使数据库里伪造了一张 real 审批单，决策入口也拒绝
        self.store.create_approval({
            "id": "apr-real-1", "incident_id": "inc-real", "thread_id": "thr-real", "service": "订单服务",
            "tool_name": "restart_service", "tool_args": {"service": "订单服务"}, "expected_version": 1,
            "idempotency_key": "idem-real-1", "status": "pending", "environment": "real",
        })
        res = self.runtime.decide_approval("apr-real-1", "approve", actor_role="sre")
        self.assertFalse(res["result"]["ok"])
        self.assertEqual(res["result"]["code"], "readonly_environment")
        self.assertEqual(self.store.get_approval("apr-real-1")["status"], "pending")
        # 3) 真实监测事件不产生审批单
        notifier = Notifier(self.store)
        manager = IncidentManager(self.store, self.runtime, notifier)
        engine = MonitorEngine(self.store)
        engine.on_events = manager.handle_monitor_events
        svc = engine.create_service({"name": "只读校验", "url": self.target.url, "failure_threshold": 1, "timeout_ms": 300})
        self.target.set_mode("error")
        await engine.run_check(svc["id"], force=True)
        inc = self.store.open_incidents(svc["id"], environment="real")[0]
        self.assertIsNone(self.store.get_approval_by_incident(inc["id"]))
        self.assertEqual(inc["proposed_action"], "none")


if __name__ == "__main__":
    unittest.main()
