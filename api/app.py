# -*- coding: utf-8 -*-
"""值守（OpsCopilot）v2.0 FastAPI 服务端：真实监测 + 多 Agent 诊断 + 受控执行 + 系统设置。"""
import asyncio
import json
import logging
import os
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import Body, FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from agent.graph import OpsAgentRuntime
from core import guard, planner
from core.guard import (
    RATE_LIMIT_MAX_QPS,
    RATE_LIMIT_MIN_QPS,
    approval_ttl_seconds,
)
from core.lifecycle import OPEN_LIFECYCLES, lifecycle_label
from core.notify import Notifier
from core.platform import PlatformStore
from core.present import (
    APPROVAL_CATEGORY_LABELS,
    AUDIT_CATEGORY_LABELS,
    NODE_LABELS,
    actor_label,
    approval_status_label,
    audit_summary,
    env_label,
    mask_value,
    present_approval,
    present_audit,
    present_incident_brief,
    present_incident_detail,
    severity_label,
    svc_cn,
    tool_cn,
)
from core.rbac import HIGH_RISK_WRITE_TOOLS, ROLE_PERMISSIONS, normalize_role, visible_tool_schemas
from core.settings import DEFAULTS, SettingsError, secrets_status
from incidents.manager import IncidentError, IncidentManager
from monitoring.engine import MonitorEngine, MonitorError
from monitoring.evaluator import STATUS_LABELS, failure_label, status_label
from monitoring.scheduler import MonitorScheduler
from monitoring.targets import is_private_target_allowed
from monitoring.telemetry import sample_view
from sandbox.scenarios import SCENARIOS, SCENARIO_BY_ID, inject_scenario
from sandbox.state import SandboxCluster

ROOT = Path(__file__).resolve().parents[1]
DB_PATH = os.environ.get("OPS_DB_PATH", str(ROOT / "data" / "ops_copilot.db"))
VERSION = "2.0.0"
log = logging.getLogger("opscopilot")

DRILL_META: Dict[str, Dict[str, str]] = {
    "bad_release_slow_sql": {"display_name": "订单发版出错", "verifies": "发版故障定位", "expected_action_label": "回滚版本"},
    "traffic_spike_no_limit": {"display_name": "大促流量暴涨", "verifies": "服务流量保护", "expected_action_label": "调整限流"},
    "payment_timeout_bad_config": {"display_name": "支付配置改错", "verifies": "配置故障定位", "expected_action_label": "回滚版本"},
    "search_memory_leak": {"display_name": "检索内存泄漏", "verifies": "资源异常诊断", "expected_action_label": "滚动重启"},
    "multi_service_cascade": {"display_name": "下游连环报错", "verifies": "跨服务根因纠偏", "expected_action_label": "回滚版本"},
    "db_pool_exhausted": {"display_name": "数据库连接耗尽", "verifies": "连接池异常诊断", "expected_action_label": "滚动重启"},
    "readonly_false_alarm": {"display_name": "短暂抖动已自愈", "verifies": "误报抑制", "expected_action_label": "只读结案"},
    "stale_version_conflict": {"display_name": "审批期间配置被改", "verifies": "版本冲突保护", "expected_action_label": "拦截变更"},
}

SETTINGS_SECTION_LABELS = {
    "general": "通用设置",
    "monitoring": "监测策略",
    "model": "模型配置",
    "mcp": "知识库连接",
    "approval": "审批策略",
    "notifications": "通知渠道",
}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(value: str) -> Optional[datetime]:
    if not value:
        return None
    text = value.strip()
    try:
        if len(text) == 10:
            return datetime.strptime(text, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        return datetime.strptime(text.replace("Z", ""), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _remaining(expires_at: str) -> Optional[int]:
    dt = _parse_iso(expires_at or "")
    if not dt:
        return None
    return int((dt - _now()).total_seconds())


# ---------------- 请求模型 ----------------


class InjectRequest(BaseModel):
    scenario_id: str = Field(..., min_length=1)


class DrillRunRequest(BaseModel):
    scenario_id: str = Field(..., min_length=1)
    actor_role: str = Field(default="sre")
    actor_name: str = Field(default="值班 SRE")


class StartIncidentRequest(BaseModel):
    alert_service: str = Field(..., min_length=1)
    alert_message: str = Field(..., min_length=1)
    actor_role: str = Field(default="sre")
    actor_name: str = Field(default="oncall-sre")
    scenario_id: str = Field(default="")


class DecideApprovalRequest(BaseModel):
    decision: str = Field(..., pattern="^(approve|reject)$")
    actor_role: str = Field(default="sre")
    actor_name: str = Field(default="oncall-sre")
    note: str = Field(default="")
    edited_args: Optional[Dict[str, Any]] = None


class BumpVersionRequest(BaseModel):
    service: str = Field(..., min_length=1)
    reason: str = Field(default="另一位值班员手动变更线上配置")


class MCPConnectRequest(BaseModel):
    mode: str = Field(..., pattern="^(http|stdio|demo|off)$")
    endpoint: str = Field(default="")
    token: str = Field(default="")
    actor_role: str = Field(default="admin")
    actor_name: str = Field(default="运维操作员")


class IncidentActionRequest(BaseModel):
    actor_role: str = Field(default="sre")
    actor_name: str = Field(default="值班 SRE")
    note: str = Field(default="")


class SettingsUpdateRequest(BaseModel):
    values: Dict[str, Any] = Field(default_factory=dict)
    actor_role: str = Field(default="admin")
    actor_name: str = Field(default="运维操作员")


def create_app(db_path: Optional[str] = None) -> FastAPI:
    db_file = db_path or DB_PATH
    store = PlatformStore(db_path=db_file)
    cluster = SandboxCluster()
    saved_cluster = store.get_runtime_state("sandbox_cluster")
    if saved_cluster:
        cluster.restore(saved_cluster)
    notifier = Notifier(store)
    runtime = OpsAgentRuntime(cluster=cluster, store=store, notifier=notifier)
    engine = MonitorEngine(store)
    manager = IncidentManager(store, runtime, notifier)
    engine.on_events = manager.handle_monitor_events
    try:
        poll = float(os.environ.get("OPS_MONITOR_TICK", "0.5"))
    except ValueError:
        poll = 0.5
    try:
        max_conc = int(os.environ.get("OPS_MONITOR_MAX_CONCURRENCY", "8"))
    except ValueError:
        max_conc = 8
    scheduler = MonitorScheduler(engine, store, poll_seconds=poll, max_concurrency=max_conc)

    def persist_cluster() -> None:
        try:
            store.set_runtime_state("sandbox_cluster", cluster.export_state())
        except Exception:
            log.exception("保存演练靶场快照失败")

    def apply_initial_settings() -> None:
        stored = store.get_stored_settings()
        settings = store.get_settings()
        if "approval" in stored:
            guard.set_runtime_approval_ttl(int(store.get_setting("approval", "ttl_seconds")))
        else:
            guard.set_runtime_approval_ttl(None)
        if "model" in stored:
            planner.set_runtime_config(settings["model"])
        else:
            planner.set_runtime_config(None)
        if "mcp" in stored:
            mcp = settings["mcp"]
            runtime.toolkit.configure_mcp(str(mcp.get("mode") or "off"), str(mcp.get("endpoint") or ""))

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        apply_initial_settings()
        await scheduler.start()
        try:
            yield
        finally:
            await scheduler.stop()
            runtime.close()
            store.close()

    app = FastAPI(title="值守 · OpsCopilot", version=VERSION, lifespan=lifespan)
    app.state.store = store
    app.state.cluster = cluster
    app.state.runtime = runtime
    app.state.notifier = notifier
    app.state.engine = engine
    app.state.manager = manager
    app.state.scheduler = scheduler

    assets_dir = ROOT / "web" / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    # ================= 基础页面与健康检查 =================

    @app.get("/")
    def index():
        return FileResponse(ROOT / "web" / "index.html")

    @app.get("/logo.png")
    def logo_png():
        return FileResponse(ROOT / "docs" / "logo.png", media_type="image/png")

    @app.get("/health")
    def health() -> Dict[str, Any]:
        return {
            "status": "ok",
            "name": "ops-copilot",
            "version": VERSION,
            "services": len(cluster.list_services()),
            "scenarios": len(SCENARIOS),
            "approval_ttl_seconds": approval_ttl_seconds(),
            "checkpointer": runtime.checkpointer_info(),
            "planner": runtime.planner_info(),
            "mcp": runtime.toolkit.mcp_status(),
            "scheduler": scheduler.status(),
            "monitor_services": len(store.list_services()),
        }

    @app.get("/config")
    def get_config() -> Dict[str, Any]:
        return {
            "version": VERSION,
            "approval_ttl_seconds": approval_ttl_seconds(),
            "write_tools": sorted(HIGH_RISK_WRITE_TOOLS),
            "roles": {role: {"label": cfg["label"], "can_approve": cfg["can_approve"]} for role, cfg in ROLE_PERMISSIONS.items()},
            "checkpointer": runtime.checkpointer_info(),
            "planner": runtime.planner_info(),
            "mcp": runtime.toolkit.mcp_status(),
            "scheduler": scheduler.status(),
        }

    @app.get("/roles")
    def get_roles() -> Dict[str, Any]:
        out = {}
        for role, cfg in ROLE_PERMISSIONS.items():
            out[role] = {"label": cfg["label"], "can_approve": cfg["can_approve"], "tools": visible_tool_schemas(role)}
        return {"roles": out}

    @app.get("/scenarios")
    def list_scenarios() -> Dict[str, Any]:
        return {"items": SCENARIOS}

    # ================= 真实监测（服务配置与检测） =================

    def _service_view(svc: Dict[str, Any], detail: bool = False) -> Dict[str, Any]:
        since24 = _iso(_now() - timedelta(hours=24))
        avail = store.availability(svc["id"], since24)
        view: Dict[str, Any] = {
            "id": svc["id"], "name": svc["name"], "description": svc.get("description") or "",
            "env_label": svc.get("env_label") or "", "url": svc["url"], "method": svc["method"],
            "expected_status": svc["expected_status"], "interval_seconds": svc["interval_seconds"],
            "timeout_ms": svc["timeout_ms"], "latency_threshold_ms": svc["latency_threshold_ms"],
            "failure_threshold": svc["failure_threshold"], "recovery_threshold": svc["recovery_threshold"],
            "enabled": svc["enabled"], "dependencies": svc.get("dependencies") or [],
            "status": svc["status"], "status_label": status_label(svc["status"]), "status_since": svc.get("status_since") or "",
            "consecutive_failures": svc.get("consecutive_failures") or 0,
            "consecutive_successes": svc.get("consecutive_successes") or 0,
            "consecutive_slow": svc.get("consecutive_slow") or 0,
            "last_checked_at": svc.get("last_checked_at") or "", "last_latency_ms": svc.get("last_latency_ms"),
            "last_http_status": svc.get("last_http_status"), "last_failure_kind": svc.get("last_failure_kind") or "",
            "last_failure_label": failure_label(svc.get("last_failure_kind") or "") if svc.get("last_failure_kind") else "",
            "last_error": svc.get("last_error") or "",
            "availability_24h": avail.get("availability_pct"), "samples_24h": avail.get("total", 0),
            "trend": [
                {"checked_at": t.get("checked_at"), "ok": bool(t.get("ok")), "slow": bool(t.get("slow")), "latency_ms": t.get("latency_ms")}
                for t in store.trend(svc["id"], 24)
            ],
            "created_at": svc.get("created_at") or "", "updated_at": svc.get("updated_at") or "",
        }
        if detail:
            view["latency_24h"] = store.latency_stats(svc["id"], since24)
            view["recent_checks"] = [sample_view(s) for s in store.recent_samples(svc["id"], 60)]
            view["incidents"] = [present_incident_brief(i) for i in store.list_incidents(limit=30, service_id=svc["id"], environment="real")]
        return view

    def _raise_monitor_error(e: MonitorError):
        raise HTTPException(status_code=400 if e.code != "not_found" else 404,
                            detail={"code": e.code, "message": str(e), "field": e.field})

    def _require_operator(role: str, action: str = "执行该操作") -> str:
        normalized = normalize_role(role)
        if normalized == "intern":
            raise HTTPException(status_code=403, detail={"code": "rbac_denied", "message": f"当前身份为只读实习研发，无权{action}"})
        return normalized

    @app.get("/api/monitor/services")
    def api_list_services() -> Dict[str, Any]:
        return {
            "items": [_service_view(s) for s in store.list_services()],
            "defaults": engine.defaults(),
            "private_targets_allowed": is_private_target_allowed(),
        }

    @app.post("/api/monitor/services")
    def api_create_service(body: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
        payload = dict(body)
        actor = str(payload.pop("actor_name", "") or "运维操作员")
        role = _require_operator(str(payload.pop("actor_role", "admin")), "添加监测服务")
        try:
            svc = engine.create_service(payload, actor=actor, role=role)
        except MonitorError as e:
            _raise_monitor_error(e)
        return {"service": _service_view(svc)}

    @app.get("/api/monitor/services/{service_id}")
    def api_get_service(service_id: str) -> Dict[str, Any]:
        svc = store.get_service(service_id)
        if not svc:
            raise HTTPException(status_code=404, detail={"code": "not_found", "message": "监测服务不存在"})
        return {"service": _service_view(svc, detail=True)}

    @app.put("/api/monitor/services/{service_id}")
    def api_update_service(service_id: str, body: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
        payload = dict(body)
        actor = str(payload.pop("actor_name", "") or "运维操作员")
        role = _require_operator(str(payload.pop("actor_role", "admin")), "修改监测服务")
        try:
            svc = engine.update_service(service_id, payload, actor=actor, role=role)
        except MonitorError as e:
            _raise_monitor_error(e)
        return {"service": _service_view(svc)}

    @app.post("/api/monitor/services/{service_id}/pause")
    def api_pause_service(service_id: str, body: Dict[str, Any] = Body(default={})) -> Dict[str, Any]:
        role = _require_operator(str(body.get("actor_role") or "admin"), "暂停监测")
        try:
            svc = engine.pause_service(service_id, actor=str(body.get("actor_name") or "运维操作员"), role=role)
        except MonitorError as e:
            _raise_monitor_error(e)
        return {"service": _service_view(svc)}

    @app.post("/api/monitor/services/{service_id}/resume")
    def api_resume_service(service_id: str, body: Dict[str, Any] = Body(default={})) -> Dict[str, Any]:
        role = _require_operator(str(body.get("actor_role") or "admin"), "恢复监测")
        try:
            svc = engine.resume_service(service_id, actor=str(body.get("actor_name") or "运维操作员"), role=role)
        except MonitorError as e:
            _raise_monitor_error(e)
        return {"service": _service_view(svc)}

    @app.delete("/api/monitor/services/{service_id}")
    def api_delete_service(service_id: str, actor_role: str = "admin", actor_name: str = "") -> Dict[str, Any]:
        role = _require_operator(actor_role, "删除监测服务")
        try:
            return engine.delete_service(service_id, actor=actor_name or "运维操作员", role=role)
        except MonitorError as e:
            _raise_monitor_error(e)

    @app.post("/api/monitor/services/{service_id}/check-now")
    async def api_check_now(service_id: str) -> Dict[str, Any]:
        try:
            res = await engine.run_check(service_id, force=True, run_events=False)
        except MonitorError as e:
            _raise_monitor_error(e)
        if res is None:
            raise HTTPException(status_code=409, detail={"code": "busy", "message": "该服务正在检测中，请稍后再试"})
        if res.get("events"):
            await asyncio.to_thread(engine.on_events, res["service"], res["events"], res["check"])
        fresh = store.get_service(service_id) or res["service"]
        latest_inc = store.last_incident_for_service(service_id, environment="real")
        return {
            "check": sample_view(res["check"]),
            "events": res["events"],
            "service": _service_view(fresh),
            "latest_incident": present_incident_brief(latest_inc) if latest_inc else None,
        }

    @app.post("/api/monitor/test-connection")
    async def api_test_connection(body: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
        try:
            result = await engine.test_connection(body)
        except MonitorError as e:
            _raise_monitor_error(e)
        return result

    # ================= 故障事件 =================

    def _raise_incident_error(e: Exception):
        if isinstance(e, KeyError):
            raise HTTPException(status_code=404, detail={"code": "not_found", "message": str(e).strip("'")})
        if isinstance(e, IncidentError):
            status = 409 if e.code == "approval_pending" else 400
            raise HTTPException(status_code=status, detail={"code": e.code, "message": str(e)})
        raise HTTPException(status_code=400, detail={"code": "bad_request", "message": str(e)})

    @app.get("/api/incidents")
    def api_list_incidents(
        lifecycle: str = "", environment: str = "", service_id: str = "", service: str = "", kind: str = "",
        since: str = "", until: str = "", limit: int = 100, offset: int = 0,
    ) -> Dict[str, Any]:
        cap = max(1, min(limit, 300))
        if service:
            rows = store.list_incidents(
                limit=300, offset=0, environment=environment or None,
                lifecycle=lifecycle or None, kind=kind or None, since=since or None, until=until or None,
            )
            rows = [i for i in rows if service in (i.get("service_id"), i.get("root_service"), i.get("alert_service"))]
            items = rows[max(0, offset): max(0, offset) + cap]
        else:
            items = store.list_incidents(
                limit=cap, offset=max(0, offset), environment=environment or None,
                lifecycle=lifecycle or None, service_id=service_id or None, kind=kind or None,
                since=since or None, until=until or None,
            )
        return {"items": [present_incident_brief(i) for i in items]}

    @app.get("/api/incidents/{incident_id}")
    def api_get_incident(incident_id: str) -> Dict[str, Any]:
        inc = store.get_incident(incident_id)
        if not inc:
            raise HTTPException(status_code=404, detail={"code": "not_found", "message": "故障事件不存在"})
        return {"incident": present_incident_detail(store, inc)}

    @app.post("/api/incidents/{incident_id}/ack")
    def api_ack_incident(incident_id: str, req: IncidentActionRequest) -> Dict[str, Any]:
        _require_operator(req.actor_role, "确认处置故障事件")
        try:
            inc = manager.acknowledge(incident_id, actor_name=req.actor_name, actor_role=normalize_role(req.actor_role), note=req.note)
        except Exception as e:  # noqa: BLE001
            _raise_incident_error(e)
        return {"incident": present_incident_detail(store, inc)}

    @app.post("/api/incidents/{incident_id}/note")
    def api_note_incident(incident_id: str, req: IncidentActionRequest) -> Dict[str, Any]:
        _require_operator(req.actor_role, "补充故障事件说明")
        try:
            inc = manager.add_note(incident_id, actor_name=req.actor_name, actor_role=normalize_role(req.actor_role), note=req.note)
        except Exception as e:  # noqa: BLE001
            _raise_incident_error(e)
        return {"incident": present_incident_detail(store, inc)}

    @app.post("/api/incidents/{incident_id}/close")
    def api_close_incident(incident_id: str, req: IncidentActionRequest) -> Dict[str, Any]:
        _require_operator(req.actor_role, "归档故障事件")
        try:
            inc = manager.close(incident_id, actor_name=req.actor_name, actor_role=normalize_role(req.actor_role), note=req.note)
        except Exception as e:  # noqa: BLE001
            _raise_incident_error(e)
        return {"incident": present_incident_detail(store, inc)}

    # ================= 变更审批 =================

    @app.get("/api/approvals")
    def api_list_approvals(category: str = "", limit: int = 100) -> Dict[str, Any]:
        runtime.sweep_expired_approvals()
        raw = store.list_approvals(limit=500, environment="sandbox")
        presented = [present_approval(store, a) for a in raw]
        counts = {k: 0 for k in APPROVAL_CATEGORY_LABELS}
        for a in presented:
            counts[a["category"]] = counts.get(a["category"], 0) + 1
        if category:
            presented = [a for a in presented if a["category"] == category]
        return {"items": presented[: max(1, min(limit, 300))], "counts": counts, "category_labels": APPROVAL_CATEGORY_LABELS}

    @app.get("/api/approvals/{approval_id}")
    def api_get_approval(approval_id: str) -> Dict[str, Any]:
        runtime.sweep_expired_approvals()
        apr = store.get_approval(approval_id)
        if not apr:
            raise HTTPException(status_code=404, detail={"code": "not_found", "message": "审批单不存在"})
        inc = store.get_incident(apr["incident_id"])
        return {"approval": present_approval(store, apr, incident=inc), "incident": present_incident_brief(inc) if inc else None}

    # ================= 故障演练（隔离沙箱） =================

    @app.get("/api/drill/scenarios")
    def api_drill_scenarios() -> Dict[str, Any]:
        items = []
        for sc in SCENARIOS:
            meta = DRILL_META.get(sc["id"], {})
            items.append({
                **sc,
                "display_name": meta.get("display_name") or sc["title"],
                "verifies": meta.get("verifies") or sc["description"][:12],
                "expected_action_label": meta.get("expected_action_label") or tool_cn(sc["expected_action"]),
            })
        pending = [a for a in store.list_approvals(200, environment="sandbox") if a["status"] in ("pending", "deciding")]
        return {"items": items, "sandbox_services": cluster.snapshot(), "pending_approvals": len(pending)}

    @app.post("/api/drill/run")
    def api_drill_run(req: DrillRunRequest) -> Dict[str, Any]:
        if req.scenario_id not in SCENARIO_BY_ID:
            raise HTTPException(status_code=404, detail={"code": "not_found", "message": f"未知故障剧本: {req.scenario_id}"})
        runtime.invalidate_sandbox_approvals("演练环境已重新注入故障，旧审批单失效")
        res_inject = inject_scenario(cluster, req.scenario_id)
        persist_cluster()
        store.append_audit("演练系统", "admin", "fault_injected", {"scenario_id": req.scenario_id}, environment="sandbox")
        sc = SCENARIO_BY_ID[req.scenario_id]
        role = normalize_role(req.actor_role)
        actor = req.actor_name or actor_label(req.actor_role, role)
        res = runtime.start_incident(
            alert_service=sc["alert_service"], alert_message=sc["alert_message"],
            actor_role=role, actor_name=actor, scenario_id=req.scenario_id,
        )
        inc = res["incident"]
        apr = res["pending_approval"]
        return {
            "incident": present_incident_detail(store, inc),
            "pending_approval": present_approval(store, apr, incident=inc) if apr else None,
        }

    # ================= 审计 =================

    @app.get("/api/audit")
    def api_audit(
        environment: str = "", category: str = "", service: str = "",
        since: str = "", until: str = "", limit: int = 200,
    ) -> Dict[str, Any]:
        rows = store.list_audit_logs(limit=800, environment=environment or None, since=since or None, until=until or None)
        service_id = ""
        service_name = service
        if service:
            real_svc = store.get_service(service)
            if real_svc:
                service_id = real_svc["id"]
                service_name = real_svc["name"]
        out: List[Dict[str, Any]] = []
        for r in rows:
            p = present_audit(r)
            if category and p["category"] != category:
                continue
            if service:
                blob = json.dumps(r.get("detail") or {}, ensure_ascii=False)
                if not ((service_id and service_id in blob) or (service_name and service_name in blob) or (service in blob)):
                    continue
            out.append(p)
            if len(out) >= max(1, min(limit, 500)):
                break
        return {
            "items": out,
            "categories": [{"key": k, "label": v} for k, v in AUDIT_CATEGORY_LABELS.items()],
        }

    # ================= 运行概览 =================

    @app.get("/api/overview")
    def api_overview() -> Dict[str, Any]:
        runtime.sweep_expired_approvals()
        now = _now()
        since24 = _iso(now - timedelta(hours=24))
        services = store.list_services()
        views = [_service_view(s) for s in services]
        healthy = sum(1 for s in services if s["status"] == "healthy")
        abnormal = sum(1 for s in services if s["status"] in ("down", "slow"))
        recovering = sum(1 for s in services if s["status"] == "recovering")
        paused = sum(1 for s in services if s["status"] == "paused")
        waiting_first = sum(1 for s in services if s["status"] == "pending")

        real_all = store.list_incidents(limit=300, environment="real")
        open_real = [i for i in real_all if i.get("lifecycle") in OPEN_LIFECYCLES and not i.get("resolved_at")]
        awaiting_ack = [i for i in open_real if i.get("lifecycle") == "awaiting_human" and not i.get("ack_at")]

        raw_approvals = store.list_approvals(limit=300, environment="sandbox")
        presented = [present_approval(store, a) for a in raw_approvals]
        pending_aprs = [a for a in presented if a["category"] == "pending"]
        expiring = []
        for a in pending_aprs:
            rem = _remaining(a.get("expires_at") or "")
            a["remaining_seconds"] = rem
            if rem is not None and rem <= 300:
                expiring.append(a)

        events: List[Dict[str, Any]] = []
        for inc in store.list_incidents(limit=60):
            brief = present_incident_brief(inc)
            events.append({
                "kind": "incident", "at": inc.get("created_at") or "",
                "title": f"发生{('演练' if brief['environment'] == 'sandbox' else '故障')}：{brief['title']}",
                "summary": f"{brief['service_name']} · {brief['lifecycle_label']}",
                "incident_id": brief["id"], "environment": brief["environment"],
                "environment_label": brief["environment_label"], "lifecycle_label": brief["lifecycle_label"],
            })
            if inc.get("resolved_at"):
                events.append({
                    "kind": "recovery", "at": inc.get("resolved_at"),
                    "title": f"已恢复：{brief['title']}", "summary": f"{brief['service_name']} 恢复确认完成",
                    "incident_id": brief["id"], "environment": brief["environment"],
                    "environment_label": brief["environment_label"], "lifecycle_label": "已恢复",
                })
        for apr in raw_approvals:
            if apr["status"] == "executed":
                events.append({
                    "kind": "change", "at": apr.get("updated_at") or "",
                    "title": f"变更已执行：{tool_cn(apr['tool_name'])} · {svc_cn(apr['service'])}",
                    "summary": f"审批单 {apr['id']} 执行成功并完成指标复检",
                    "incident_id": apr["incident_id"], "environment": "sandbox",
                    "environment_label": "故障演练", "lifecycle_label": "已执行",
                })
        events.sort(key=lambda e: e["at"], reverse=True)

        return {
            "generated_at": _iso(now),
            "summary": {
                "monitored_services": len(services),
                "healthy_services": healthy,
                "abnormal_services": abnormal,
                "recovering_services": recovering,
                "paused_services": paused,
                "waiting_first_check": waiting_first,
                "pending_incidents": len(open_real),
                "pending_approvals": len(pending_aprs),
            },
            "services": views,
            "todo": {
                "open_incidents": [present_incident_brief(i) for i in open_real[:8]],
                "awaiting_ack": [present_incident_brief(i) for i in awaiting_ack[:8]],
                "pending_approvals": pending_aprs[:8],
                "expiring_approvals": expiring[:8],
            },
            "recent_events": events[:14],
            "real_data_only": True,
        }

    # ================= 系统设置 =================

    def _settings_payload() -> Dict[str, Any]:
        stored = store.get_stored_settings()
        settings = store.get_settings()
        # 模型：未保存过设置时展示环境变量实际生效的模式
        if "model" in stored:
            model_cfg = dict(settings["model"])
        else:
            pst = planner.planner_status()
            model_cfg = {
                "mode": pst["mode"],
                "base_url": pst.get("base_url") or DEFAULTS["model"]["base_url"],
                "model": pst["model"] if pst["mode"] == "llm" else (os.environ.get("OPS_LLM_MODEL") or DEFAULTS["model"]["model"]),
            }
        # 知识库：未保存过设置时展示环境变量生效的模式
        mcp_status = runtime.toolkit.mcp_status()
        if "mcp" in stored:
            mcp_cfg = dict(settings["mcp"])
        else:
            mcp_cfg = {"mode": mcp_status.get("mode") or "off", "endpoint": mcp_status.get("endpoint") if mcp_status.get("mode") == "http" else ""}
        return {
            "general": settings["general"],
            "monitoring": settings["monitoring"],
            "model": model_cfg,
            "mcp": mcp_cfg,
            "approval": {
                "ttl_seconds": approval_ttl_seconds(),
                "bounds": {
                    "rate_limit_qps": [RATE_LIMIT_MIN_QPS, RATE_LIMIT_MAX_QPS],
                    "note": "审批单锁定目标服务，不允许改到其他服务；回滚版本必须在可回滚清单内；限流阈值 100–10000 QPS；未知参数一律拒绝。",
                },
            },
            "notifications": {"feishu_enabled": bool(settings["notifications"]["feishu_enabled"]), "feishu_configured": notifier.configured(), "env_var": "OPS_FEISHU_WEBHOOK"},
            "secrets": secrets_status(),
            "runtime": {
                "planner": planner.planner_status(),
                "mcp": mcp_status,
                "notifications": notifier.status(),
                "retention_days": settings["general"]["retention_days"],
            },
        }

    @app.get("/api/settings")
    def api_get_settings() -> Dict[str, Any]:
        return _settings_payload()

    @app.put("/api/settings/{section}")
    def api_put_settings(section: str, req: SettingsUpdateRequest) -> Dict[str, Any]:
        if section == "mcp":
            raise HTTPException(status_code=400, detail={"code": "use_connect", "message": "知识库连接请通过连接测试接口保存"})
        if section not in ("general", "monitoring", "model", "approval", "notifications"):
            raise HTTPException(status_code=404, detail={"code": "unknown_section", "message": f"未知设置分类: {section}"})
        _require_operator(req.actor_role, "修改系统设置")
        try:
            clean = store.set_settings_section(section, req.values)
        except SettingsError as e:
            raise HTTPException(status_code=400, detail={"code": "invalid_setting", "message": str(e)})
        if section == "approval":
            guard.set_runtime_approval_ttl(int(store.get_setting("approval", "ttl_seconds")))
        elif section == "model":
            planner.set_runtime_config(store.get_settings()["model"])
        elif section == "general" and "retention_days" in clean:
            store.prune_samples(int(store.get_setting("general", "retention_days")))
        store.append_audit(
            actor=req.actor_name, role=normalize_role(req.actor_role), event="settings_changed",
            detail={"section": section, "section_label": SETTINGS_SECTION_LABELS.get(section, section), "changed": sorted(clean.keys()), "values": mask_value(clean)},
            environment="system",
        )
        return {"ok": True, "settings": _settings_payload()}

    @app.post("/api/settings/model/test")
    def api_model_test(body: Dict[str, Any] = Body(default={})) -> Dict[str, Any]:
        _require_operator(str(body.get("actor_role") or "admin"), "测试模型连接")
        return planner.test_llm_connection(base_url=body.get("base_url"), model=body.get("model"))

    @app.post("/api/settings/notifications/test")
    def api_notify_test(body: Dict[str, Any] = Body(default={})) -> Dict[str, Any]:
        _require_operator(str(body.get("actor_role") or "admin"), "发送测试通知")
        res = notifier.send(
            title="测试通知：值守 OpsCopilot 通知渠道连通性测试",
            lines=["这是一条由系统设置页触发的测试消息。", "收到说明飞书 Webhook 配置可用。"],
            event="notification_test", environment="system", force=True,
        )
        if res.get("skipped"):
            return {"ok": False, "error": res.get("reason") or "通知渠道未配置"}
        return res

    @app.post("/api/settings/mcp/connect")
    def api_mcp_connect(req: MCPConnectRequest) -> Dict[str, Any]:
        _require_operator(req.actor_role, "修改知识库连接")
        res = runtime.toolkit.configure_mcp(req.mode, req.endpoint, token="")
        ok = bool(res.get("ok"))
        if ok:
            store.replace_mcp_settings(req.mode, req.endpoint.strip() if req.mode == "http" else "")
        store.append_audit(
            actor=req.actor_name, role=normalize_role(req.actor_role), event="mcp_configured",
            detail={"mode": req.mode, "endpoint": req.endpoint if req.mode == "http" else "", "ok": ok, "error": res.get("error", "")},
            environment="system",
        )
        return {"ok": ok, "error": res.get("error", ""), "tools": res.get("tools", []), "status": runtime.toolkit.mcp_status(), "settings": _settings_payload()}

    @app.get("/api/about")
    def api_about() -> Dict[str, Any]:
        settings = store.get_settings()
        return {
            "name": "值守 OpsCopilot",
            "version": VERSION,
            "runtime_mode": "单进程 · FastAPI lifespan 后台调度",
            "components": {
                "database": {"name": "SQLite WAL", "ok": True, "detail": f"业务库已连接，检测样本保留 {settings['general']['retention_days']} 天"},
                "checkpointer": {"name": "LangGraph SQLite Checkpointer", "ok": bool(runtime.checkpointer_info().get("persistent")), "detail": json.dumps(runtime.checkpointer_info(), ensure_ascii=False)},
                "scheduler": {"name": "真实监测调度器", "ok": bool(scheduler.status().get("running") or scheduler.status().get("checks_started")), "detail": f"轮询 {scheduler.poll_seconds}s，并发上限 {scheduler.max_concurrency}"},
                "planner": {"name": "诊断规划器", "ok": True, "detail": f"当前模式：{'大模型诊断' if planner.planner_status()['mode'] == 'llm' else '离线规则诊断'}"},
                "mcp": {"name": "言据知识库 MCP", "ok": bool(runtime.toolkit.mcp_status().get("connected")), "detail": runtime.toolkit.mcp_status().get("last_error") or ("已连接" if runtime.toolkit.mcp_status().get("connected") else "未连接（使用内置规范兜底）")},
                "notifications": {"name": "飞书通知", "ok": bool(notifier.configured() and notifier.enabled()), "detail": ("已启用" if notifier.enabled() else "未启用") + ("，Webhook 已配置" if notifier.configured() else "，Webhook 未配置")},
            },
        }

    # ================= 旧版兼容接口（演练 / 审批 / 审计） =================

    @app.get("/services")
    def list_services() -> Dict[str, Any]:
        return cluster.snapshot()

    @app.post("/sandbox/reset")
    def reset_sandbox() -> Dict[str, Any]:
        invalidated = runtime.invalidate_sandbox_approvals("故障演练环境已重置，旧审批单失效")
        snap = cluster.reset()
        persist_cluster()
        store.append_audit("值守系统", "admin", "sandbox_reset", {"services": len(snap["services"]), "invalidated_approvals": invalidated}, environment="sandbox")
        return snap

    @app.post("/sandbox/inject")
    def inject_fault(req: InjectRequest) -> Dict[str, Any]:
        if req.scenario_id not in SCENARIO_BY_ID:
            raise HTTPException(status_code=404, detail=f"未知故障剧本: {req.scenario_id}")
        runtime.invalidate_sandbox_approvals("演练环境已重新注入故障，旧审批单失效")
        res = inject_scenario(cluster, req.scenario_id)
        persist_cluster()
        store.append_audit("演练系统", "admin", "fault_injected", {"scenario_id": req.scenario_id}, environment="sandbox")
        return res

    @app.post("/sandbox/bump-version")
    def bump_version(req: BumpVersionRequest) -> Dict[str, Any]:
        try:
            new_ver = cluster.bump_config_version(req.service, req.reason)
        except ValueError as e:
            raise HTTPException(status_code=404, detail=str(e))
        persist_cluster()
        store.append_audit("外部值班员", "sre", "external_config_bumped", {
            "service": req.service, "new_config_version": new_ver, "reason": req.reason,
        }, environment="sandbox")
        return {"service": req.service, "new_config_version": new_ver, "snapshot": cluster.snapshot()}

    @app.post("/incidents/start")
    def start_incident(req: StartIncidentRequest) -> Dict[str, Any]:
        if not cluster.get_service(req.alert_service):
            raise HTTPException(status_code=404, detail=f"服务不存在: {req.alert_service}")
        return runtime.start_incident(
            alert_service=req.alert_service,
            alert_message=req.alert_message,
            actor_role=normalize_role(req.actor_role),
            actor_name=req.actor_name,
            scenario_id=req.scenario_id,
        )

    @app.get("/incidents")
    def list_incidents(limit: int = 20) -> Dict[str, Any]:
        expired = runtime.sweep_expired_approvals()
        return {"items": store.list_incidents(max(1, min(limit, 100))), "expired": len(expired)}

    @app.get("/incidents/{incident_id}")
    def get_incident(incident_id: str) -> Dict[str, Any]:
        inc = store.get_incident(incident_id)
        if not inc:
            raise HTTPException(status_code=404, detail=f"故障单不存在: {incident_id}")
        return inc

    @app.get("/approvals")
    def list_approvals(status: str = "", limit: int = 20) -> Dict[str, Any]:
        expired = runtime.sweep_expired_approvals()
        return {"items": store.list_approvals(max(1, min(limit, 100)), status=status), "expired": len(expired)}

    @app.get("/approvals/{approval_id}")
    def get_approval(approval_id: str) -> Dict[str, Any]:
        apr = store.get_approval(approval_id)
        if not apr:
            raise HTTPException(status_code=404, detail=f"审批单不存在: {approval_id}")
        return apr

    @app.post("/approvals/{approval_id}/decide")
    def decide_approval(approval_id: str, req: DecideApprovalRequest) -> Dict[str, Any]:
        try:
            result = runtime.decide_approval(
                approval_id=approval_id,
                decision=req.decision,
                actor_role=normalize_role(req.actor_role),
                actor_name=req.actor_name,
                note=req.note,
                edited_args=req.edited_args,
            )
        except KeyError as e:
            raise HTTPException(status_code=404, detail=str(e))
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        persist_cluster()
        return result

    @app.get("/mcp/status")
    def mcp_status() -> Dict[str, Any]:
        return runtime.toolkit.mcp_status()

    @app.post("/mcp/connect")
    def mcp_connect(req: MCPConnectRequest) -> Dict[str, Any]:
        _require_operator(req.actor_role, "修改知识库连接")
        res = runtime.toolkit.configure_mcp(req.mode, req.endpoint, token="")
        if res.get("ok"):
            store.replace_mcp_settings(req.mode, req.endpoint.strip() if req.mode == "http" else "")
        store.append_audit(req.actor_name, normalize_role(req.actor_role), "mcp_configured", {
            "mode": req.mode, "endpoint": req.endpoint if req.mode == "http" else "", "ok": res.get("ok"), "error": res.get("error", ""),
            "server": (res.get("status") or {}).get("server", ""),
        }, environment="system")
        return res

    @app.get("/audit")
    def list_audit(limit: int = 40) -> Dict[str, Any]:
        return {"items": store.list_audit_logs(max(1, min(limit, 200)))}

    return app


app = create_app()
