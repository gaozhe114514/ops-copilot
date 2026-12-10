# -*- coding: utf-8 -*-
"""值守（OpsCopilot）FastAPI 服务端。"""
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Dict, Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from agent.graph import OpsAgentRuntime
from core.audit import AuditStore
from core.guard import approval_ttl_seconds
from core.rbac import HIGH_RISK_WRITE_TOOLS, ROLE_PERMISSIONS, normalize_role, visible_tool_schemas
from sandbox.scenarios import SCENARIOS, SCENARIO_BY_ID, inject_scenario
from sandbox.state import SandboxCluster

ROOT = Path(__file__).resolve().parents[1]
DB_PATH = os.environ.get("OPS_DB_PATH", str(ROOT / "data" / "ops_copilot.db"))


@asynccontextmanager
async def lifespan(_: FastAPI):
    yield
    # 关闭时释放 MCP 子进程与持久化连接，避免留下孤儿进程
    runtime.close()


app = FastAPI(title="值守 · OpsCopilot", version="0.2.0", lifespan=lifespan)

cluster = SandboxCluster()
store = AuditStore(db_path=DB_PATH)
runtime = OpsAgentRuntime(cluster=cluster, store=store)


class InjectRequest(BaseModel):
    scenario_id: str = Field(..., min_length=1)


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
        "version": "0.3.0",
        "services": len(cluster.list_services()),
        "scenarios": len(SCENARIOS),
        "approval_ttl_seconds": approval_ttl_seconds(),
        "checkpointer": runtime.checkpointer_info(),
        "planner": runtime.planner_info(),
        "mcp": runtime.toolkit.mcp_status(),
    }


@app.get("/config")
def get_config() -> Dict[str, Any]:
    return {
        "approval_ttl_seconds": approval_ttl_seconds(),
        "write_tools": sorted(HIGH_RISK_WRITE_TOOLS),
        "roles": {
            role: {"label": cfg["label"], "can_approve": cfg["can_approve"]}
            for role, cfg in ROLE_PERMISSIONS.items()
        },
        "checkpointer": runtime.checkpointer_info(),
        "planner": runtime.planner_info(),
        "mcp": runtime.toolkit.mcp_status(),
    }


@app.get("/roles")
def get_roles() -> Dict[str, Any]:
    out = {}
    for role, cfg in ROLE_PERMISSIONS.items():
        out[role] = {
            "label": cfg["label"],
            "can_approve": cfg["can_approve"],
            "tools": visible_tool_schemas(role),
        }
    return {"roles": out}


@app.get("/scenarios")
def list_scenarios() -> Dict[str, Any]:
    return {"items": SCENARIOS}


@app.get("/services")
def list_services() -> Dict[str, Any]:
    return cluster.snapshot()


@app.post("/sandbox/reset")
def reset_sandbox() -> Dict[str, Any]:
    snap = cluster.reset()
    store.append_audit("system", "admin", "sandbox_reset", {"services": len(snap["services"])})
    return snap


@app.post("/sandbox/inject")
def inject_fault(req: InjectRequest) -> Dict[str, Any]:
    if req.scenario_id not in SCENARIO_BY_ID:
        raise HTTPException(status_code=404, detail=f"未知故障剧本: {req.scenario_id}")
    res = inject_scenario(cluster, req.scenario_id)
    store.append_audit("simulator", "admin", "fault_injected", {"scenario_id": req.scenario_id})
    return res


@app.post("/sandbox/bump-version")
def bump_version(req: BumpVersionRequest) -> Dict[str, Any]:
    try:
        new_ver = cluster.bump_config_version(req.service, req.reason)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    store.append_audit("external-sre", "sre", "external_config_bumped", {
        "service": req.service, "new_config_version": new_ver, "reason": req.reason,
    })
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
    return {
        "items": store.list_approvals(max(1, min(limit, 100)), status=status),
        "expired": len(expired),
    }


@app.get("/approvals/{approval_id}")
def get_approval(approval_id: str) -> Dict[str, Any]:
    apr = store.get_approval(approval_id)
    if not apr:
        raise HTTPException(status_code=404, detail=f"审批单不存在: {approval_id}")
    return apr


@app.post("/approvals/{approval_id}/decide")
def decide_approval(approval_id: str, req: DecideApprovalRequest) -> Dict[str, Any]:
    try:
        return runtime.decide_approval(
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


@app.get("/mcp/status")
def mcp_status() -> Dict[str, Any]:
    return runtime.toolkit.mcp_status()


@app.post("/mcp/connect")
def mcp_connect(req: MCPConnectRequest) -> Dict[str, Any]:
    res = runtime.toolkit.configure_mcp(req.mode, req.endpoint, token=req.token)
    store.append_audit("operator", "sre", "mcp_configured", {
        "mode": req.mode,
        "endpoint": req.endpoint,
        "ok": res.get("ok"),
        "server": (res.get("status") or {}).get("server", ""),
    })
    return res


@app.get("/audit")
def list_audit(limit: int = 40) -> Dict[str, Any]:
    return {"items": store.list_audit_logs(max(1, min(limit, 200)))}
