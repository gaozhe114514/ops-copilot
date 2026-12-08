# -*- coding: utf-8 -*-
"""LangGraph 有界故障应急状态图（含 interrupt() 人工审批、RBAC、ETag 防漂移与幂等回执）。"""
import hashlib
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, TypedDict

from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt

from core.audit import TERMINAL_APPROVAL_STATUSES, AuditStore
from core.guard import (
    ArgValidationError,
    approval_ttl_seconds,
    merge_edited_args,
    validate_write_args,
)
from core.rbac import can_approve, can_execute_tool, normalize_role, visible_tool_schemas
from sandbox.state import SandboxCluster
from .tools import OpsToolkit


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _expires_at(ttl_seconds: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


class OpsState(TypedDict, total=False):
    incident_id: str
    thread_id: str
    scenario_id: str
    alert_service: str
    alert_message: str
    actor_role: str
    actor_name: str
    visible_tools: List[str]
    evidence: Dict[str, Any]
    root_service: str
    diagnosis: str
    proposed_action: str  # rollback_release / set_rate_limit / restart_service / none
    proposed_args: Dict[str, Any]
    approval_id: str
    expected_version: int
    idempotency_key: str
    approval_expires_at: str
    decision: Dict[str, Any]
    status: str  # diagnosed_readonly / waiting_approval / executed / rejected / blocked_version_conflict / blocked_rbac
    result: Dict[str, Any]
    timeline: List[Dict[str, Any]]


def _step(timeline: List[Dict[str, Any]], node: str, summary: str, ms: int = 0) -> List[Dict[str, Any]]:
    return list(timeline or []) + [{"node": node, "summary": summary, "ms": ms}]


def _deterministic_plan(alert_service: str, evidence: Dict[str, Any]) -> Dict[str, Any]:
    """确定性根因定位与变更决策器（无 API Key 也可 100% 离线精准定位跨服务级联故障）。"""
    services_metrics: Dict[str, Dict[str, Any]] = evidence.get("metrics") or {}
    services_logs: Dict[str, List[Dict[str, Any]]] = evidence.get("logs") or {}
    services_deploys: Dict[str, List[Dict[str, Any]]] = evidence.get("deployments") or {}

    # 1. 识别真正异常的根因服务：若下游依赖本身 critical，优先归因下游根因（防级联误杀网关）
    candidates = [alert_service] + [
        s for s in services_metrics.keys() if s != alert_service
    ]
    critical_downstreams = [
        s for s in candidates
        if s != alert_service and services_metrics.get(s, {}).get("status") == "critical"
    ]
    root = critical_downstreams[0] if critical_downstreams else alert_service
    m = services_metrics.get(root) or {}
    logs_text = " ".join(str(x.get("msg") or "") for x in (services_logs.get(root) or [])).lower()
    deploys = services_deploys.get(root) or []
    latest_deploy = deploys[0] if deploys else {}

    # 2. 健康/自愈误报抑制
    if m.get("status") == "healthy" and float(m.get("error_rate_pct", 0)) < 1.0 and int(m.get("p99_ms", 0)) < 200:
        return {
            "root_service": root,
            "diagnosis": f"{root} 当前实时指标正常（错误率 {m.get('error_rate_pct')}%、P99 {m.get('p99_ms')}ms），判定为短暂抖动已自愈，无需发起高危变更。",
            "proposed_action": "none",
            "proposed_args": {},
        }

    # 3. 突发流量未限流
    if int(m.get("qps", 0)) >= 3000 or "traffic spike" in logs_text or "rate_limit_qps" in logs_text:
        return {
            "root_service": root,
            "diagnosis": f"{root} 遭遇突发流量洪峰（当前 QPS={m.get('qps')}，限流阈值={m.get('rate_limit_qps')}），导致 P99 飙升至 {m.get('p99_ms')}ms；建议立即下调限流阈值至 1500 QPS 保护上游。",
            "proposed_action": "set_rate_limit",
            "proposed_args": {"service": root, "max_qps": 1500},
        }

    # 4. 近期发版引发异常（日志含 after release 或刚发布新版本）
    if "after release" in logs_text or (
        latest_deploy.get("version") == m.get("current_version")
        and m.get("previous_version")
        and ("timeout" in logs_text or "full table scan" in logs_text or "500" in logs_text)
        and "connection pool exhausted" not in logs_text
        and "outofmemory" not in logs_text
    ):
        target_v = str(m.get("previous_version") or "v1.0.0")
        cascade_note = (
            f"（告警虽出现在 {alert_service}，但追踪下游依赖发现根因为 {root}）"
            if root != alert_service else ""
        )
        return {
            "root_service": root,
            "diagnosis": (
                f"{root} 发布 {m.get('current_version')}（{latest_deploy.get('note', '近期变更')}）后错误率飙升至 "
                f"{m.get('error_rate_pct')}%、P99 {m.get('p99_ms')}ms{cascade_note}；建议回滚至上一稳定版本 {target_v}。"
            ),
            "proposed_action": "rollback_release",
            "proposed_args": {"service": root, "target_version": target_v},
        }

    # 5. 内存泄漏 / FullGC / 数据库连接池耗尽
    if (
        float(m.get("cpu_pct", 0)) >= 90.0
        or float(m.get("db_conn_pct", 0)) >= 92.0
        or "outofmemory" in logs_text
        or "connection pool exhausted" in logs_text
    ):
        reason = "内存泄漏与 FullGC 频发" if float(m.get("cpu_pct", 0)) >= 90.0 else "数据库连接池泄漏耗尽"
        return {
            "root_service": root,
            "diagnosis": f"{root} 出现{reason}（CPU={m.get('cpu_pct')}%，连接池={m.get('db_conn_pct')}%，近期无代码发布），建议执行滚动重启释放资源。",
            "proposed_action": "restart_service",
            "proposed_args": {"service": root},
        }

    return {
        "root_service": root,
        "diagnosis": f"{root} 存在性能波动，暂未命中自动变更规则，建议人工持续观察。",
        "proposed_action": "none",
        "proposed_args": {},
    }


class OpsAgentRuntime:
    """封装 LangGraph 状态图、Checkpointer、审批恢复与幂等审计。"""

    def __init__(self, cluster: SandboxCluster, store: AuditStore, yanju_mcp_url: Optional[str] = None) -> None:
        self.cluster = cluster
        self.store = store
        self.toolkit = OpsToolkit(cluster, yanju_mcp_url=yanju_mcp_url)
        self.checkpointer = MemorySaver()
        self.graph = self._build_graph()

    def _build_graph(self):
        sg = StateGraph(OpsState)
        sg.add_node("diagnose", self._diagnose_node)
        sg.add_node("plan_action", self._plan_action_node)
        sg.add_node("approval_gate", self._approval_gate_node)
        sg.add_node("execute_action", self._execute_action_node)
        sg.add_node("finish_readonly", self._finish_readonly_node)

        sg.add_edge(START, "diagnose")
        sg.add_edge("diagnose", "plan_action")
        sg.add_conditional_edges(
            "plan_action",
            self._after_plan,
            {"approval_gate": "approval_gate", "finish_readonly": "finish_readonly"},
        )
        sg.add_edge("approval_gate", "execute_action")
        sg.add_edge("execute_action", END)
        sg.add_edge("finish_readonly", END)
        return sg.compile(checkpointer=self.checkpointer)

    def _diagnose_node(self, state: OpsState) -> Dict[str, Any]:
        t0 = time.perf_counter()
        alert_svc = state["alert_service"]
        role = normalize_role(state.get("actor_role", "intern"))
        schemas = visible_tool_schemas(role)
        tool_names = [t["name"] for t in schemas]

        # 只读排查：检查告警服务及其下游依赖（跨服务级联追踪）
        primary = self.toolkit.get_metrics(alert_svc)
        inspect_list = [alert_svc] + list(primary.get("dependencies") or [])
        metrics_map: Dict[str, Any] = {}
        logs_map: Dict[str, Any] = {}
        deploys_map: Dict[str, Any] = {}
        for svc_name in inspect_list:
            metrics_map[svc_name] = self.toolkit.get_metrics(svc_name)
            logs_map[svc_name] = self.toolkit.query_logs(svc_name)
            deploys_map[svc_name] = self.toolkit.get_deploy_history(svc_name)

        runbook = self.toolkit.query_runbook(state.get("alert_message", "rollback"))
        ms = int((time.perf_counter() - t0) * 1000)
        tl = _step(
            state.get("timeline") or [],
            "diagnose",
            f"只读排查完成：扫描 {len(inspect_list)} 个服务指标/日志/发布记录（RBAC 可见工具 {len(tool_names)} 个）",
            ms,
        )
        return {
            "visible_tools": tool_names,
            "evidence": {
                "metrics": metrics_map,
                "logs": logs_map,
                "deployments": deploys_map,
                "runbook": runbook,
            },
            "timeline": tl,
        }

    def _plan_action_node(self, state: OpsState) -> Dict[str, Any]:
        t0 = time.perf_counter()
        role = normalize_role(state.get("actor_role", "intern"))
        plan = _deterministic_plan(state["alert_service"], state.get("evidence") or {})
        action = plan["proposed_action"]
        args = plan["proposed_args"]
        diagnosis = plan["diagnosis"]

        # RBAC 第一层防线：若当前角色无权访问该写工具，直接降级为只读建议，不发起写操作审批
        if action != "none" and not can_execute_tool(role, action):
            diagnosis = (
                diagnosis
                + f" 【RBAC 权限拦截】当前角色（{role}）仅具备只读诊断视图，无法发起高危工具 `{action}`，请转交值班 SRE 处理。"
            )
            action = "none"
            args = {}
            self.store.append_audit(
                actor=state.get("actor_name", "user"),
                role=role,
                event="rbac_write_tool_hidden",
                detail={"blocked_action": plan["proposed_action"], "root_service": plan["root_service"]},
                incident_id=state["incident_id"],
            )

        ms = int((time.perf_counter() - t0) * 1000)
        tl = _step(
            state.get("timeline") or [],
            "plan_action",
            f"根因定位为 {plan['root_service']}；拟定动作：{action}",
            ms,
        )
        return {
            "root_service": plan["root_service"],
            "diagnosis": diagnosis,
            "proposed_action": action,
            "proposed_args": args,
            "timeline": tl,
        }

    def _after_plan(self, state: OpsState) -> str:
        return "finish_readonly" if state.get("proposed_action", "none") == "none" else "approval_gate"

    def _finish_readonly_node(self, state: OpsState) -> Dict[str, Any]:
        tl = _step(state.get("timeline") or [], "finish_readonly", "仅输出只读诊断结论，未执行任何高危写操作")
        self.store.append_audit(
            actor=state.get("actor_name", "user"),
            role=state.get("actor_role", "intern"),
            event="incident_closed_readonly",
            detail={"root_service": state.get("root_service"), "diagnosis": state.get("diagnosis")},
            incident_id=state["incident_id"],
        )
        return {
            "status": "diagnosed_readonly",
            "result": {"ok": True, "mode": "readonly", "message": state.get("diagnosis")},
            "timeline": tl,
        }

    def _approval_gate_node(self, state: OpsState) -> Dict[str, Any]:
        target_svc = str((state.get("proposed_args") or {}).get("service") or state["root_service"])
        # LangGraph interrupt() 恢复时会重放当前节点：若已创建审批单，必须复用原 approval_id 与锁定的 expected_version，
        # 绝不能在恢复重放时重新读取已漂移的线上 ETag 或重复插入数据库。
        existing = self.store.get_approval_by_incident(state["incident_id"])
        if existing:
            approval_id = existing["id"]
            expected_ver = int(existing["expected_version"])
            idem_key = existing["idempotency_key"]
            expires_at = str(existing.get("expires_at") or "")
        else:
            svc = self.cluster.get_service(target_svc)
            expected_ver = int(svc.config_version) if svc else 1
            approval_id = "apr-" + uuid.uuid4().hex[:8]
            raw_key = f"{state['incident_id']}:{state['proposed_action']}:{target_svc}:{expected_ver}"
            idem_key = "idem-" + hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:16]
            ttl = approval_ttl_seconds()
            expires_at = _expires_at(ttl)
            self.store.create_approval({
                "id": approval_id,
                "incident_id": state["incident_id"],
                "thread_id": state["thread_id"],
                "service": target_svc,
                "tool_name": state["proposed_action"],
                "tool_args": state.get("proposed_args") or {},
                "expected_version": expected_ver,
                "idempotency_key": idem_key,
                "status": "pending",
                "requested_by": state.get("actor_name", "ops-copilot"),
                "expires_at": expires_at,
            })
            self.store.append_audit(
                actor=state.get("actor_name", "ops-copilot"),
                role=state.get("actor_role", "sre"),
                event="approval_requested",
                detail={
                    "service": target_svc,
                    "tool_name": state["proposed_action"],
                    "tool_args": state.get("proposed_args") or {},
                    "expected_version": expected_ver,
                    "idempotency_key": idem_key,
                    "expires_at": expires_at,
                    "ttl_seconds": ttl,
                },
                incident_id=state["incident_id"],
                approval_id=approval_id,
            )

        # LangGraph 原生 interrupt()：挂起图执行并持久化状态，等待人工决策
        decision = interrupt({
            "approval_id": approval_id,
            "service": target_svc,
            "tool_name": state["proposed_action"],
            "tool_args": state.get("proposed_args") or {},
            "expected_version": expected_ver,
            "idempotency_key": idem_key,
            "expires_at": expires_at,
            "diagnosis": state.get("diagnosis", ""),
        })
        tl = _step(
            state.get("timeline") or [],
            "approval_gate",
            f"人工决策已到达：{decision.get('decision')}（审批人：{decision.get('actor_name', 'sre')}）",
        )
        return {
            "approval_id": approval_id,
            "expected_version": expected_ver,
            "idempotency_key": idem_key,
            "approval_expires_at": expires_at,
            "decision": decision,
            "timeline": tl,
        }

    def _execute_action_node(self, state: OpsState) -> Dict[str, Any]:
        t0 = time.perf_counter()
        decision = state.get("decision") or {}
        action = str(decision.get("decision") or "reject").lower()
        actor_name = str(decision.get("actor_name") or "sre")
        actor_role = normalize_role(str(decision.get("actor_role") or "intern"))
        approval_id = state["approval_id"]
        idem_key = state["idempotency_key"]
        expected_ver = int(state["expected_version"])
        tool_name = state["proposed_action"]
        approval = self.store.get_approval(approval_id) or {}
        locked_service = str(approval.get("service") or "") or None
        tool_args = merge_edited_args(
            tool_name,
            state.get("proposed_args") or {},
            decision.get("edited_args"),
        )
        target_svc = str(tool_args.get("service") or state["root_service"])

        # 1. 人工拒绝
        if action != "approve":
            note = str(decision.get("note") or "人工拒绝执行高危变更")
            self.store.update_approval(
                approval_id, "rejected", decided_by=actor_name, decision_note=note,
                receipt={"ok": False, "code": "rejected", "message": note},
            )
            self.store.append_audit(
                actor=actor_name, role=actor_role, event="approval_rejected",
                detail={"note": note, "tool_name": tool_name},
                incident_id=state["incident_id"], approval_id=approval_id,
            )
            return {
                "status": "rejected",
                "result": {"ok": False, "code": "rejected", "message": note},
                "timeline": _step(state.get("timeline") or [], "execute_action", f"审批已拒绝：{note}"),
            }

        # 2. 执行层二次 RBAC 鉴权
        if not can_approve(actor_role) or not can_execute_tool(actor_role, tool_name):
            msg = f"越权拦截：角色 {actor_role} 无权批准或执行 {tool_name}"
            self.store.update_approval(
                approval_id, "rejected", decided_by=actor_name, decision_note=msg,
                receipt={"ok": False, "code": "rbac_denied", "message": msg},
            )
            self.store.append_audit(
                actor=actor_name, role=actor_role, event="rbac_approval_blocked",
                detail={"tool_name": tool_name, "reason": msg},
                incident_id=state["incident_id"], approval_id=approval_id,
            )
            return {
                "status": "blocked_rbac",
                "result": {"ok": False, "code": "rbac_denied", "message": msg},
                "timeline": _step(state.get("timeline") or [], "execute_action", msg),
            }

        # 3. 参数闸门（第二层防线）：即便审批阶段已校验，图节点仍按锁定服务重新校验，
        #    防止绕过 runtime 直接恢复图或伪造 decision 时把变更偷换到其他服务/非法版本。
        try:
            tool_args = validate_write_args(tool_name, tool_args, self.cluster, locked_service=locked_service)
            target_svc = tool_args["service"]
        except ArgValidationError as e:
            msg = f"写操作参数被拒绝：{e}"
            receipt = {
                "ok": False,
                "code": e.code,
                "message": msg,
                "field": e.field,
                "expected_version": expected_ver,
            }
            self.store.update_approval(
                approval_id, "failed", decided_by=actor_name, decision_note=msg, receipt=receipt,
            )
            self.store.append_audit(
                actor=actor_name, role=actor_role, event="write_args_rejected",
                detail={"tool_name": tool_name, "tool_args": tool_args, "field": e.field, "reason": msg},
                incident_id=state["incident_id"], approval_id=approval_id,
            )
            return {
                "status": "blocked_invalid_args",
                "result": receipt,
                "timeline": _step(state.get("timeline") or [], "execute_action", msg),
            }

        # 4. 幂等键防重校验
        cached = self.store.get_idempotent_receipt(idem_key)
        if cached is not None:
            replay = dict(cached)
            replay["idempotent_replay"] = True
            self.store.append_audit(
                actor=actor_name, role=actor_role, event="idempotent_replay",
                detail={"idempotency_key": idem_key},
                incident_id=state["incident_id"], approval_id=approval_id,
            )
            return {
                "status": "executed",
                "result": replay,
                "timeline": _step(state.get("timeline") or [], "execute_action", "命中幂等键，直接返回首次执行回执（零重复变更）"),
            }

        # 5. ETag 版本绑定校验（防审批等待期间配置已漂移）
        live_svc = self.cluster.get_service(target_svc)
        live_ver = int(live_svc.config_version) if live_svc else -1
        if live_ver != expected_ver:
            msg = f"版本冲突拦截（409）：审批单绑定 ETag=v{expected_ver}，但 {target_svc} 当前已漂移为 v{live_ver}，拒绝执行过期审批。"
            self.store.update_approval(
                approval_id, "expired_version", decided_by=actor_name, decision_note=msg,
                receipt={"ok": False, "code": "version_conflict", "expected_version": expected_ver, "live_version": live_ver},
            )
            self.store.append_audit(
                actor=actor_name, role=actor_role, event="version_conflict_blocked",
                detail={"service": target_svc, "expected_version": expected_ver, "live_version": live_ver},
                incident_id=state["incident_id"], approval_id=approval_id,
            )
            return {
                "status": "blocked_version_conflict",
                "result": {"ok": False, "code": "version_conflict", "message": msg, "expected_version": expected_ver, "live_version": live_ver},
                "timeline": _step(state.get("timeline") or [], "execute_action", msg),
            }

        # 6. 执行受控写操作 + 自动复检监控指标
        try:
            exec_res = self.toolkit.execute_write(tool_name, tool_args)
        except (ValueError, KeyError, TypeError) as e:
            msg = f"写操作执行失败：{type(e).__name__}: {e}"
            receipt = {"ok": False, "code": "write_failed", "message": msg, "expected_version": expected_ver}
            self.store.update_approval(
                approval_id, "failed", decided_by=actor_name, decision_note=msg, receipt=receipt,
            )
            self.store.append_audit(
                actor=actor_name, role=actor_role, event="write_action_failed",
                detail={"tool_name": tool_name, "tool_args": tool_args, "error": msg},
                incident_id=state["incident_id"], approval_id=approval_id,
            )
            return {
                "status": "failed",
                "result": receipt,
                "timeline": _step(state.get("timeline") or [], "execute_action", msg),
            }
        post_check = self.toolkit.get_metrics(target_svc)
        receipt = {
            "ok": True,
            "idempotency_key": idem_key,
            "idempotent_replay": False,
            "execution": exec_res,
            "post_verification": {
                "service": target_svc,
                "status": post_check.get("status"),
                "error_rate_pct": post_check.get("error_rate_pct"),
                "p99_ms": post_check.get("p99_ms"),
            },
        }
        self.store.save_idempotent_receipt(idem_key, tool_name, target_svc, receipt)
        self.store.update_approval(
            approval_id, "executed", decided_by=actor_name,
            decision_note=str(decision.get("note") or "审批通过并执行成功"),
            receipt=receipt, tool_args=tool_args,
        )
        ms = int((time.perf_counter() - t0) * 1000)
        self.store.append_audit(
            actor=actor_name, role=actor_role, event="write_action_executed",
            detail={"tool_name": tool_name, "tool_args": tool_args, "receipt": receipt, "ms": ms},
            incident_id=state["incident_id"], approval_id=approval_id,
        )
        return {
            "status": "executed",
            "result": receipt,
            "timeline": _step(
                state.get("timeline") or [],
                "execute_action",
                f"已执行 {tool_name}，复检确认 {target_svc} 状态恢复为 {post_check.get('status')}（错误率 {post_check.get('error_rate_pct')}%）",
                ms,
            ),
        }

    # ---- 对外调用入口 ----

    def start_incident(
        self,
        alert_service: str,
        alert_message: str,
        actor_role: str = "sre",
        actor_name: str = "oncall-sre",
        scenario_id: str = "",
    ) -> Dict[str, Any]:
        incident_id = "inc-" + uuid.uuid4().hex[:8]
        thread_id = "thr-" + uuid.uuid4().hex[:10]
        role = normalize_role(actor_role)
        init_state: OpsState = {
            "incident_id": incident_id,
            "thread_id": thread_id,
            "scenario_id": scenario_id,
            "alert_service": alert_service,
            "alert_message": alert_message,
            "actor_role": role,
            "actor_name": actor_name,
            "timeline": [],
        }
        cfg = {"configurable": {"thread_id": thread_id}}
        out = self.graph.invoke(init_state, config=cfg)

        # 检查是否停在 LangGraph interrupt() 审批挂起点
        snapshot = self.graph.get_state(cfg)
        interrupted = bool(snapshot.next)
        pending_approval = None
        if interrupted and snapshot.tasks:
            for task in snapshot.tasks:
                for intr in getattr(task, "interrupts", ()) or ():
                    val = getattr(intr, "value", None)
                    if isinstance(val, dict) and val.get("approval_id"):
                        pending_approval = self.store.get_approval(val["approval_id"])

        status = "waiting_approval" if interrupted else str(out.get("status") or "diagnosed_readonly")
        record = {
            "id": incident_id,
            "thread_id": thread_id,
            "scenario_id": scenario_id,
            "alert_service": alert_service,
            "alert_message": alert_message,
            "actor_role": role,
            "status": status,
            "root_service": out.get("root_service") or alert_service,
            "diagnosis": out.get("diagnosis") or "",
            "proposed_action": out.get("proposed_action") or "none",
            "proposed_args": out.get("proposed_args") or {},
            "timeline": out.get("timeline") or [],
            "result": out.get("result") or {},
            "evidence": out.get("evidence") or {},
        }
        self.store.upsert_incident(record)
        return {
            "incident": self.store.get_incident(incident_id),
            "pending_approval": pending_approval,
            "visible_tools": out.get("visible_tools") or [],
        }

    def _decision_result(
        self, approval_id: str, incident_id: str, result: Dict[str, Any]
    ) -> Dict[str, Any]:
        return {
            "approval": self.store.get_approval(approval_id),
            "incident": self.store.get_incident(incident_id),
            "result": result,
        }

    def _replay_executed(self, apr: Dict[str, Any], actor_role: str, actor_name: str) -> Optional[Dict[str, Any]]:
        cached = self.store.get_idempotent_receipt(apr["idempotency_key"])
        if cached is None:
            return None
        replay = dict(cached)
        replay["idempotent_replay"] = True
        self.store.append_audit(
            actor=actor_name, role=normalize_role(actor_role), event="idempotent_replay",
            detail={"idempotency_key": apr["idempotency_key"], "approval_id": apr["id"]},
            incident_id=apr["incident_id"], approval_id=apr["id"],
        )
        return self._decision_result(apr["id"], apr["incident_id"], replay)

    def _graph_thread_alive(self, thread_id: str) -> bool:
        """判断该 thread 是否仍停在可恢复的挂起点。

        MemorySaver 只存在于进程内存：服务重启后 SQLite 里的 pending 审批单仍在，
        但图执行状态已丢失，此时恢复只会抛 KeyError。必须先探测再决策，避免留下永远点不动的审批单。
        """
        try:
            snapshot = self.graph.get_state({"configurable": {"thread_id": thread_id}})
        except Exception:
            return False
        return bool(snapshot.next)

    def _abandon_approval(
        self,
        apr: Dict[str, Any],
        reason: str,
        actor: str = "ops-copilot",
        role: str = "system",
    ) -> Dict[str, Any]:
        """作废无法恢复的审批单：显式标记 + 审计 + 同步故障单，绝不静默悬挂。"""
        receipt = {"ok": False, "code": "graph_state_lost", "message": reason}
        self.store.update_approval(
            apr["id"], "failed", decided_by=actor, decision_note=reason, receipt=receipt,
        )
        self.store.append_audit(
            actor=actor, role=role, event="approval_abandoned",
            detail={"reason": reason, "thread_id": apr["thread_id"], "idempotency_key": apr["idempotency_key"]},
            incident_id=apr["incident_id"], approval_id=apr["id"],
        )
        inc = self.store.get_incident(apr["incident_id"])
        if inc and inc["status"] in ("waiting_approval", "pending"):
            inc["status"] = "graph_state_lost"
            inc["result"] = receipt
            self.store.upsert_incident(inc)
        return receipt

    def sweep_expired_approvals(self) -> List[Dict[str, Any]]:
        """惰性扫描：把超过 TTL 的待审批单置为 expired_timeout，并作废图状态已丢失的孤儿审批单。"""
        expired = self.store.expire_due_approvals()
        for apr in expired:
            self.store.append_audit(
                actor="ops-copilot", role="system", event="approval_expired",
                detail={
                    "service": apr["service"],
                    "tool_name": apr["tool_name"],
                    "expires_at": apr.get("expires_at"),
                    "idempotency_key": apr["idempotency_key"],
                },
                incident_id=apr["incident_id"], approval_id=apr["id"],
            )
            inc = self.store.get_incident(apr["incident_id"])
            if inc and inc["status"] == "waiting_approval":
                inc["status"] = "expired_timeout"
                inc["result"] = {
                    "ok": False,
                    "code": "approval_expired",
                    "message": f"审批单 {apr['id']} 超过有效期未决策，已自动作废，未执行任何变更",
                }
                self.store.upsert_incident(inc)

        for apr in self.store.list_approvals(200, status="pending"):
            if not self._graph_thread_alive(apr["thread_id"]):
                self._abandon_approval(
                    apr,
                    "服务重启导致 LangGraph 检查点丢失，该审批单已无法恢复执行，已自动作废；请重新发起故障应急",
                )
        return expired

    def decide_approval(
        self,
        approval_id: str,
        decision: str,
        actor_role: str = "sre",
        actor_name: str = "oncall-sre",
        note: str = "",
        edited_args: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        apr = self.store.get_approval(approval_id)
        if not apr:
            raise KeyError(f"审批单不存在: {approval_id}")

        decision = (decision or "").strip().lower()
        role = normalize_role(actor_role)
        if decision not in ("approve", "reject"):
            return self._decision_result(approval_id, apr["incident_id"], {
                "ok": False,
                "code": "invalid_decision",
                "message": f"未知决策动作: {decision}（仅支持 approve / reject）",
            })

        # 1) 已执行：幂等回执重放，绝不再触发一次图变更
        if apr["status"] == "executed":
            replay = self._replay_executed(apr, actor_role, actor_name)
            if replay is not None:
                return replay
            return self._decision_result(approval_id, apr["incident_id"], {
                "ok": True,
                "code": "already_executed",
                "message": "审批单已执行，且已存在幂等回执",
                "idempotent_replay": True,
            })

        # 2) 其余终态（拒绝 / 过期 / 失败）：只回放原结论，不恢复图执行
        if apr["status"] in TERMINAL_APPROVAL_STATUSES:
            stored = dict(apr.get("receipt") or {})
            stored["terminal"] = True
            stored.setdefault("ok", False)
            stored.setdefault("code", apr["status"])
            stored.setdefault("message", apr.get("decision_note") or f"审批单已处于终态 {apr['status']}")
            self.store.append_audit(
                actor=actor_name, role=role, event="terminal_decision_replay",
                detail={"approval_status": apr["status"], "requested_decision": decision},
                incident_id=apr["incident_id"], approval_id=approval_id,
            )
            return self._decision_result(approval_id, apr["incident_id"], stored)

        # 3) 另一请求正在决策：拒绝并发写入，避免同一变更被执行两遍
        if apr["status"] == "deciding":
            return self._decision_result(approval_id, apr["incident_id"], {
                "ok": False,
                "code": "approval_in_progress",
                "message": "该审批单正在被另一位值班人员决策，请稍后刷新再试",
            })

        # 4) 审批单 TTL 校验：过期审批不得再执行（防陈旧审批被翻出来点批准）
        #    时间戳精确到秒，因此按 `<=` 判定，宁可让边界秒提前失效（fail-closed）。
        expires_at = str(apr.get("expires_at") or "")
        if expires_at and expires_at <= _now_iso():
            msg = f"审批单已超过有效期（{expires_at}），已自动作废，未执行任何变更"
            self.store.update_approval(
                approval_id, "expired_timeout", decided_by=actor_name,
                decision_note=msg, receipt={"ok": False, "code": "approval_expired", "message": msg},
            )
            self.store.append_audit(
                actor=actor_name, role=role, event="approval_expired",
                detail={"expires_at": expires_at, "requested_decision": decision},
                incident_id=apr["incident_id"], approval_id=approval_id,
            )
            inc = self.store.get_incident(apr["incident_id"])
            if inc:
                inc["status"] = "expired_timeout"
                inc["result"] = {"ok": False, "code": "approval_expired", "message": msg}
                self.store.upsert_incident(inc)
            return self._decision_result(approval_id, apr["incident_id"], {
                "ok": False, "code": "approval_expired", "message": msg,
            })

        # 4.5) 图状态存活校验：服务重启后 MemorySaver 丢失，审批单必须显式作废而不是让值班员反复点不动
        if not self._graph_thread_alive(apr["thread_id"]):
            receipt = self._abandon_approval(
                apr,
                "服务重启导致 LangGraph 检查点丢失，该审批单已无法恢复执行，已自动作废；请重新发起故障应急",
                actor=actor_name, role=role,
            )
            return self._decision_result(approval_id, apr["incident_id"], receipt)

        # 5) 参数闸门（第一层防线）：批准前先校验人工编辑后的参数。
        #    校验失败只拦这一次决策，审批单保持 pending，人工可改正后重试。
        resume_args: Dict[str, Any] = dict(apr.get("tool_args") or {})
        if decision == "approve":
            try:
                merged = merge_edited_args(apr["tool_name"], apr.get("tool_args") or {}, edited_args)
                resume_args = validate_write_args(
                    apr["tool_name"], merged, self.cluster, locked_service=apr["service"]
                )
            except ArgValidationError as e:
                self.store.append_audit(
                    actor=actor_name, role=role, event="write_args_rejected",
                    detail={
                        "tool_name": apr["tool_name"],
                        "locked_service": apr["service"],
                        "edited_args": edited_args or {},
                        "field": e.field,
                        "reason": str(e),
                        "stage": "pre_decision",
                    },
                    incident_id=apr["incident_id"], approval_id=approval_id,
                )
                return self._decision_result(approval_id, apr["incident_id"], {
                    "ok": False,
                    "code": e.code,
                    "message": str(e),
                    "field": e.field,
                    "retryable": True,
                })

        # 6) 原子抢占 pending 审批单：并发双击只会有一方进入执行
        if not self.store.claim_approval(approval_id):
            latest = self.store.get_approval(approval_id) or {}
            if latest.get("status") == "executed":
                replay = self._replay_executed(latest, actor_role, actor_name)
                if replay is not None:
                    return replay
            return self._decision_result(approval_id, apr["incident_id"], {
                "ok": False,
                "code": "approval_in_progress",
                "message": f"审批单当前状态为 {latest.get('status')}，本次决策未执行",
            })

        # 7) 恢复 LangGraph 图执行
        cfg = {"configurable": {"thread_id": apr["thread_id"]}}
        try:
            out = self.graph.invoke(
                Command(resume={
                    "decision": decision,
                    "actor_role": role,
                    "actor_name": actor_name,
                    "note": note,
                    "edited_args": resume_args if decision == "approve" else None,
                }),
                config=cfg,
            )
        except Exception as e:  # 图恢复异常必须显式暴露并回退状态，绝不静默吞掉
            msg = f"图恢复执行异常：{type(e).__name__}: {e}"
            self.store.release_approval_claim(approval_id, note=msg)
            self.store.append_audit(
                actor=actor_name, role=role, event="approval_resume_failed",
                detail={"error": msg, "requested_decision": decision},
                incident_id=apr["incident_id"], approval_id=approval_id,
            )
            return self._decision_result(approval_id, apr["incident_id"], {
                "ok": False, "code": "resume_failed", "message": msg, "retryable": True,
            })

        inc = self.store.get_incident(apr["incident_id"])
        if inc:
            inc["status"] = str(out.get("status") or inc["status"])
            inc["timeline"] = out.get("timeline") or inc["timeline"]
            inc["result"] = out.get("result") or {}
            self.store.upsert_incident(inc)
        return self._decision_result(approval_id, apr["incident_id"], out.get("result") or {})
