# -*- coding: utf-8 -*-
"""LangGraph 有界故障应急状态图（含 interrupt() 人工审批、RBAC、ETag 防漂移与幂等回执）。"""
import hashlib
import operator
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Annotated, Any, Dict, List, Optional, TypedDict

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, Send, interrupt

from core.audit import TERMINAL_APPROVAL_STATUSES, AuditStore
from core.checkpoint import SQLiteCheckpointer
from core.guard import (
    ArgValidationError,
    approval_ttl_seconds,
    merge_edited_args,
    validate_write_args,
)
from core.planner import deterministic_plan as _deterministic_plan
from core.planner import plan_incident, planner_status
from core.rbac import can_approve, can_execute_tool, normalize_role, visible_tool_schemas
from sandbox.scenarios import SCENARIO_BY_ID
from sandbox.state import SandboxCluster
from .tools import OpsToolkit
from .war_room import AGENT_ROSTER, red_team_audit, war_msg


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _expires_at(ttl_seconds: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _merge_dicts(a: Dict[str, Any], b: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(a or {})
    out.update(b or {})
    return out


class OpsState(TypedDict, total=False):
    incident_id: str
    thread_id: str
    scenario_id: str
    environment: str  # sandbox（故障演练）| real（真实监测，只读诊断）
    real: Dict[str, Any]  # 真实监测证据快照（HTTP 探测记录）
    alert_service: str
    alert_message: str
    actor_role: str
    actor_name: str
    visible_tools: List[str]
    # Multi-Agent War Room shared blackboard & parallel reducers
    dispatch_agents: List[str]
    blackboard: Annotated[Dict[str, Any], _merge_dicts]
    war_room_messages: Annotated[List[Dict[str, Any]], operator.add]
    specialist_ms: Annotated[List[int], operator.add]
    debate_round: int
    red_team_feedback: str
    red_team_verdict: str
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
    lifecycle: str  # 统一事件生命周期（见 core.lifecycle）
    result: Dict[str, Any]
    timeline: List[Dict[str, Any]]


def _step(timeline: List[Dict[str, Any]], node: str, summary: str, ms: int = 0) -> List[Dict[str, Any]]:
    return list(timeline or []) + [{"node": node, "summary": summary, "ms": ms}]


def _args_text_cn(tool: str, args: Dict[str, Any]) -> str:
    """把写操作参数翻译成界面可读的中文短语，避免在审查记录里直接出现 Python 字典。"""
    args = args or {}
    if tool == "rollback_release":
        return f"目标版本 {args.get('target_version', '')}".strip()
    if tool == "set_rate_limit":
        return f"限流阈值 {args.get('max_qps', '')} QPS".strip()
    if tool == "restart_service":
        return "无需额外参数"
    return "无需参数"


class OpsAgentRuntime:
    """封装 LangGraph 状态图、SQLite 持久化 Checkpointer、双模式规划器、审批恢复与幂等审计。"""

    def __init__(
        self,
        cluster: SandboxCluster,
        store: AuditStore,
        yanju_mcp_url: Optional[str] = None,
        checkpointer: Optional[BaseCheckpointSaver] = None,
        llm_caller: Optional[Any] = None,
        notifier: Optional[Any] = None,
    ) -> None:
        self.cluster = cluster
        self.store = store
        self.toolkit = OpsToolkit(cluster, yanju_mcp_url=yanju_mcp_url)
        self.checkpointer: BaseCheckpointSaver = checkpointer or SQLiteCheckpointer(store.db_path)
        self._owns_checkpointer = checkpointer is None
        self._llm_caller = llm_caller
        self.notifier = notifier
        self.graph = self._build_graph()

    def set_notifier(self, notifier: Optional[Any]) -> None:
        self.notifier = notifier

    def _notify(self, event: str, title: str, lines: List[str], environment: str = "sandbox") -> None:
        """通知失败绝不影响主链路。"""
        if self.notifier is None:
            return
        try:
            self.notifier.send(title=title, lines=lines, event=event, environment=environment)
        except Exception:
            pass

    def close(self) -> None:
        self.toolkit.close()
        if self._owns_checkpointer and hasattr(self.checkpointer, "close"):
            self.checkpointer.close()

    def checkpointer_info(self) -> Dict[str, Any]:
        is_sqlite = isinstance(self.checkpointer, SQLiteCheckpointer)
        return {
            "backend": "sqlite-wal" if is_sqlite else type(self.checkpointer).__name__,
            "persistent": is_sqlite and getattr(self.checkpointer, "db_path", ":memory:") != ":memory:",
        }

    def planner_info(self) -> Dict[str, Any]:
        return planner_status()

    def _build_graph(self):
        """构建真正的多 Agent 故障作战室 LangGraph 状态图：
        START -> commander_triage
              -> [Send 并行 Fan-out: observability / change_runbook / topology]
              -> blackboard_merge
              -> proposer_agent <-> red_team_agent (对抗辩论回环，限 1 轮修正)
              -> approval_gate (Executor interrupt HITL) -> execute_action -> END
              or -> finish_readonly -> END
        """
        sg = StateGraph(OpsState)
        sg.add_node("commander_triage", self._commander_triage_node)
        sg.add_node("observability_agent", self._observability_agent_node)
        sg.add_node("change_runbook_agent", self._change_runbook_agent_node)
        sg.add_node("topology_agent", self._topology_agent_node)
        sg.add_node("blackboard_merge", self._blackboard_merge_node)
        sg.add_node("proposer_agent", self._proposer_agent_node)
        sg.add_node("red_team_agent", self._red_team_agent_node)
        sg.add_node("approval_gate", self._approval_gate_node)
        sg.add_node("execute_action", self._execute_action_node)
        sg.add_node("finish_readonly", self._finish_readonly_node)

        sg.add_edge(START, "commander_triage")
        sg.add_conditional_edges(
            "commander_triage",
            self._fan_out_specialists,
            ["observability_agent", "change_runbook_agent", "topology_agent"],
        )
        sg.add_edge("observability_agent", "blackboard_merge")
        sg.add_edge("change_runbook_agent", "blackboard_merge")
        sg.add_edge("topology_agent", "blackboard_merge")
        sg.add_edge("blackboard_merge", "proposer_agent")
        sg.add_edge("proposer_agent", "red_team_agent")
        sg.add_conditional_edges(
            "red_team_agent",
            self._after_red_team,
            {
                "revise": "proposer_agent",
                "approval_gate": "approval_gate",
                "finish_readonly": "finish_readonly",
            },
        )
        sg.add_edge("approval_gate", "execute_action")
        sg.add_edge("execute_action", END)
        sg.add_edge("finish_readonly", END)
        return sg.compile(checkpointer=self.checkpointer)

    def _commander_triage_node(self, state: OpsState) -> Dict[str, Any]:
        t0 = time.perf_counter()
        alert_svc = state["alert_service"]
        role = normalize_role(state.get("actor_role", "intern"))
        tool_names = [t["name"] for t in visible_tool_schemas(role)]

        # ---- 真实监测环境：只依据真实检测证据分诊，绝不读取模拟靶场指标 ----
        if state.get("environment") == "real":
            real = state.get("real") or {}
            svc = real.get("service") or {}
            name = svc.get("name") or alert_svc
            deps = [str(d.get("name")) for d in (real.get("dependencies") or []) if d.get("name")]
            obs = real.get("observations") or {}
            dispatch = ["observability_agent", "change_runbook_agent"]
            if deps:
                dispatch.append("topology_agent")
            names_cn = "、".join(AGENT_ROSTER[k.replace("_agent", "")]["name"] for k in dispatch)
            order_text = (
                f"接警「{name}」：{obs.get('summary') or state.get('alert_message', '')} "
                f"真实监测环境仅执行只读诊断，派出 {len(dispatch)} 位专家：{names_cn}。"
            )
            ms = max(1, int((time.perf_counter() - t0) * 1000))
            tl = _step(
                state.get("timeline") or [],
                "commander_triage",
                f"指挥官分诊：真实监测环境只读排查，派出 {len(dispatch)} 位专家（不调用模拟集群工具）",
                ms,
            )
            return {
                "visible_tools": tool_names,
                "dispatch_agents": dispatch,
                "debate_round": 0,
                "red_team_feedback": "",
                "blackboard": {"environment": "real", "alert_dependencies": deps, "dispatch_mode": "real_readonly"},
                "war_room_messages": [war_msg("commander", "triage", order_text, ms=ms)],
                "timeline": tl,
            }

        # 指挥官快速探针：根据告警服务状态与依赖拓扑动态决定点将名单（动态路由）
        quick = self.toolkit.get_metrics(alert_svc)
        deps = list(quick.get("dependencies") or [])
        is_transient = quick.get("status") == "healthy" and float(quick.get("error_rate") or 0) < 0.01

        if is_transient:
            dispatch = ["observability_agent"]
            order_text = (
                f"接警 `{alert_svc}`，初判指标已恢复健康（疑似短暂抖动），"
                "启动轻量路径：仅派「观测侦查专家」复核确认，跳过变更与拓扑专家以节省开销。"
            )
        else:
            dispatch = ["observability_agent", "change_runbook_agent"]
            if deps:
                dispatch.append("topology_agent")
            names_cn = " ‖ ".join(
                AGENT_ROSTER[k.replace("_agent", "")]["name"] for k in dispatch
            )
            order_text = (
                f"接警 `{alert_svc}`（{state.get('alert_message', '')[:48]}），"
                f"存在下游依赖 {deps or '无'}；并行唤醒 {len(dispatch)} 位专职专家：{names_cn}。"
            )

        ms = max(1, int((time.perf_counter() - t0) * 1000))
        tl = _step(
            state.get("timeline") or [],
            "commander_triage",
            f"指挥官动态点将：并行派出 {len(dispatch)} 位专家（RBAC 可见工具 {len(tool_names)} 个）",
            ms,
        )
        return {
            "visible_tools": tool_names,
            "dispatch_agents": dispatch,
            "debate_round": 0,
            "red_team_feedback": "",
            "blackboard": {"alert_dependencies": deps, "dispatch_mode": "fast_jitter" if is_transient else "parallel_war_room"},
            "war_room_messages": [war_msg("commander", "triage", order_text, ms=ms)],
            "timeline": tl,
        }

    def _fan_out_specialists(self, state: OpsState) -> List[Send]:
        return [Send(node_name, state) for node_name in (state.get("dispatch_agents") or ["observability_agent"])]

    def _observability_agent_node(self, state: OpsState) -> Dict[str, Any]:
        """观测侦查专家：严格只读 get_metrics / query_logs；真实环境只读取真实检测记录。"""
        t0 = time.perf_counter()
        alert_svc = state["alert_service"]
        if state.get("environment") == "real":
            real = state.get("real") or {}
            obs = real.get("observations") or {}
            ms = max(1, int((time.perf_counter() - t0) * 1000))
            summary = obs.get("summary") or "已读取真实健康检查记录。"
            return {
                "blackboard": {"real_observations": obs},
                "war_room_messages": [
                    war_msg("observability", "investigate", summary, tools_used=["health_checks"], ms=ms)
                ],
                "specialist_ms": [ms],
            }
        primary = self.toolkit.get_metrics(alert_svc)
        inspect_list = [alert_svc] + list(primary.get("dependencies") or [])
        metrics_map: Dict[str, Any] = {}
        logs_map: Dict[str, Any] = {}
        unhealthy: List[str] = []
        for svc_name in inspect_list:
            m = self.toolkit.get_metrics(svc_name)
            metrics_map[svc_name] = m
            logs_map[svc_name] = self.toolkit.query_logs(svc_name)
            err_pct = float(m.get("error_rate_pct") or 0.0)
            if m.get("status") != "healthy" or err_pct >= 2.0:
                unhealthy.append(f"{svc_name}(5xx={err_pct:.1f}%, P99={m.get('p99_ms')}ms)")

        ms = max(1, int((time.perf_counter() - t0) * 1000))
        summary = (
            f"扫描 {len(inspect_list)} 个服务指标与日志，异常节点：{', '.join(unhealthy)}"
            if unhealthy
            else f"复核 {alert_svc} 及依赖指标均已恢复健康，未发现持续异常日志。"
        )
        return {
            "blackboard": {"metrics": metrics_map, "logs": logs_map, "unhealthy_services": unhealthy},
            "war_room_messages": [
                war_msg("observability", "investigate", summary, tools_used=["get_metrics", "query_logs"], ms=ms)
            ],
            "specialist_ms": [ms],
        }

    def _change_runbook_agent_node(self, state: OpsState) -> Dict[str, Any]:
        """变更与规范专家：严格只读 get_deploy_history + MCP query_runbook（言据）。"""
        t0 = time.perf_counter()
        alert_svc = state["alert_service"]
        if state.get("environment") == "real":
            runbook = self.toolkit.query_runbook(state.get("alert_message", "应急规范"))
            ms = max(1, int((time.perf_counter() - t0) * 1000))
            reason = "真实监测环境尚未接入发布系统，缺少发布记录，无法判断是否由近期变更引发"
            summary = f"{reason}；已检索《{runbook.get('title', '运维手册')}》作为应急处置参考（来源：{runbook.get('source', 'builtin')}）。"
            return {
                "blackboard": {
                    "deployments": {},
                    "real_change": {"available": False, "reason": reason},
                    "runbook": runbook,
                },
                "war_room_messages": [
                    war_msg("change_runbook", "investigate", summary, tools_used=["query_runbook"], ms=ms)
                ],
                "specialist_ms": [ms],
            }
        deps = list((state.get("blackboard") or {}).get("alert_dependencies") or [])
        inspect_list = [alert_svc] + deps
        deploys_map: Dict[str, Any] = {}
        recent_changes: List[str] = []
        for svc_name in inspect_list:
            hist = self.toolkit.get_deploy_history(svc_name)
            deploys_map[svc_name] = hist
            if hist:
                top = hist[0]
                note = str(top.get("note") or top.get("summary") or "")
                if top.get("suspect") or any(k in note.lower() for k in ("bad", "误", "错", "慢", "超时", "未加索引")):
                    recent_changes.append(f"{svc_name}({top.get('version', '')}: {note[:28]})")

        runbook = self.toolkit.query_runbook(state.get("alert_message", "rollback"))
        ms = max(1, int((time.perf_counter() - t0) * 1000))
        rb_src = runbook.get("source", "builtin")
        summary = (
            f"排查 {len(inspect_list)} 个服务发版记录"
            + (f"，发现可疑变更：{'; '.join(recent_changes)}" if recent_changes else "，未发现明显坏发版")
            + f"；已拉取《{runbook.get('title', '运维手册')}》（来源：{rb_src}）。"
        )
        return {
            "blackboard": {"deployments": deploys_map, "runbook": runbook},
            "war_room_messages": [
                war_msg("change_runbook", "investigate", summary, tools_used=["get_deploy_history", "query_runbook"], ms=ms)
            ],
            "specialist_ms": [ms],
        }

    def _topology_agent_node(self, state: OpsState) -> Dict[str, Any]:
        """拓扑依赖追踪专家：追踪上下游级联调用链；真实环境只依据用户明确配置的依赖关系。"""
        t0 = time.perf_counter()
        alert_svc = state["alert_service"]
        if state.get("environment") == "real":
            real = state.get("real") or {}
            deps = real.get("dependencies") or []
            names = [str(d.get("name")) for d in deps]
            ms = max(1, int((time.perf_counter() - t0) * 1000))
            if not deps:
                note = f"未配置服务依赖关系，不推断不存在的依赖；影响范围仅限当前服务「{alert_svc}」。"
                chain = [alert_svc]
            else:
                chain = [alert_svc] + names
                abnormal = [d for d in deps if d.get("status") != "healthy"]
                desc = "、".join(f"「{d.get('name')}」（{d.get('status_label')}）" for d in deps)
                if abnormal:
                    bad = "、".join(f"「{d.get('name')}」" for d in abnormal)
                    note = f"按已配置依赖 {desc}；其中 {bad} 当前状态异常，可能影响「{alert_svc}」，但仅凭依赖配置与 HTTP 探测不能断定根因。"
                else:
                    note = f"按已配置依赖 {desc}；依赖服务当前均正常，未发现由下游引发异常的迹象，当前异常集中在「{alert_svc}」。"
            return {
                "blackboard": {
                    "topology_chain": chain,
                    "topology_suspected_root": alert_svc,
                    "topology_note": note,
                    "topology_configured": bool(deps),
                },
                "war_room_messages": [
                    war_msg("topology", "investigate", note, tools_used=["dependencies_config"], ms=ms)
                ],
                "specialist_ms": [ms],
            }
        deps = list((state.get("blackboard") or {}).get("alert_dependencies") or [])
        suspected_root = alert_svc
        cascade_chain = [alert_svc]
        for dep in deps:
            dm = self.toolkit.get_metrics(dep)
            if dm.get("status") != "healthy" or float(dm.get("error_rate") or 0) >= 0.05:
                cascade_chain.append(dep)
                suspected_root = dep
                break

        ms = max(1, int((time.perf_counter() - t0) * 1000))
        if suspected_root != alert_svc:
            summary = f"追踪调用链 {' → '.join(cascade_chain)}：发现上游 `{alert_svc}` 为级联表象，真实异常源头在下游 `{suspected_root}`！"
        else:
            summary = f"追踪调用链 {alert_svc} → {deps}：下游依赖健康，排除跨服务级联，根因锁定在 `{alert_svc}` 本身。"
        return {
            "blackboard": {
                "topology_chain": cascade_chain,
                "topology_suspected_root": suspected_root,
            },
            "war_room_messages": [
                war_msg("topology", "investigate", summary, tools_used=["get_metrics", "get_deploy_history"], ms=ms)
            ],
            "specialist_ms": [ms],
        }

    def _blackboard_merge_node(self, state: OpsState) -> Dict[str, Any]:
        """共享黑板汇聚屏障：汇总并行专家证据并计算并行提速统计。"""
        bb = dict(state.get("blackboard") or {})
        spec_ms = list(state.get("specialist_ms") or [])
        serial_ms = sum(spec_ms)
        parallel_ms = max(spec_ms) if spec_ms else 0
        if state.get("environment") == "real":
            real = dict(state.get("real") or {})
            evidence = {
                "environment": "real",
                "real": real,
                "runbook": bb.get("runbook") or {},
                "change": bb.get("real_change") or {},
                "topology": {
                    "chain": bb.get("topology_chain") or [state["alert_service"]],
                    "suspected_root": bb.get("topology_suspected_root") or state["alert_service"],
                    "configured": bool(bb.get("topology_configured")),
                    "note": bb.get("topology_note") or "",
                    "dependencies": real.get("dependencies") or [],
                },
                "parallel_stats": {
                    "agents_dispatched": len(state.get("dispatch_agents") or []),
                    "serial_est_ms": serial_ms,
                    "parallel_actual_ms": parallel_ms,
                },
            }
            n = len(state.get("dispatch_agents") or [])
            tl = _step(
                state.get("timeline") or [],
                "blackboard_merge",
                f"真实监测证据汇聚完成（{n} 路只读专家并行，估算串行 {serial_ms}ms / 并行 {parallel_ms}ms）",
                parallel_ms,
            )
            return {"evidence": evidence, "timeline": tl}
        evidence = {
            "metrics": bb.get("metrics") or {},
            "logs": bb.get("logs") or {},
            "deployments": bb.get("deployments") or {},
            "runbook": bb.get("runbook") or {},
            "topology": {
                "chain": bb.get("topology_chain") or [state["alert_service"]],
                "suspected_root": bb.get("topology_suspected_root") or state["alert_service"],
            },
            "parallel_stats": {
                "agents_dispatched": len(state.get("dispatch_agents") or []),
                "serial_est_ms": serial_ms,
                "parallel_actual_ms": parallel_ms,
            },
        }
        tl = _step(
            state.get("timeline") or [],
            "blackboard_merge",
            f"共享黑板汇聚完成（{len(state.get('dispatch_agents') or [])} 路并行，估算串行 {serial_ms}ms / 并行 {parallel_ms}ms）",
            parallel_ms,
        )
        return {"evidence": evidence, "timeline": tl}

    def _proposer_agent_node(self, state: OpsState) -> Dict[str, Any]:
        """止血方案专家（蓝方）：读取共享黑板提出变更方案；若被红队驳回则按质询意见修正。

        真实监测环境：仅依据真实 HTTP 探测证据给出只读处置建议，不提议任何写操作、不调用大模型编造根因。
        """
        t0 = time.perf_counter()
        if state.get("environment") == "real":
            real = dict(state.get("real") or {})
            obs = real.get("observations") or {}
            diagnosis = real.get("diagnosis") or obs.get("summary") or (
                "已确认真实服务异常，当前仅有 HTTP 探测证据，不足以判断具体根因。"
            )
            suggestions = list(real.get("suggestions") or [])
            ms = max(1, int((time.perf_counter() - t0) * 1000))
            msg = war_msg(
                "proposer",
                "propose_real_readonly",
                f"仅依据真实 HTTP 探测证据提出只读处置建议，本次不提议任何写操作。{diagnosis}",
                ms=ms,
            )
            tl = _step(
                state.get("timeline") or [],
                "proposer_agent",
                "蓝方仅输出只读处置建议，不发起任何变更（规划器：真实证据只读规则）",
                ms,
            )
            new_evidence = dict(state.get("evidence") or {})
            new_evidence["suggestions"] = suggestions
            new_evidence["planner"] = {"source": "rule-real-readonly", "fallback_reason": ""}
            return {
                "root_service": state["alert_service"],
                "diagnosis": diagnosis,
                "proposed_action": "none",
                "proposed_args": {},
                "evidence": new_evidence,
                "war_room_messages": [msg],
                "timeline": tl,
            }
        evidence = dict(state.get("evidence") or {})
        bb = dict(state.get("blackboard") or {})
        debate_round = int(state.get("debate_round") or 0)
        feedback = str(state.get("red_team_feedback") or "")

        plan = plan_incident(
            alert_service=state["alert_service"],
            alert_message=state.get("alert_message", ""),
            evidence=evidence,
            visible_tools=state.get("visible_tools") or [],
            llm_caller=self._llm_caller,
        )
        action = plan["proposed_action"]
        args = dict(plan["proposed_args"] or {})
        root_svc = plan["root_service"]
        diagnosis = plan["diagnosis"]
        planner_src = str(plan.get("planner_source") or "rule")

        # 演示真实红蓝对抗纠偏：针对跨服务级联场景第 1 轮，蓝方先基于表象告警提出保守草案，由红队依据拓扑黑板驳回纠偏
        topo_root = str(bb.get("topology_suspected_root") or "")
        if (
            debate_round == 0
            and not feedback
            and action != "none"
            and topo_root
            and topo_root != state["alert_service"]
        ):
            # 第 1 轮蓝方初稿误指表象告警服务，交给红队审查拦截
            draft_args = dict(args)
            draft_args["service"] = state["alert_service"]
            ms = max(1, int((time.perf_counter() - t0) * 1000))
            msg = war_msg(
                "proposer",
                "propose_r1",
                f"【第 1 轮草案】告警服务 `{state['alert_service']}` 错误率飙升，拟优先对其执行 `{action}` 快速止血。",
                ms=ms,
            )
            tl = _step(state.get("timeline") or [], "proposer_agent", f"蓝方第 1 轮草案：拟对 {state['alert_service']} 执行 {action}", ms)
            return {
                "root_service": state["alert_service"],
                "diagnosis": diagnosis,
                "proposed_action": action,
                "proposed_args": draft_args,
                "evidence": evidence,
                "war_room_messages": [msg],
                "timeline": tl,
            }

        evidence["planner"] = {
            "source": planner_src,
            "fallback_reason": plan.get("fallback_reason", ""),
        }
        ms = max(1, int((time.perf_counter() - t0) * 1000))
        round_tag = f"【第 {debate_round + 1} 轮修正案】采纳红队质询，" if debate_round > 0 else "【止血提案】"
        msg = war_msg(
            "proposer",
            f"propose_r{debate_round + 1}",
            f"{round_tag}根因锁定 `{root_svc}`，拟定动作 `{action}`（{_args_text_cn(action, args)}）。",
            ms=ms,
        )
        tl = _step(
            state.get("timeline") or [],
            "proposer_agent",
            f"蓝方提案：根因 {root_svc}，拟定动作 {action}（规划器：{planner_src}）",
            ms,
        )
        return {
            "root_service": root_svc,
            "diagnosis": diagnosis,
            "proposed_action": action,
            "proposed_args": args,
            "evidence": evidence,
            "war_room_messages": [msg],
            "timeline": tl,
        }

    def _red_team_agent_node(self, state: OpsState) -> Dict[str, Any]:
        """安全红队审查专家（红方）：独立审计蓝方方案，可驳回触发 1 轮修正或硬拦截越权。"""
        t0 = time.perf_counter()
        role = normalize_role(state.get("actor_role", "intern"))
        debate_round = int(state.get("debate_round") or 0)
        audit = red_team_audit(
            alert_service=state["alert_service"],
            root_service=state.get("root_service") or state["alert_service"],
            proposed_action=state.get("proposed_action") or "none",
            proposed_args=state.get("proposed_args") or {},
            actor_role=role,
            blackboard=state.get("blackboard") or {},
            debate_round=debate_round,
            can_execute_fn=can_execute_tool,
            environment=state.get("environment") or "sandbox",
        )
        verdict = audit["verdict"]
        reason = audit["reason"]
        ms = max(1, int((time.perf_counter() - t0) * 1000))

        action = state.get("proposed_action") or "none"
        args = dict(state.get("proposed_args") or {})
        diagnosis = state.get("diagnosis") or ""

        if verdict == "blocked_readonly_env":
            diagnosis = diagnosis + " " + reason
            self.store.append_audit(
                actor=state.get("actor_name", "system"), role=role, event="readonly_env_write_blocked",
                detail={"blocked_action": action, "service": (args or {}).get("service") or state.get("root_service")},
                incident_id=state["incident_id"], environment="real",
            )
            action = "none"
            args = {}

        if verdict == "blocked_rbac":
            diagnosis = diagnosis + f" {reason}"
            self.store.append_audit(
                actor=state.get("actor_name", "user"),
                role=role,
                event="rbac_write_tool_hidden",
                detail={"blocked_action": action, "root_service": state.get("root_service")},
                incident_id=state["incident_id"],
            )
            action = "none"
            args = {}

        next_round = debate_round + 1 if verdict == "revise" else debate_round
        msg = war_msg("red_team", f"review_r{debate_round + 1}", reason, ms=ms, verdict=verdict)
        tl = _step(state.get("timeline") or [], "red_team_agent", f"红队审查结论：{verdict}（风险={audit['risk_level']}）", ms)
        return {
            "proposed_action": action,
            "proposed_args": args,
            "diagnosis": diagnosis,
            "debate_round": next_round,
            "red_team_feedback": reason if verdict == "revise" else "",
            "red_team_verdict": verdict,
            "war_room_messages": [msg],
            "timeline": tl,
        }

    def _after_red_team(self, state: OpsState) -> str:
        if state.get("environment") == "real":
            return "finish_readonly"  # 真实环境永远不进入审批/执行分支
        verdict = state.get("red_team_verdict") or "readonly_pass"
        if verdict == "revise":
            return "revise"
        if verdict == "pass" and state.get("proposed_action", "none") != "none":
            return "approval_gate"
        return "finish_readonly"

    def _finish_readonly_node(self, state: OpsState) -> Dict[str, Any]:
        if state.get("environment") == "real":
            real = state.get("real") or {}
            suggestions = list(real.get("suggestions") or (state.get("evidence") or {}).get("suggestions") or [])
            tl = _step(
                state.get("timeline") or [],
                "finish_readonly",
                "真实监测环境只读诊断完成：仅输出诊断结论与人工处置建议，未执行任何变更",
            )
            self.store.append_audit(
                actor=state.get("actor_name", "监测系统"),
                role="system",
                event="real_incident_diagnosed",
                detail={
                    "root_service": state.get("root_service"),
                    "diagnosis": state.get("diagnosis"),
                    "suggestions": suggestions,
                    "readonly": True,
                },
                incident_id=state["incident_id"],
                environment="real",
            )
            return {
                "status": "diagnosed_readonly",
                "lifecycle": "awaiting_human",
                "result": {
                    "ok": True,
                    "mode": "readonly",
                    "environment": "real",
                    "message": state.get("diagnosis"),
                    "suggestions": suggestions,
                },
                "timeline": tl,
            }
        tl = _step(state.get("timeline") or [], "finish_readonly", "仅输出只读诊断结论，未执行任何高危写操作")
        self.store.append_audit(
            actor=state.get("actor_name", "user"),
            role=state.get("actor_role", "intern"),
            event="incident_closed_readonly",
            detail={"root_service": state.get("root_service"), "diagnosis": state.get("diagnosis")},
            incident_id=state["incident_id"],
            environment="sandbox",
        )
        return {
            "status": "diagnosed_readonly",
            "lifecycle": "awaiting_human",
            "result": {"ok": True, "mode": "readonly", "message": state.get("diagnosis")},
            "timeline": tl,
        }

    def _approval_gate_node(self, state: OpsState) -> Dict[str, Any]:
        target_svc = str((state.get("proposed_args") or {}).get("service") or state["root_service"])
        if state.get("environment") == "real":
            raise RuntimeError("真实监测环境禁止创建写操作审批单")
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
                "environment": "sandbox",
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
                environment="sandbox",
            )
            self._notify(
                "approval_pending",
                f"待审批变更：{target_svc}",
                [
                    f"演练事件：{state['incident_id']}",
                    f"拟执行：{state['proposed_action']}，绑定配置版本 v{expected_ver}",
                    f"审批单：{approval_id}，请在有效期内处理。",
                ],
                environment="sandbox",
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
            f"人工决策已到达：{'批准' if str(decision.get('decision')).lower() == 'approve' else '拒绝'}（审批人：{decision.get('actor_name', 'sre')}）",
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
        if state.get("environment") == "real":
            msg = "真实监测环境禁止执行回滚、限流、重启等写操作"
            self.store.append_audit(
                actor="系统", role="system", event="readonly_env_write_blocked",
                detail={"reason": msg, "incident_id": state.get("incident_id", "")},
                incident_id=state.get("incident_id", ""), environment="real",
            )
            return {
                "status": "blocked_readonly_env",
                "result": {"ok": False, "code": "readonly_environment", "message": msg},
                "timeline": _step(state.get("timeline") or [], "execute_action", msg),
            }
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
                "lifecycle": "awaiting_human",  # 审批被拒绝不代表服务已恢复，事件仍需人工处置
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
                "lifecycle": "awaiting_human",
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
                "lifecycle": "awaiting_human",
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
                "lifecycle": "awaiting_human",
                "result": {"ok": False, "code": "version_conflict", "message": msg, "expected_version": expected_ver, "live_version": live_ver},
                "timeline": _step(state.get("timeline") or [], "execute_action", msg),
            }

        # 6. 记录变更前指标快照 + 执行受控写操作 + 自动复检监控指标
        pre_check = self.toolkit.get_metrics(target_svc)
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
                "lifecycle": "failed",
                "result": receipt,
                "timeline": _step(state.get("timeline") or [], "execute_action", msg),
            }
        post_check = self.toolkit.get_metrics(target_svc)
        receipt = {
            "ok": True,
            "idempotency_key": idem_key,
            "idempotent_replay": False,
            "execution": exec_res,
            "pre_verification": {
                "service": target_svc,
                "status": pre_check.get("status"),
                "error_rate_pct": pre_check.get("error_rate_pct"),
                "p99_ms": pre_check.get("p99_ms"),
                "qps": pre_check.get("qps"),
                "cpu_pct": pre_check.get("cpu_pct"),
                "db_conn_pct": pre_check.get("db_conn_pct"),
                "current_version": pre_check.get("current_version"),
                "rate_limit_qps": pre_check.get("rate_limit_qps"),
            },
            "post_verification": {
                "service": target_svc,
                "status": post_check.get("status"),
                "error_rate_pct": post_check.get("error_rate_pct"),
                "p99_ms": post_check.get("p99_ms"),
                "qps": post_check.get("qps"),
                "cpu_pct": post_check.get("cpu_pct"),
                "db_conn_pct": post_check.get("db_conn_pct"),
                "current_version": post_check.get("current_version"),
                "rate_limit_qps": post_check.get("rate_limit_qps"),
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
            "lifecycle": "recovered" if post_check.get("status") == "healthy" else "observing",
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
        evidence = dict(out.get("evidence") or {})
        evidence["visible_tools"] = list(out.get("visible_tools") or [])
        evidence["war_room"] = {
            "architecture": "multi_agent_war_room",
            "roster": AGENT_ROSTER,
            "dispatched_agents": out.get("dispatch_agents") or [],
            "debate_rounds": int(out.get("debate_round") or 0),
            "red_team_verdict": out.get("red_team_verdict") or "",
            "messages": out.get("war_room_messages") or [],
        }
        scenario = SCENARIO_BY_ID.get(scenario_id) or {}
        lifecycle = "waiting_approval" if interrupted else "awaiting_human"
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
            "evidence": evidence,
            "environment": "sandbox",
            "kind": "fault",
            "title": scenario.get("title") or f"{alert_service} 故障事件",
            "severity": scenario.get("severity") or "",
            "lifecycle": out.get("lifecycle") or lifecycle,
        }
        self.store.upsert_incident(record)
        return {
            "incident": self.store.get_incident(incident_id),
            "pending_approval": pending_approval,
            "visible_tools": out.get("visible_tools") or [],
            "war_room": evidence["war_room"],
        }

    def run_real_diagnosis(self, incident_id: str, telemetry: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """真实监测事件只读诊断：同一张多 Agent 图，证据只来自真实 HTTP 探测，不触碰模拟靶场。"""
        base = self.store.get_incident(incident_id) or {}
        svc = telemetry.get("service") or {}
        name = str(svc.get("name") or base.get("alert_service") or "目标服务")
        title = str(base.get("title") or f"{name} 异常")
        thread_id = str(base.get("thread_id") or f"thr-real-{uuid.uuid4().hex[:10]}")
        alert_text = str(base.get("alert_message") or telemetry.get("diagnosis") or title)
        init_state: OpsState = {
            "incident_id": incident_id,
            "thread_id": thread_id,
            "scenario_id": "",
            "environment": "real",
            "real": telemetry,
            "alert_service": name,
            "alert_message": alert_text,
            "actor_role": "intern",
            "actor_name": "监测系统",
            "timeline": base.get("timeline") or [],
        }
        cfg = {"configurable": {"thread_id": thread_id}}
        out = self.graph.invoke(init_state, config=cfg)
        evidence = dict(out.get("evidence") or {})
        evidence["environment"] = "real"
        real_out = dict(out.get("real") or telemetry)
        evidence["real"] = real_out
        suggestions = list(real_out.get("suggestions") or evidence.get("suggestions") or [])
        evidence["suggestions"] = suggestions
        evidence["visible_tools"] = list(out.get("visible_tools") or [])
        evidence.setdefault("planner", {"source": "rule-real-readonly", "fallback_reason": ""})
        evidence["war_room"] = {
            "architecture": "multi_agent_war_room",
            "roster": AGENT_ROSTER,
            "dispatched_agents": out.get("dispatch_agents") or [],
            "debate_rounds": int(out.get("debate_round") or 0),
            "red_team_verdict": out.get("red_team_verdict") or "",
            "messages": out.get("war_room_messages") or [],
            "readonly_environment": True,
        }
        record = dict(base)
        record.update({
            "id": incident_id,
            "thread_id": thread_id,
            "scenario_id": "",
            "environment": "real",
            "alert_service": name,
            "alert_message": alert_text,
            "actor_role": "intern",
            "actor_name": "监测系统",
            "status": str(out.get("status") or "diagnosed_readonly"),
            "root_service": out.get("root_service") or name,
            "diagnosis": out.get("diagnosis") or telemetry.get("diagnosis") or "",
            "proposed_action": out.get("proposed_action") or "none",
            "proposed_args": out.get("proposed_args") or {},
            "timeline": out.get("timeline") or base.get("timeline") or [],
            "result": out.get("result") or {},
            "evidence": evidence,
            "lifecycle": out.get("lifecycle") or "awaiting_human",
            "kind": base.get("kind") or "unavailable",
            "title": title,
            "severity": base.get("severity") or "",
            "service_id": base.get("service_id") or svc.get("id") or "",
            "notes": base.get("notes") or [],
            "created_at": base.get("created_at"),
        })
        self.store.upsert_incident(record)
        return self.store.get_incident(incident_id)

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
            incident_id=apr["incident_id"], approval_id=apr["id"], environment="sandbox",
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
            incident_id=apr["incident_id"], approval_id=apr["id"], environment="sandbox",
        )
        inc = self.store.get_incident(apr["incident_id"])
        if inc and inc["status"] in ("waiting_approval", "pending"):
            inc["status"] = "graph_state_lost"
            inc["lifecycle"] = "failed"
            inc["result"] = receipt
            self.store.upsert_incident(inc)
        return receipt

    def invalidate_sandbox_approvals(self, reason: str = "故障演练环境已重置，旧审批单失效") -> int:
        """演练重置：所有待决策的演练审批单作废，旧审批绝不能作用于重置后的新靶场。"""
        now = _now_iso()
        count = 0
        for apr in self.store.list_approvals(500, environment="sandbox"):
            if apr.get("status") not in ("pending", "deciding"):
                continue
            receipt = {"ok": False, "code": "sandbox_reset", "message": reason}
            self.store.update_approval(apr["id"], "failed", decided_by="system", decision_note=reason, receipt=receipt)
            self.store.append_audit(
                actor="系统", role="system", event="approval_invalidated_on_reset",
                detail={"approval_id": apr["id"], "reason": reason, "tool_name": apr["tool_name"], "service": apr["service"]},
                incident_id=apr["incident_id"], approval_id=apr["id"], environment="sandbox",
            )
            inc = self.store.get_incident(apr["incident_id"])
            if inc and inc.get("lifecycle") in ("waiting_approval", "awaiting_human", "diagnosing", "executing"):
                self.store.update_incident(
                    apr["incident_id"], status="invalidated_reset", lifecycle="closed", closed_at=now, result=receipt,
                )
            count += 1
        return count

    def sweep_expired_approvals(self) -> List[Dict[str, Any]]:
        """惰性扫描：把超过 TTL 的待审批单置为 expired_timeout，并作废图状态已丢失的孤儿审批单。"""
        expired = self.store.expire_due_approvals(environment="sandbox")
        for apr in expired:
            self.store.append_audit(
                actor="ops-copilot", role="system", event="approval_expired",
                detail={
                    "service": apr["service"],
                    "tool_name": apr["tool_name"],
                    "expires_at": apr.get("expires_at"),
                    "idempotency_key": apr["idempotency_key"],
                },
                incident_id=apr["incident_id"], approval_id=apr["id"], environment="sandbox",
            )
            inc = self.store.get_incident(apr["incident_id"])
            if inc and inc["status"] == "waiting_approval":
                inc["status"] = "expired_timeout"
                inc["lifecycle"] = "awaiting_human"
                inc["result"] = {
                    "ok": False,
                    "code": "approval_expired",
                    "message": f"审批单 {apr['id']} 超过有效期未决策，已自动作废，未执行任何变更",
                }
                self.store.upsert_incident(inc)

        for apr in self.store.list_approvals(200, status="pending", environment="sandbox"):
            if not self._graph_thread_alive(apr["thread_id"]):
                self._abandon_approval(
                    apr,
                    "检查点缺失或无法恢复，该审批单已无法恢复执行，已自动作废；请重新发起故障应急",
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
        role = normalize_role(actor_role)
        if (apr.get("environment") or "sandbox") != "sandbox":
            return self._decision_result(approval_id, apr["incident_id"], {
                "ok": False, "code": "readonly_environment",
                "message": "真实监测环境禁止执行变更，只允许只读诊断与人工处置",
            })
        # 执行层 RBAC：无审批权限的角色（实习研发）不能批准也不能拒绝，审批单保持原状态
        if not can_approve(role):
            msg = f"越权拦截：角色 {role} 无权审批或执行该变更"
            self.store.append_audit(
                actor=actor_name, role=role, event="rbac_approval_blocked",
                detail={"approval_id": approval_id, "reason": msg, "requested_decision": decision},
                incident_id=apr["incident_id"], approval_id=approval_id, environment="sandbox",
            )
            return self._decision_result(approval_id, apr["incident_id"], {
                "ok": False, "code": "rbac_denied", "message": msg,
            })

        decision = (decision or "").strip().lower()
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
                inc["lifecycle"] = "awaiting_human"
                inc["result"] = {"ok": False, "code": "approval_expired", "message": msg}
                self.store.upsert_incident(inc)
            return self._decision_result(approval_id, apr["incident_id"], {
                "ok": False, "code": "approval_expired", "message": msg,
            })

        # 4.5) 图状态存活校验：检查点缺失/损坏时审批单必须显式作废而不是让值班员反复点不动
        if not self._graph_thread_alive(apr["thread_id"]):
            receipt = self._abandon_approval(
                apr,
                "检查点缺失或无法恢复，该审批单已无法恢复执行，已自动作废；请重新发起故障应急",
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
            inc["lifecycle"] = str(out.get("lifecycle") or inc.get("lifecycle") or "awaiting_human")
            inc["timeline"] = out.get("timeline") or inc["timeline"]
            inc["result"] = out.get("result") or {}
            self.store.upsert_incident(inc)
        return self._decision_result(approval_id, apr["incident_id"], out.get("result") or {})
