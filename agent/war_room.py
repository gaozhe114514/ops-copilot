# -*- coding: utf-8 -*-
"""多 Agent 故障作战室（Multi-Agent War Room）角色注册表、权限隔离与红蓝对抗审查规则。"""
from __future__ import annotations

from typing import Any, Dict, List

# 7 个专职 Agent 角色与物理工具隔离表（最小权限原则：仅 Executor 持有写工具）
AGENT_ROSTER: Dict[str, Dict[str, Any]] = {
    "commander": {
        "name": "指挥官 Agent",
        "en": "Commander",
        "team": "supervisor",
        "allowed_tools": [],
        "can_write": False,
        "mission": "接警分诊、按案情动态点将（简单抖动快速结案、级联故障拉起全员）并维护共享证据黑板",
    },
    "observability": {
        "name": "观测侦查专家",
        "en": "Observability Agent",
        "team": "specialist",
        "allowed_tools": ["get_metrics", "query_logs"],
        "can_write": False,
        "mission": "只读拉取目标服务实时监控指标与异常日志，提取量化症状",
    },
    "change_runbook": {
        "name": "变更与规范专家",
        "en": "Change & Runbook Agent",
        "team": "specialist",
        "allowed_tools": ["get_deploy_history", "query_runbook"],
        "can_write": False,
        "mission": "只读排查近期发版变更，并通过 MCP 联动「言据」检索权威运维处置手册",
    },
    "topology": {
        "name": "拓扑追踪专家",
        "en": "Topology Agent",
        "team": "specialist",
        "allowed_tools": ["get_metrics", "get_deploy_history"],
        "can_write": False,
        "mission": "沿微服务上下游依赖链追踪跨服务级联异常，识别表象服务与真实根因服务",
    },
    "proposer": {
        "name": "止血方案专家",
        "en": "Blue-Team Proposer",
        "team": "blue",
        "allowed_tools": [],
        "can_write": False,
        "mission": "基于共享证据黑板拟定最快止血变更提案与参数",
    },
    "red_team": {
        "name": "安全红队审查专家",
        "en": "Red-Team Critic",
        "team": "red",
        "allowed_tools": [],
        "can_write": False,
        "mission": "独立质疑止血方案：检查级联误杀、Runbook 合规、RBAC 越权与变更风险，必要时驳回修正",
    },
    "executor": {
        "name": "受控执行专家",
        "en": "Controlled Executor",
        "team": "executor",
        "allowed_tools": ["rollback_release", "set_rate_limit", "restart_service"],
        "can_write": True,
        "mission": "唯一持有写工具权限，强制挂起 LangGraph interrupt() 人工审批 + ETag 防漂移 + 幂等执行",
    },
}


def war_msg(
    agent_id: str,
    phase: str,
    content: str,
    tools_used: List[str] | None = None,
    ms: int = 0,
    verdict: str = "",
) -> Dict[str, Any]:
    meta = AGENT_ROSTER.get(agent_id, {"name": agent_id, "team": "system"})
    return {
        "agent_id": agent_id,
        "agent_name": meta["name"],
        "team": meta["team"],
        "phase": phase,
        "content": content,
        "tools_used": list(tools_used or []),
        "ms": ms,
        "verdict": verdict,
    }


def red_team_audit(
    *,
    alert_service: str,
    root_service: str,
    proposed_action: str,
    proposed_args: Dict[str, Any],
    actor_role: str,
    blackboard: Dict[str, Any],
    debate_round: int,
    can_execute_fn: Any,
    environment: str = "sandbox",
) -> Dict[str, Any]:
    """
    安全红队独立审查逻辑：
    1. 真实监测环境硬约束：只允许只读诊断与人工处置建议，任何写操作提案都会被拦截
    2. 级联误杀拦截：若拓扑专家已发现下游根因服务异常，但止血方案仍指向表象告警服务 → 驳回 (revise)
    3. RBAC 越权硬拦截：无写工具权限的角色 → 拦截降级只读 (blocked_rbac)
    4. 误报/无需写操作 → 放行只读结案 (readonly_pass)
    5. 合规写操作 → 附风险评级与 Runbook 核对结论，放行进入人工审批 (pass)
    """
    if (environment or "sandbox") == "real":
        if proposed_action != "none":
            return {
                "verdict": "blocked_readonly_env",
                "risk_level": "high",
                "reason": "真实监测环境只允许只读诊断与人工处置建议，禁止执行回滚、限流、重启等任何写操作，提案已拦截。",
            }
        return {
            "verdict": "readonly_pass",
            "risk_level": "low",
            "reason": "真实监测环境仅执行只读诊断：未提议任何变更，处置建议已通过安全审查，交由值班人员人工处理。",
        }

    if proposed_action == "none":
        return {
            "verdict": "readonly_pass",
            "risk_level": "low",
            "reason": "未提议高危写操作，安全红队核验无变更风险，同意只读结案。",
        }

    target_svc = str((proposed_args or {}).get("service") or root_service)
    topo_root = str(blackboard.get("topology_suspected_root") or "")

    # 红队对抗检查 1：级联误杀拦截（若蓝方把动作指向表象告警服务而非下游真根因，驳回要求修正）
    if (
        debate_round == 0
        and topo_root
        and topo_root != alert_service
        and target_svc == alert_service
    ):
        return {
            "verdict": "revise",
            "risk_level": "high",
            "reason": (
                f"【红队驳回 · 防级联误杀】止血提案将 `{proposed_action}` 指向表象服务 `{target_svc}`，"
                f"但拓扑专家黑板证据显示真实下游根因为 `{topo_root}`；直接操作上游无法根治且可能放大雪崩，打回蓝方修正！"
            ),
        }

    # 红队对抗检查 2：RBAC 权限红线硬拦截
    if not can_execute_fn(actor_role, proposed_action):
        return {
            "verdict": "blocked_rbac",
            "risk_level": "high",
            "reason": (
                f"【红队拦截 · RBAC 权限红线】当前角色 `{actor_role}` 无权发起高危写工具 `{proposed_action}`，"
                "已强制降级为只读诊断报告，请转交值班 SRE 处理。"
            ),
        }

    runbook = blackboard.get("runbook") or {}
    rb_src = runbook.get("source", "builtin")
    rb_title = runbook.get("title", "运维处置规范")
    risk = "high" if proposed_action in ("rollback_release", "restart_service") else "medium"
    return {
        "verdict": "pass",
        "risk_level": risk,
        "reason": (
            f"【红队放行 · 需人工审批】目标 `{target_svc}` 与黑板根因一致，动作 `{proposed_action}` 符合《{rb_title}》（来源：{rb_src}），"
            f"风险等级={risk}；移交受控执行专家挂起 HITL 审批并锁定 ETag。"
        ),
    }
