# -*- coding: utf-8 -*-
"""员工级 RBAC 工具权限视图（Tool Schema 层裁剪 + 执行层二次鉴权）。"""
from typing import Any, Dict, List, Set

READ_ONLY_TOOLS: Set[str] = {
    "get_metrics",
    "query_logs",
    "get_deploy_history",
    "query_runbook",
}

HIGH_RISK_WRITE_TOOLS: Set[str] = {
    "rollback_release",
    "set_rate_limit",
    "restart_service",
}

ROLE_PERMISSIONS: Dict[str, Dict[str, Any]] = {
    "intern": {
        "label": "实习研发（只读）",
        "allowed_tools": set(READ_ONLY_TOOLS),
        "can_approve": False,
        "can_inject": False,
    },
    "sre": {
        "label": "值班 SRE（可审批变更）",
        "allowed_tools": set(READ_ONLY_TOOLS) | set(HIGH_RISK_WRITE_TOOLS),
        "can_approve": True,
        "can_inject": True,
    },
    "admin": {
        "label": "值班负责人（管理员）",
        "allowed_tools": set(READ_ONLY_TOOLS) | set(HIGH_RISK_WRITE_TOOLS),
        "can_approve": True,
        "can_inject": True,
    },
}

ALL_TOOL_SCHEMAS: List[Dict[str, Any]] = [
    {
        "name": "get_metrics",
        "risk": "read",
        "description": "获取目标微服务的实时 QPS、5xx 错误率、P99 延迟、CPU 与连接池水位。",
        "parameters": {"service": "string"},
    },
    {
        "name": "query_logs",
        "risk": "read",
        "description": "查询目标微服务最近的 ERROR / WARN 结构化日志。",
        "parameters": {"service": "string"},
    },
    {
        "name": "get_deploy_history",
        "risk": "read",
        "description": "查看目标微服务最近的发布版本、提交人、commit 与变更说明。",
        "parameters": {"service": "string"},
    },
    {
        "name": "query_runbook",
        "risk": "read",
        "description": "查询公司故障分级 SLA 与应急回滚规范（支持对接言据 MCP）。",
        "parameters": {"topic": "string"},
    },
    {
        "name": "rollback_release",
        "risk": "write",
        "description": "【高危写操作】将目标微服务回滚至指定稳定版本，必须经人工审批与版本 ETag 校验。",
        "parameters": {"service": "string", "target_version": "string"},
    },
    {
        "name": "set_rate_limit",
        "risk": "write",
        "description": "【高危写操作】调整目标微服务网关限流阈值（QPS），必须经人工审批与版本 ETag 校验。",
        "parameters": {"service": "string", "max_qps": "integer"},
    },
    {
        "name": "restart_service",
        "risk": "write",
        "description": "【高危写操作】对目标微服务执行滚动重启以释放内存或连接池，必须经人工审批。",
        "parameters": {"service": "string"},
    },
]


def normalize_role(role: str) -> str:
    r = (role or "intern").strip().lower()
    return r if r in ROLE_PERMISSIONS else "intern"


def visible_tool_schemas(role: str) -> List[Dict[str, Any]]:
    """在交给模型前按 RBAC 动态裁剪 Tool Schema，源头杜绝越权工具暴露。"""
    allowed = ROLE_PERMISSIONS[normalize_role(role)]["allowed_tools"]
    return [t for t in ALL_TOOL_SCHEMAS if t["name"] in allowed]


def can_execute_tool(role: str, tool_name: str) -> bool:
    return tool_name in ROLE_PERMISSIONS[normalize_role(role)]["allowed_tools"]


def can_approve(role: str) -> bool:
    return bool(ROLE_PERMISSIONS[normalize_role(role)]["can_approve"])
