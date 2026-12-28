# -*- coding: utf-8 -*-
"""故障事件统一生命周期（与审批状态严格分开管理）。

真实监测事件与演练事件共用同一套生命周期枚举，界面只翻译这一套；
审批单的 rejected / expired_version 等属于「审批状态」，不能直接当成事件是否恢复。
"""
from typing import Any, Dict

# 统一生命周期（前端中文标签）
LIFECYCLE_LABELS: Dict[str, str] = {
    "pending_triage": "待排查",
    "diagnosing": "排查中",
    "awaiting_human": "待人工处理",
    "waiting_approval": "等待审批",
    "executing": "执行中",
    "observing": "观察恢复",
    "recovered": "已恢复",
    "closed": "已关闭",
    "failed": "处理失败",
}

# 仍在处理中（未恢复、未关闭）的生命周期
OPEN_LIFECYCLES = {"pending_triage", "diagnosing", "awaiting_human", "waiting_approval", "executing", "observing"}
# 已终结的生命周期
TERMINAL_LIFECYCLES = {"recovered", "closed", "failed"}

# 演练环境旧 raw status → 统一生命周期（用于历史数据回填与旧接口兼容）
_LEGACY_SANDBOX_MAP: Dict[str, str] = {
    "waiting_approval": "waiting_approval",
    "diagnosed_readonly": "awaiting_human",
    "executed": "recovered",
    "observing": "observing",
    "rejected": "awaiting_human",
    "blocked_rbac": "awaiting_human",
    "blocked_version_conflict": "awaiting_human",
    "blocked_invalid_args": "awaiting_human",
    "expired_timeout": "awaiting_human",
    "failed": "failed",
    "graph_state_lost": "failed",
    "invalidated_reset": "closed",
}


def lifecycle_label(code: str) -> str:
    return LIFECYCLE_LABELS.get(str(code or ""), "待处理")


def derive_lifecycle(raw_status: str, environment: str = "sandbox") -> str:
    """由旧 raw status 推导统一生命周期（只用于历史数据与兜底）。"""
    if (environment or "sandbox") == "real":
        return {
            "diagnosed_readonly": "awaiting_human",
            "diagnosing": "diagnosing",
            "recovered": "recovered",
            "closed": "closed",
            "failed": "failed",
        }.get(raw_status, "awaiting_human")
    return _LEGACY_SANDBOX_MAP.get(raw_status, "awaiting_human")


def is_open(incident: Dict[str, Any]) -> bool:
    lc = incident.get("lifecycle") or derive_lifecycle(incident.get("status", ""), incident.get("environment", "sandbox"))
    return lc in OPEN_LIFECYCLES
