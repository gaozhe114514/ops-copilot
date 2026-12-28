# -*- coding: utf-8 -*-
"""高危写操作参数闸门（Approval Argument Guard）。

设计目标：把「人工审批时临时改参数」这件现实中一定会发生的事，变成可校验、可审计、
不可越界的受控动作。闸门在**审批恢复前**与**图节点执行前**各跑一次（双层防线）：

1. 只允许改动审批单锁定的目标服务内参数，禁止借 `edited_args` 把变更偷换到别的服务；
2. 按工具白名单裁剪参数，拒绝夹带未知字段；
3. 语义校验：回滚版本必须在该服务真实可回滚版本清单内、限流阈值必须落在安全区间；
4. 校验失败只拦这一次决策，审批单保持 pending，人工可改正后重试，不牺牲可恢复性。
"""
import os
from typing import Any, Dict, List, Optional, Set

from sandbox.state import SandboxCluster

# 每个写工具允许的参数白名单
WRITE_TOOL_ARGS: Dict[str, Set[str]] = {
    "rollback_release": {"service", "target_version"},
    "set_rate_limit": {"service", "max_qps"},
    "restart_service": {"service"},
}

RATE_LIMIT_MIN_QPS = 100
RATE_LIMIT_MAX_QPS = 10000
DEFAULT_APPROVAL_TTL_SECONDS = 900

# 运行时覆盖（由系统设置 approval.ttl_seconds 应用；未设置时沿用环境变量/默认值，便于单测隔离）
_RUNTIME_TTL_SECONDS: Optional[int] = None


def set_runtime_approval_ttl(seconds: Optional[int]) -> None:
    global _RUNTIME_TTL_SECONDS
    if seconds is None:
        _RUNTIME_TTL_SECONDS = None
        return
    value = int(seconds)
    if value <= 0:
        raise ValueError("审批有效期必须大于 0")
    _RUNTIME_TTL_SECONDS = value


class ArgValidationError(ValueError):
    """写操作参数非法：可安全拒绝，不需要回滚任何线上状态。"""

    code = "invalid_args"

    def __init__(self, message: str, field: str = "") -> None:
        super().__init__(message)
        self.field = field


def approval_ttl_seconds() -> int:
    """审批单有效期（秒）：优先系统设置覆盖值，其次环境变量，默认 15 分钟。"""
    if _RUNTIME_TTL_SECONDS is not None:
        return _RUNTIME_TTL_SECONDS
    raw = os.environ.get("OPS_APPROVAL_TTL_SECONDS", "").strip()
    if not raw:
        return DEFAULT_APPROVAL_TTL_SECONDS
    try:
        ttl = int(raw)
    except ValueError:
        return DEFAULT_APPROVAL_TTL_SECONDS
    return ttl if ttl > 0 else DEFAULT_APPROVAL_TTL_SECONDS


def merge_edited_args(
    tool_name: str,
    proposed_args: Dict[str, Any],
    edited_args: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """以审批单原参数为基线合并人工编辑，只覆盖白名单字段，未知字段原样保留交给校验层拒绝。"""
    merged = dict(proposed_args or {})
    if not edited_args:
        return merged
    if not isinstance(edited_args, dict):
        raise ArgValidationError("edited_args 必须是 JSON 对象")
    allowed = WRITE_TOOL_ARGS.get(tool_name, set())
    for key, value in edited_args.items():
        if key in allowed or key not in merged:
            merged[key] = value
    return merged


def _known_versions(cluster: SandboxCluster, service: str) -> List[str]:
    svc = cluster.get_service(service)
    if not svc:
        return []
    seen: List[str] = []
    for item in [{"version": svc.current_version}, {"version": svc.previous_version}] + list(svc.deployments or []):
        ver = str((item or {}).get("version") or "").strip()
        if ver and ver not in seen:
            seen.append(ver)
    return seen


def validate_write_args(
    tool_name: str,
    args: Dict[str, Any],
    cluster: SandboxCluster,
    locked_service: Optional[str] = None,
) -> Dict[str, Any]:
    """校验并归一化写操作参数；非法时抛 ArgValidationError（携带 field 便于前端定位）。"""
    if tool_name not in WRITE_TOOL_ARGS:
        raise ArgValidationError(f"未知写工具: {tool_name}", field="tool_name")
    if not isinstance(args, dict):
        raise ArgValidationError("写操作参数必须是 JSON 对象")

    extra = set(args) - WRITE_TOOL_ARGS[tool_name]
    if extra:
        raise ArgValidationError(f"不接受的参数字段：{sorted(extra)}")

    raw_service = args.get("service")
    if not isinstance(raw_service, str) or not raw_service.strip():
        raise ArgValidationError("缺少目标服务 service", field="service")
    service = raw_service.strip()
    if locked_service and service != locked_service:
        raise ArgValidationError(
            f"审批单锁定的目标服务为 {locked_service}，不允许改为 {service}", field="service"
        )
    if not cluster.get_service(service):
        raise ArgValidationError(f"目标服务不存在: {service}", field="service")

    normalized: Dict[str, Any] = {"service": service}

    if tool_name == "rollback_release":
        target = str(args.get("target_version") or "").strip()
        if not target:
            raise ArgValidationError("缺少目标版本 target_version", field="target_version")
        svc = cluster.get_service(service)
        live_version = str(svc.current_version) if svc else ""
        if target == live_version:
            raise ArgValidationError(
                f"目标版本 {target} 与服务当前运行版本相同，回滚无意义", field="target_version"
            )
        allowed_versions = _known_versions(cluster, service)
        if target not in allowed_versions:
            raise ArgValidationError(
                f"目标版本 {target} 不在 {service} 的可回滚版本清单内：{allowed_versions}",
                field="target_version",
            )
        normalized["target_version"] = target

    elif tool_name == "set_rate_limit":
        raw_qps = args.get("max_qps")
        if isinstance(raw_qps, bool) or raw_qps is None:
            raise ArgValidationError("max_qps 必须是整数", field="max_qps")
        try:
            max_qps = int(str(raw_qps).strip())
        except (TypeError, ValueError):
            raise ArgValidationError("max_qps 必须是整数", field="max_qps")
        if not RATE_LIMIT_MIN_QPS <= max_qps <= RATE_LIMIT_MAX_QPS:
            raise ArgValidationError(
                f"限流阈值必须在 {RATE_LIMIT_MIN_QPS} ~ {RATE_LIMIT_MAX_QPS} QPS 之间（收到 {max_qps}）",
                field="max_qps",
            )
        normalized["max_qps"] = max_qps

    return normalized
