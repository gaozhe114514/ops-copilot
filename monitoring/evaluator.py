# -*- coding: utf-8 -*-
"""服务健康判定纯函数（可单测、无 IO）。

状态：pending 等待首次检测 / healthy 正常 / slow 响应缓慢 / down 异常 /
      recovering 恢复确认中 / paused 已暂停
规则：
- 连续失败达到 failure_threshold → down（触发不可用事件）
- HTTP 成功但响应时间超过 latency_threshold_ms 且连续达到阈值 → slow（触发缓慢事件）
- down 后连续成功达到 recovery_threshold → 恢复（healthy 或仍缓慢则 slow）
- down 后首次成功、尚未达到恢复阈值 → recovering；恢复期内再失败 → 回到 down
"""
from typing import Any, Dict, List

STATUS_LABELS: Dict[str, str] = {
    "pending": "等待首次检测",
    "healthy": "正常",
    "slow": "响应缓慢",
    "down": "异常",
    "recovering": "恢复确认中",
    "paused": "已暂停",
}

FAILURE_KIND_LABELS: Dict[str, str] = {
    "timeout": "响应超时",
    "http_status": "状态码不符",
    "network": "连接失败",
    "tls": "TLS 证书校验失败",
    "invalid": "请求无效",
    "blocked": "目标地址被安全策略拦截",
}

DEFAULT_STATE: Dict[str, Any] = {
    "status": "pending",
    "consecutive_failures": 0,
    "consecutive_successes": 0,
    "consecutive_slow": 0,
    "consecutive_fast": 0,
}


def status_label(code: str) -> str:
    return STATUS_LABELS.get(str(code or ""), "未知")


def failure_label(kind: str) -> str:
    return FAILURE_KIND_LABELS.get(str(kind or ""), "未知原因")


def evaluate_check(prev: Dict[str, Any], result: Dict[str, Any], cfg: Dict[str, Any]) -> Dict[str, Any]:
    """根据上一状态与本次探测结果，计算新状态、计数器与业务事件列表。"""
    status = str(prev.get("status") or "pending")
    if status == "paused":
        status = "pending"
    cf = int(prev.get("consecutive_failures") or 0)
    cs = int(prev.get("consecutive_successes") or 0)
    cslow = int(prev.get("consecutive_slow") or 0)
    cfast = int(prev.get("consecutive_fast") or 0)

    fail_th = int(cfg.get("failure_threshold") or 3)
    rec_th = int(cfg.get("recovery_threshold") or 2)
    lat_th = int(cfg.get("latency_threshold_ms") or 800)

    ok = bool(result.get("ok"))
    latency = result.get("latency_ms")
    slow = bool(ok and latency is not None and int(latency) > lat_th)
    events: List[str] = []

    if not ok:
        cf += 1
        cs = 0
        cslow = 0
        cfast = 0
        if status == "down":
            pass
        elif status == "recovering":
            status = "down"
            events.append("recovery_failed")
        elif cf >= fail_th:
            status = "down"
            events.append("down")
        # 低于阈值：保持原状态，等待确认
    else:
        cs += 1
        cf = 0
        if slow:
            cslow += 1
            cfast = 0
        else:
            cfast += 1
            cslow = 0

        if status in ("down", "recovering"):
            if cs >= rec_th:
                events.append("recovered")
                if slow and cslow >= fail_th:
                    status = "slow"
                    events.append("slow")
                else:
                    status = "healthy"
            else:
                if status == "down":
                    events.append("recovering_started")
                status = "recovering"
        elif status == "slow":
            if slow:
                pass  # 仍缓慢，持续观察
            elif cfast >= rec_th:
                status = "healthy"
                events.append("slow_recovered")
        else:  # pending / healthy
            if slow and cslow >= fail_th:
                status = "slow"
                events.append("slow")
            elif status == "pending":
                status = "healthy"
                events.append("healthy")

    return {
        "status": status,
        "consecutive_failures": cf,
        "consecutive_successes": cs,
        "consecutive_slow": cslow,
        "consecutive_fast": cfast,
        "slow": slow,
        "events": events,
    }
