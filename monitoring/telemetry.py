# -*- coding: utf-8 -*-
"""真实监测证据快照：把某服务当前事件相关的实际检测数据整理为可诊断、可展示的证据结构。"""
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from core.platform import PlatformStore

from .evaluator import FAILURE_KIND_LABELS, STATUS_LABELS, failure_label, status_label
from .observe import build_observations, real_diagnosis_text, real_suggestions


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def public_service(service: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": service.get("id"),
        "name": service.get("name"),
        "description": service.get("description") or "",
        "env_label": service.get("env_label") or "",
        "url": service.get("url"),
        "method": service.get("method"),
        "expected_status": service.get("expected_status"),
        "interval_seconds": service.get("interval_seconds"),
        "timeout_ms": service.get("timeout_ms"),
        "latency_threshold_ms": service.get("latency_threshold_ms"),
        "failure_threshold": service.get("failure_threshold"),
        "recovery_threshold": service.get("recovery_threshold"),
        "dependencies": list(service.get("dependencies") or []),
    }


def sample_view(sample: Dict[str, Any]) -> Dict[str, Any]:
    if not sample:
        return {}
    kind = sample.get("failure_kind") or ""
    return {
        "checked_at": sample.get("checked_at") or "",
        "ok": bool(sample.get("ok")),
        "slow": bool(sample.get("slow")),
        "latency_ms": sample.get("latency_ms"),
        "http_status": sample.get("http_status"),
        "failure_kind": kind,
        "failure_label": failure_label(kind) if kind else "",
        "error": sample.get("error") or "",
        "consecutive_failures": sample.get("consecutive_failures"),
        "consecutive_successes": sample.get("consecutive_successes"),
    }


def _dependencies_view(store: PlatformStore, service: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for dep_id in service.get("dependencies") or []:
        dep = store.get_service(dep_id)
        if not dep:
            continue
        out.append({
            "id": dep["id"],
            "name": dep["name"],
            "status": dep.get("status"),
            "status_label": status_label(dep.get("status")),
            "last_latency_ms": dep.get("last_latency_ms"),
            "last_checked_at": dep.get("last_checked_at"),
            "enabled": dep.get("enabled"),
        })
    return out


def build_telemetry(
    store: PlatformStore,
    service: Dict[str, Any],
    trigger_kind: str,
    latest_sample: Optional[Dict[str, Any]] = None,
    window_hours: int = 24,
) -> Dict[str, Any]:
    now = datetime.now(timezone.utc)
    since = now - timedelta(hours=window_hours)
    since_iso = _iso(since)
    sid = service["id"]

    samples = store.samples_since(sid, since_iso)
    avail = store.availability(sid, since_iso)
    lat_stats = store.latency_stats(sid, since_iso)
    recent_raw = store.recent_samples(sid, 12)
    recent = [sample_view(s) for s in recent_raw]
    latest = sample_view(latest_sample) if latest_sample else (recent[0] if recent else {})

    breakdown: Dict[str, int] = {}
    for s in samples:
        if not s.get("ok"):
            k = s.get("failure_kind") or "network"
            breakdown[k] = breakdown.get(k, 0) + 1

    total = int(avail.get("total") or 0)
    ok_count = int(avail.get("ok") or 0)
    window = {
        "window_hours": window_hours,
        "since": since_iso,
        "total": total,
        "success": ok_count,
        "failed": total - ok_count,
        "slow": int(avail.get("slow") or 0),
        "availability_pct": avail.get("availability_pct"),
        "latency": lat_stats,
        "failure_breakdown": breakdown,
    }

    # 本次异常连续段起点：从最近样本往前找连续异常（失败或缓慢）
    first_anomaly_at = ""
    for s in recent:
        anomaly = (not s["ok"]) if trigger_kind != "slow" else (s["slow"] or not s["ok"])
        if anomaly:
            first_anomaly_at = s["checked_at"]
        else:
            break

    telemetry: Dict[str, Any] = {
        "captured_at": _iso(now),
        "service": public_service(service),
        "incident": {
            "kind": trigger_kind,
            "kind_label": "服务不可用" if trigger_kind == "unavailable" else "响应缓慢",
            "trigger_reason": latest.get("failure_kind") or ("slow" if trigger_kind == "slow" else ""),
            "trigger_label": failure_label(latest.get("failure_kind")) if latest.get("failure_kind") else ("响应缓慢" if trigger_kind == "slow" else ""),
            "first_anomaly_at": first_anomaly_at or latest.get("checked_at") or "",
        },
        "latest": latest,
        "window": window,
        "streak": {
            "consecutive_failures": int(service.get("consecutive_failures") or 0),
            "consecutive_successes": int(service.get("consecutive_successes") or 0),
            "consecutive_slow": int(service.get("consecutive_slow") or 0),
        },
        "recent": recent,
        "dependencies": _dependencies_view(store, service),
    }
    telemetry["observations"] = build_observations(telemetry)
    telemetry["diagnosis"] = real_diagnosis_text(telemetry)
    telemetry["suggestions"] = real_suggestions(telemetry)
    return telemetry


__all__ = [
    "build_telemetry",
    "public_service",
    "sample_view",
    "STATUS_LABELS",
    "FAILURE_KIND_LABELS",
]
