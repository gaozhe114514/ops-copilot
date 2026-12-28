# -*- coding: utf-8 -*-
"""真实监测引擎：服务配置校验与增删改查、单次检测执行（调度器与手动立即检测共用）。"""
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from core.platform import PlatformStore

from .evaluator import evaluate_check
from .probe import probe_once
from .targets import TargetBlocked, TargetInvalid, validate_target

ALLOWED_METHODS = {"GET", "HEAD"}
ENV_LABELS = {"生产", "预发", "测试", "开发"}


class MonitorError(ValueError):
    def __init__(self, code: str, message: str, field: str = "") -> None:
        super().__init__(message)
        self.code = code
        self.field = field


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _int_in_range(payload: Dict[str, Any], key: str, label: str, lo: int, hi: int) -> int:
    raw = payload.get(key)
    if isinstance(raw, bool) or raw is None or str(raw).strip() == "":
        raise MonitorError("invalid_config", f"{label}不能为空", key)
    try:
        value = int(str(raw).strip())
    except (TypeError, ValueError):
        raise MonitorError("invalid_config", f"{label}必须是整数", key)
    if not lo <= value <= hi:
        raise MonitorError("invalid_config", f"{label}必须在 {lo} ~ {hi} 之间", key)
    return value


class MonitorEngine:
    def __init__(self, store: PlatformStore, on_events: Optional[Callable[[Dict[str, Any], List[str], Dict[str, Any]], None]] = None) -> None:
        self.store = store
        self.on_events = on_events

    # ---------- 配置校验 ----------

    def defaults(self) -> Dict[str, Any]:
        mon = self.store.get_settings().get("monitoring") or {}
        return {
            "interval_seconds": int(mon.get("interval_seconds", 30)),
            "timeout_ms": int(mon.get("timeout_ms", 5000)),
            "failure_threshold": int(mon.get("failure_threshold", 3)),
            "recovery_threshold": int(mon.get("recovery_threshold", 2)),
            "latency_threshold_ms": int(mon.get("latency_threshold_ms", 800)),
        }

    def _clean(self, payload: Dict[str, Any], existing: Optional[Dict[str, Any]] = None, partial: bool = False) -> Dict[str, Any]:
        if not isinstance(payload, dict):
            raise MonitorError("invalid_config", "服务配置必须是对象")
        base: Dict[str, Any] = {}
        if existing:
            base = {k: existing.get(k) for k in (
                "name", "description", "env_label", "url", "method", "expected_status",
                "interval_seconds", "timeout_ms", "latency_threshold_ms", "failure_threshold",
                "recovery_threshold", "enabled", "dependencies",
            )}
        elif partial:
            raise MonitorError("invalid_config", "缺少服务配置")
        else:
            base = {
                "description": "", "env_label": "生产", "method": "GET", "expected_status": 200,
                "enabled": True, "dependencies": [], **self.defaults(),
            }
        merged = dict(base)
        for key in ("name", "description", "env_label", "url", "method", "expected_status",
                    "interval_seconds", "timeout_ms", "latency_threshold_ms", "failure_threshold",
                    "recovery_threshold", "enabled", "dependencies"):
            if key in payload:
                merged[key] = payload[key]

        name = str(merged.get("name") or "").strip()
        if not name or len(name) > 60:
            raise MonitorError("invalid_config", "服务名称不能为空且不超过 60 个字符", "name")
        description = str(merged.get("description") or "").strip()
        if len(description) > 200:
            raise MonitorError("invalid_config", "服务说明不超过 200 个字符", "description")
        env_label = str(merged.get("env_label") or "生产").strip()
        if env_label not in ENV_LABELS:
            raise MonitorError("invalid_config", "所属环境只能是 生产 / 预发 / 测试 / 开发", "env_label")
        method = str(merged.get("method") or "GET").upper()
        if method not in ALLOWED_METHODS:
            raise MonitorError("invalid_config", "请求方式只支持 GET 或 HEAD", "method")
        expected_status = _int_in_range(merged, "expected_status", "预期 HTTP 状态码", 100, 599)
        interval_seconds = _int_in_range(merged, "interval_seconds", "检测间隔", 1, 3600)
        timeout_ms = _int_in_range(merged, "timeout_ms", "请求超时时间", 100, 60000)
        latency_threshold_ms = _int_in_range(merged, "latency_threshold_ms", "响应时间告警阈值", 50, 60000)
        failure_threshold = _int_in_range(merged, "failure_threshold", "连续失败确认次数", 1, 10)
        recovery_threshold = _int_in_range(merged, "recovery_threshold", "连续恢复确认次数", 1, 10)
        if timeout_ms > 60000:
            raise MonitorError("invalid_config", "请求超时时间过长", "timeout_ms")
        enabled = merged.get("enabled", True)
        if isinstance(enabled, str):
            enabled = enabled.strip().lower() in ("1", "true", "yes", "on")
        if not isinstance(enabled, bool):
            raise MonitorError("invalid_config", "是否启用监测必须是布尔值", "enabled")

        raw_url = str(merged.get("url") or "").strip()
        try:
            target = validate_target(raw_url)
        except TargetBlocked as e:
            raise MonitorError("blocked_target", str(e), "url")
        except TargetInvalid as e:
            raise MonitorError("invalid_url", str(e), "url")

        deps_raw = merged.get("dependencies") or []
        if isinstance(deps_raw, str):
            deps_raw = [x.strip() for x in deps_raw.split(",") if x.strip()]
        if not isinstance(deps_raw, list):
            raise MonitorError("invalid_config", "依赖服务必须是服务编号列表", "dependencies")
        deps: List[str] = []
        for dep in deps_raw:
            dep = str(dep)
            if existing and dep == existing.get("id"):
                continue
            if dep not in deps:
                deps.append(dep)
        if len(deps) > 10:
            raise MonitorError("invalid_config", "依赖服务最多配置 10 个", "dependencies")

        return {
            "name": name,
            "description": description,
            "env_label": env_label,
            "url": target["url"],
            "method": method,
            "expected_status": expected_status,
            "interval_seconds": interval_seconds,
            "timeout_ms": timeout_ms,
            "latency_threshold_ms": latency_threshold_ms,
            "failure_threshold": failure_threshold,
            "recovery_threshold": recovery_threshold,
            "enabled": enabled,
            "dependencies": deps,
        }

    # ---------- 增删改查 ----------

    def create_service(self, payload: Dict[str, Any], actor: str = "operator", role: str = "sre") -> Dict[str, Any]:
        clean = self._clean(payload)
        svc = self.store.create_service(clean)
        self.store.append_audit(
            actor=actor, role=role, event="service_added",
            detail={"service_id": svc["id"], "name": svc["name"], "url": svc["url"], "method": svc["method"],
                    "interval_seconds": svc["interval_seconds"], "timeout_ms": svc["timeout_ms"],
                    "env_label": svc["env_label"], "enabled": svc["enabled"]},
            environment="real",
        )
        return svc

    def update_service(self, service_id: str, payload: Dict[str, Any], actor: str = "operator", role: str = "sre") -> Dict[str, Any]:
        existing = self.store.get_service(service_id)
        if not existing:
            raise MonitorError("not_found", "监测服务不存在")
        clean = self._clean(payload, existing=existing, partial=True)
        # 依赖必须指向真实存在的其他服务
        for dep in clean["dependencies"]:
            if not self.store.get_service(dep):
                raise MonitorError("invalid_config", f"依赖服务不存在：{dep}", "dependencies")
        probe_keys = ("url", "method", "expected_status", "timeout_ms", "latency_threshold_ms",
                      "failure_threshold", "recovery_threshold", "interval_seconds")
        changed = [k for k in clean if clean.get(k) != existing.get(k)]
        updated = self.store.update_service(service_id, clean)
        if any(k in changed for k in probe_keys):
            updated = self.store.reset_service_runtime(service_id, "pending" if clean["enabled"] else "paused")
        if clean["enabled"] != existing["enabled"]:
            updated = self.store.reset_service_runtime(service_id, "pending" if clean["enabled"] else "paused")
        self.store.append_audit(
            actor=actor, role=role, event="service_updated",
            detail={"service_id": service_id, "name": clean["name"], "changed_fields": changed,
                    "url": clean["url"], "enabled": clean["enabled"]},
            environment="real",
        )
        return updated  # type: ignore

    def pause_service(self, service_id: str, actor: str = "operator", role: str = "sre") -> Dict[str, Any]:
        existing = self.store.get_service(service_id)
        if not existing:
            raise MonitorError("not_found", "监测服务不存在")
        if not existing["enabled"] and existing["status"] == "paused":
            return existing
        self.store.update_service(service_id, {"enabled": False})
        self.store.set_service_status(service_id, "paused")
        self.store.append_audit(
            actor=actor, role=role, event="service_paused",
            detail={"service_id": service_id, "name": existing["name"]}, environment="real",
        )
        return self.store.get_service(service_id)  # type: ignore

    def resume_service(self, service_id: str, actor: str = "operator", role: str = "sre") -> Dict[str, Any]:
        existing = self.store.get_service(service_id)
        if not existing:
            raise MonitorError("not_found", "监测服务不存在")
        if existing["enabled"]:
            return existing
        self.store.update_service(service_id, {"enabled": True})
        updated = self.store.reset_service_runtime(service_id, "pending")
        self.store.append_audit(
            actor=actor, role=role, event="service_resumed",
            detail={"service_id": service_id, "name": existing["name"]}, environment="real",
        )
        return updated  # type: ignore

    def delete_service(self, service_id: str, actor: str = "operator", role: str = "sre") -> Dict[str, Any]:
        existing = self.store.get_service(service_id)
        if not existing:
            raise MonitorError("not_found", "监测服务不存在")
        self.store.delete_service(service_id)
        self.store.append_audit(
            actor=actor, role=role, event="service_deleted",
            detail={"service_id": service_id, "name": existing["name"], "url": existing["url"]}, environment="real",
        )
        return {"ok": True, "deleted": service_id}

    # ---------- 探测 ----------

    async def test_connection(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """仅测试连通性，不保存、不写检测记录。配置/目标非法直接抛 MonitorError。"""
        cfg = self._clean(payload)
        result = await probe_once(cfg["url"], cfg["method"], cfg["timeout_ms"], cfg["expected_status"])
        return result

    async def run_check(
        self,
        service_id: str,
        *,
        force: bool = False,
        expected_previous: Optional[str] = None,
        claimed_at: Optional[str] = None,
        run_events: bool = True,
    ) -> Optional[Dict[str, Any]]:
        svc = self.store.get_service(service_id)
        if not svc:
            raise MonitorError("not_found", "监测服务不存在")
        if not svc["enabled"]:
            raise MonitorError("paused", "服务已暂停监测，请先恢复监测")
        claimed_at = claimed_at or _now_iso()
        if not self.store.claim_check_start(service_id, claimed_at, expected_previous or "", force=force):
            return None
        result = await probe_once(svc["url"], svc["method"], svc["timeout_ms"], svc["expected_status"])
        state = evaluate_check(svc, result, svc)
        sample = {
            "checked_at": result.get("checked_at") or claimed_at,
            "ok": bool(result.get("ok")),
            "slow": bool(state["slow"]),
            "latency_ms": result.get("latency_ms"),
            "http_status": result.get("http_status"),
            "failure_kind": result.get("failure_kind") or "",
            "error": result.get("error") or "",
            "consecutive_failures": state["consecutive_failures"],
            "consecutive_successes": state["consecutive_successes"],
        }
        updated = self.store.apply_check_result(service_id, state, sample)
        events = state["events"]
        if events and run_events and self.on_events and updated:
            self.on_events(updated, events, sample)
        return {"service": updated, "check": sample, "events": events, "previous_status": svc["status"]}
