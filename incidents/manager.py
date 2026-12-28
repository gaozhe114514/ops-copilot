# -*- coding: utf-8 -*-
"""故障事件管理：真实监测事件自动创建/去重/恢复确认，人工确认、补充说明与归档。"""
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from core.lifecycle import OPEN_LIFECYCLES
from core.platform import PlatformStore
from monitoring.evaluator import failure_label
from monitoring.telemetry import build_telemetry, sample_view

ACTOR_MONITOR = "监测系统"


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class IncidentError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class IncidentManager:
    def __init__(self, store: PlatformStore, runtime: Any, notifier: Any = None) -> None:
        self.store = store
        self.runtime = runtime
        self.notifier = notifier

    # ---------- 真实监测事件流 ----------

    def handle_monitor_events(self, service: Dict[str, Any], events: List[str], sample: Dict[str, Any]) -> None:
        for ev in events:
            if ev == "down":
                self._open_real_incident(service, "unavailable", sample)
            elif ev == "slow":
                self._open_real_incident(service, "slow", sample)
            elif ev == "recovering_started":
                self._set_lifecycle(service, "observing", "incident_recovering", note="检测已首次成功，进入恢复确认期")
            elif ev == "recovery_failed":
                self._set_lifecycle(service, "awaiting_human", "incident_recovery_failed", note="恢复确认期内再次检测失败，回到待人工处理")
            elif ev == "recovered":
                self._resolve_real(service, kinds=("unavailable",), rule="连续检测成功达到恢复确认次数")
            elif ev == "slow_recovered":
                self._resolve_real(service, kinds=("slow",), rule="响应时间连续回落至阈值以内，恢复确认完成")

    def _open_real_incident(self, service: Dict[str, Any], kind: str, sample: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        # 去重：同一服务同一类异常已有未恢复事件 → 不再新建
        existing = self.store.open_incidents(service["id"], kind=kind, environment="real")
        if existing:
            return existing[0]
        if kind == "slow" and self.store.open_incidents(service["id"], kind="unavailable", environment="real"):
            return None
        if kind == "unavailable":
            # 服务从缓慢恶化为不可用：缓慢事件由不可用事件接管并归档
            for slow_inc in self.store.open_incidents(service["id"], kind="slow", environment="real"):
                now = _now_iso()
                self.store.update_incident(
                    slow_inc["id"], lifecycle="closed", closed_at=now, status="closed",
                    owner=ACTOR_MONITOR,
                )
                self._audit(
                    "incident_closed", {"incident_id": slow_inc["id"], "reason": "服务已转为持续不可用，由不可用事件接管"},
                    incident_id=slow_inc["id"], environment="real", actor=ACTOR_MONITOR, role="system",
                )

        prev = self.store.last_incident_for_service(service["id"], environment="real")
        now = _now_iso()
        inc_id = "inc-" + uuid.uuid4().hex[:8]
        telemetry = build_telemetry(self.store, service, kind, sample)
        if kind == "unavailable":
            title = f"{service['name']}连续检测失败（{failure_label(sample.get('failure_kind'))}）"
            severity = "P1"
        else:
            title = f"{service['name']}响应缓慢"
            severity = "P2"
        record = {
            "id": inc_id,
            "thread_id": f"thr-real-{uuid.uuid4().hex[:10]}",
            "scenario_id": "",
            "alert_service": service["name"],
            "alert_message": telemetry["diagnosis"],
            "actor_role": "intern",
            "actor_name": ACTOR_MONITOR,
            "status": "diagnosing",
            "root_service": service["name"],
            "diagnosis": "",
            "proposed_action": "none",
            "proposed_args": {},
            "timeline": [
                {"node": "monitor", "summary": f"{ACTOR_MONITOR}确认异常：{telemetry['observations']['summary']}", "ms": 0,
                 "at": now}
            ],
            "result": {},
            "evidence": {"environment": "real", "real": telemetry},
            "environment": "real",
            "kind": kind,
            "title": title,
            "severity": severity,
            "service_id": service["id"],
            "owner": "",
            "lifecycle": "diagnosing",
            "previous_incident_id": prev["id"] if prev else "",
            "notes": [],
            "created_at": now,
        }
        self.store.upsert_incident(record)
        self._audit(
            "check_anomaly_confirmed",
            {
                "service_id": service["id"], "service_name": service["name"], "kind": kind,
                "consecutive_failures": service.get("consecutive_failures"),
                "consecutive_slow": service.get("consecutive_slow"),
                "failure_kind": sample.get("failure_kind") or "", "latency_ms": sample.get("latency_ms"),
                "http_status": sample.get("http_status"),
            },
            incident_id=inc_id, environment="real", actor=ACTOR_MONITOR, role="system",
        )
        self._audit(
            "real_incident_created",
            {"incident_id": inc_id, "title": title, "service_id": service["id"], "severity": severity, "kind": kind},
            incident_id=inc_id, environment="real", actor=ACTOR_MONITOR, role="system",
        )
        self._audit(
            "diagnosis_started",
            {"incident_id": inc_id, "service_name": service["name"], "mode": "readonly_real_evidence"},
            incident_id=inc_id, environment="real", actor=ACTOR_MONITOR, role="system",
        )
        try:
            self.runtime.run_real_diagnosis(inc_id, telemetry)
            finished = self.store.get_incident(inc_id)
            self._audit(
                "diagnosis_completed",
                {"incident_id": inc_id, "suggestion": (finished or {}).get("diagnosis", "")[:200], "readonly": True},
                incident_id=inc_id, environment="real", actor=ACTOR_MONITOR, role="system",
            )
        except Exception as e:  # 诊断失败要显式落库，而不是让事件卡在排查中
            self.store.update_incident(
                inc_id, status="diagnosis_failed", lifecycle="failed",
                diagnosis="只读诊断执行失败，未能生成结论；请查看服务检测记录并人工排查。",
                result={"ok": False, "code": "diagnosis_failed", "message": f"{type(e).__name__}: {str(e)[:160]}"},
            )
            self._audit(
                "real_diagnosis_failed",
                {"incident_id": inc_id, "error": f"{type(e).__name__}: {str(e)[:160]}"},
                incident_id=inc_id, environment="real", actor=ACTOR_MONITOR, role="system",
            )
        inc = self.store.get_incident(inc_id)
        if self.notifier is not None and inc:
            self.notifier.send(
                title=f"新故障事件：{title}",
                lines=[
                    f"服务：{service['name']}（{service.get('env_label') or '未标注环境'}）",
                    f"诊断：{(inc.get('diagnosis') or '')[:160]}",
                    "处置：真实监测环境仅提供只读建议，请人工排查。",
                ],
                event="real_incident_created", environment="real",
            )
        return inc

    def _resolve_real(self, service: Dict[str, Any], kinds: tuple, rule: str) -> None:
        now = _now_iso()
        for inc in self.store.open_incidents(service["id"], environment="real"):
            if inc.get("kind") not in kinds:
                continue
            self.store.update_incident(
                inc["id"], lifecycle="recovered", resolved_at=now, status="recovered", owner=inc.get("owner") or "",
            )
            self.store.append_audit(
                actor=ACTOR_MONITOR, role="system", event="incident_recovered",
                detail={"incident_id": inc["id"], "service_name": service["name"], "rule": rule, "recovered_at": now},
                incident_id=inc["id"], environment="real",
            )
            if self.notifier is not None:
                self.notifier.send(
                    title=f"服务已恢复：{service['name']}",
                    lines=[f"事件：{inc.get('title') or inc['id']}", f"恢复依据：{rule}", "事件已自动更新为「已恢复」，可确认后归档。"],
                    event="real_incident_recovered", environment="real",
                )

    def _set_lifecycle(self, service: Dict[str, Any], lifecycle: str, event: str, note: str = "") -> None:
        for inc in self.store.open_incidents(service["id"], environment="real"):
            if inc.get("lifecycle") == lifecycle:
                continue
            self.store.update_incident(inc["id"], lifecycle=lifecycle)
            self._audit(
                event, {"incident_id": inc["id"], "service_name": service["name"], "note": note, "lifecycle": lifecycle},
                incident_id=inc["id"], environment="real", actor=ACTOR_MONITOR, role="system",
            )

    # ---------- 人工处理 ----------

    def _get(self, incident_id: str) -> Dict[str, Any]:
        inc = self.store.get_incident(incident_id)
        if not inc:
            raise KeyError(f"故障事件不存在: {incident_id}")
        return inc

    def _audit(self, event: str, detail: Dict[str, Any], *, incident_id: str = "", environment: str = "real", actor: str = "operator", role: str = "sre") -> None:
        self.store.append_audit(actor=actor, role=role, event=event, detail=detail, incident_id=incident_id, environment=environment)

    def acknowledge(self, incident_id: str, *, actor_name: str, actor_role: str = "sre", note: str = "") -> Dict[str, Any]:
        inc = self._get(incident_id)
        if inc.get("lifecycle") == "closed":
            raise IncidentError("incident_closed", "事件已归档，不能再确认")
        now = _now_iso()
        notes = list(inc.get("notes") or [])
        if note.strip():
            notes.append({"at": now, "actor": actor_name, "role": actor_role, "kind": "ack", "note": note.strip()[:500]})
        updated = self.store.update_incident(
            incident_id, ack_at=now, owner=actor_name, notes=notes, lifecycle=inc.get("lifecycle") or "awaiting_human",
        )
        self._audit(
            "incident_acknowledged",
            {"incident_id": incident_id, "owner": actor_name, "note": note.strip()[:200]},
            incident_id=incident_id, environment=inc.get("environment", "real"), actor=actor_name, role=actor_role,
        )
        return updated  # type: ignore

    def add_note(self, incident_id: str, *, actor_name: str, actor_role: str = "sre", note: str) -> Dict[str, Any]:
        inc = self._get(incident_id)
        text = (note or "").strip()
        if not text:
            raise IncidentError("empty_note", "补充说明不能为空")
        if len(text) > 1000:
            raise IncidentError("note_too_long", "补充说明不超过 1000 个字符")
        now = _now_iso()
        notes = list(inc.get("notes") or [])
        notes.append({"at": now, "actor": actor_name, "role": actor_role, "kind": "note", "note": text})
        updated = self.store.update_incident(incident_id, notes=notes)
        self._audit(
            "incident_note_added", {"incident_id": incident_id, "note": text[:300]},
            incident_id=incident_id, environment=inc.get("environment", "real"), actor=actor_name, role=actor_role,
        )
        return updated  # type: ignore

    def close(self, incident_id: str, *, actor_name: str, actor_role: str = "sre", note: str = "") -> Dict[str, Any]:
        inc = self._get(incident_id)
        if inc.get("lifecycle") == "closed":
            return inc
        if inc.get("environment") == "sandbox":
            apr = self.store.get_approval_by_incident(incident_id)
            if apr and apr.get("status") in ("pending", "deciding"):
                raise IncidentError("approval_pending", "该演练事件仍有关联的待审批变更，请先批准或拒绝后再归档")
        now = _now_iso()
        notes = list(inc.get("notes") or [])
        if (note or "").strip():
            notes.append({"at": now, "actor": actor_name, "role": actor_role, "kind": "close", "note": note.strip()[:500]})
        updated = self.store.update_incident(
            incident_id, lifecycle="closed", closed_at=now, status="closed", owner=actor_name, notes=notes,
        )
        self._audit(
            "incident_closed",
            {"incident_id": incident_id, "note": (note or "").strip()[:200], "closed_by": actor_name},
            incident_id=incident_id, environment=inc.get("environment", "real"), actor=actor_name, role=actor_role,
        )
        return updated  # type: ignore
