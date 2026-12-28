# -*- coding: utf-8 -*-
"""SQLite WAL 持久化存储：故障单、版本绑定审批单、幂等回执与追加式审计日志。

审批单生命周期（状态机）：

    pending ──claim──► deciding ──执行成功──► executed
       │                   ├──人工拒绝──────► rejected
       │                   ├──RBAC 越权─────► rejected
       │                   ├──ETag 漂移─────► expired_version
       │                   ├──参数非法──────► failed
       │                   └──恢复异常──────► pending（释放抢占，可重试）
       ├──超过 TTL────────► expired_timeout
       ├──演练重置────────► failed（receipt.code = sandbox_reset）
       └──执行完成────────► executed（重复提交走幂等回执重放）

`deciding` 是极短命的过渡态，仅用于把「读取 pending → 恢复图执行」变成一次原子抢占，
避免人工误双击或并发请求导致同一次高危变更被执行两遍。

v2.0 起故障单增加 environment / kind / title / severity / service_id / lifecycle 等列，
统一承载真实监测事件与演练事件；旧数据默认归入 sandbox 并回填生命周期。
注意：SQLite WAL 只保证事务与并发读写，本表的审计日志是「追加式」（只 INSERT），
不是密码学防篡改；拥有数据库写权限的人仍可修改，详见架构文档。
"""
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock
from typing import Any, Dict, List, Optional

from .lifecycle import derive_lifecycle

# 审批单终态：进入终态后不再恢复图执行，只做回执重放。
TERMINAL_APPROVAL_STATUSES = {"executed", "rejected", "expired_version", "expired_timeout", "failed"}

# 故障单可更新列白名单（Python 字段名 → 列名）
_INCIDENT_FIELD_TO_COLUMN = {
    "status": "status",
    "lifecycle": "lifecycle",
    "root_service": "root_service",
    "diagnosis": "diagnosis",
    "proposed_action": "proposed_action",
    "proposed_args": "proposed_args_json",
    "timeline": "timeline_json",
    "result": "result_json",
    "evidence": "evidence_json",
    "title": "title",
    "severity": "severity",
    "kind": "kind",
    "service_id": "service_id",
    "alert_service": "alert_service",
    "alert_message": "alert_message",
    "environment": "environment",
    "owner": "owner",
    "resolved_at": "resolved_at",
    "closed_at": "closed_at",
    "ack_at": "ack_at",
    "previous_incident_id": "previous_incident_id",
    "notes": "notes_json",
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class AuditStore:
    def __init__(self, db_path: str = ":memory:") -> None:
        self._lock = RLock()
        self._db_path = db_path
        self.db_path = db_path
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        if db_path != ":memory:":
            self._conn.execute("PRAGMA journal_mode=WAL;")
        self._init_schema()
        self._migrate()

    # ---- 表结构与向后兼容迁移 ----

    def _migrate(self) -> None:
        """就地增量迁移历史库：只加列、不删表、不改写已有业务记录。"""
        with self._lock:
            approvals_cols = {r["name"] for r in self._conn.execute("PRAGMA table_info(approvals)")}
            if "expires_at" not in approvals_cols:
                self._conn.execute("ALTER TABLE approvals ADD COLUMN expires_at TEXT")
            if "environment" not in approvals_cols:
                self._conn.execute("ALTER TABLE approvals ADD COLUMN environment TEXT NOT NULL DEFAULT 'sandbox'")

            incident_cols = {r["name"] for r in self._conn.execute("PRAGMA table_info(incidents)")}
            incident_additions = {
                "evidence_json": "TEXT",
                "environment": "TEXT NOT NULL DEFAULT 'sandbox'",
                "kind": "TEXT NOT NULL DEFAULT 'fault'",
                "title": "TEXT NOT NULL DEFAULT ''",
                "severity": "TEXT NOT NULL DEFAULT ''",
                "service_id": "TEXT NOT NULL DEFAULT ''",
                "owner": "TEXT NOT NULL DEFAULT ''",
                "lifecycle": "TEXT NOT NULL DEFAULT ''",
                "resolved_at": "TEXT NOT NULL DEFAULT ''",
                "closed_at": "TEXT NOT NULL DEFAULT ''",
                "ack_at": "TEXT NOT NULL DEFAULT ''",
                "previous_incident_id": "TEXT NOT NULL DEFAULT ''",
                "notes_json": "TEXT NOT NULL DEFAULT '[]'",
            }
            for col, ddl in incident_additions.items():
                if col not in incident_cols:
                    self._conn.execute(f"ALTER TABLE incidents ADD COLUMN {col} {ddl}")

            audit_cols = {r["name"] for r in self._conn.execute("PRAGMA table_info(audit_logs)")}
            if "environment" not in audit_cols:
                self._conn.execute("ALTER TABLE audit_logs ADD COLUMN environment TEXT NOT NULL DEFAULT 'sandbox'")

            # 旧故障单生命周期回填（只填空值，不覆盖已有）
            rows = self._conn.execute(
                "SELECT id, status, environment FROM incidents WHERE lifecycle IS NULL OR lifecycle=''"
            ).fetchall()
            for r in rows:
                lc = derive_lifecycle(r["status"] or "", r["environment"] or "sandbox")
                self._conn.execute("UPDATE incidents SET lifecycle=? WHERE id=?", (lc, r["id"]))
            self._conn.commit()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    id TEXT PRIMARY KEY,
                    thread_id TEXT NOT NULL,
                    scenario_id TEXT,
                    alert_service TEXT NOT NULL,
                    alert_message TEXT NOT NULL,
                    actor_role TEXT NOT NULL,
                    status TEXT NOT NULL,
                    root_service TEXT,
                    diagnosis TEXT,
                    proposed_action TEXT,
                    proposed_args_json TEXT,
                    timeline_json TEXT,
                    result_json TEXT,
                    evidence_json TEXT,
                    environment TEXT NOT NULL DEFAULT 'sandbox',
                    kind TEXT NOT NULL DEFAULT 'fault',
                    title TEXT NOT NULL DEFAULT '',
                    severity TEXT NOT NULL DEFAULT '',
                    service_id TEXT NOT NULL DEFAULT '',
                    owner TEXT NOT NULL DEFAULT '',
                    lifecycle TEXT NOT NULL DEFAULT '',
                    resolved_at TEXT NOT NULL DEFAULT '',
                    closed_at TEXT NOT NULL DEFAULT '',
                    ack_at TEXT NOT NULL DEFAULT '',
                    previous_incident_id TEXT NOT NULL DEFAULT '',
                    notes_json TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS approvals (
                    id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    thread_id TEXT NOT NULL,
                    service TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    tool_args_json TEXT NOT NULL,
                    expected_version INTEGER NOT NULL,
                    idempotency_key TEXT NOT NULL UNIQUE,
                    status TEXT NOT NULL,
                    requested_by TEXT NOT NULL,
                    decided_by TEXT,
                    decision_note TEXT,
                    receipt_json TEXT,
                    expires_at TEXT,
                    environment TEXT NOT NULL DEFAULT 'sandbox',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS idempotency_receipts (
                    idempotency_key TEXT PRIMARY KEY,
                    tool_name TEXT NOT NULL,
                    service TEXT NOT NULL,
                    receipt_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT,
                    approval_id TEXT,
                    actor TEXT NOT NULL,
                    role TEXT NOT NULL,
                    event TEXT NOT NULL,
                    detail_json TEXT NOT NULL,
                    environment TEXT NOT NULL DEFAULT 'sandbox',
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at);
                CREATE INDEX IF NOT EXISTS idx_incident_created ON incidents(created_at);
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except Exception:
                pass

    # ---- 故障单 / 事件 ----

    def upsert_incident(self, data: Dict[str, Any]) -> None:
        now = _now_iso()
        env = data.get("environment") or "sandbox"
        lifecycle = data.get("lifecycle") or derive_lifecycle(str(data.get("status") or ""), env) or ""
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO incidents (
                    id, thread_id, scenario_id, alert_service, alert_message,
                    actor_role, status, root_service, diagnosis, proposed_action,
                    proposed_args_json, timeline_json, result_json, evidence_json,
                    environment, kind, title, severity, service_id, owner, lifecycle,
                    resolved_at, closed_at, ack_at, previous_incident_id, notes_json,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    status=excluded.status,
                    root_service=excluded.root_service,
                    diagnosis=excluded.diagnosis,
                    proposed_action=excluded.proposed_action,
                    proposed_args_json=excluded.proposed_args_json,
                    timeline_json=excluded.timeline_json,
                    result_json=excluded.result_json,
                    evidence_json=excluded.evidence_json,
                    lifecycle=COALESCE(NULLIF(excluded.lifecycle,''), incidents.lifecycle),
                    environment=COALESCE(NULLIF(excluded.environment,''), incidents.environment),
                    title=COALESCE(NULLIF(excluded.title,''), incidents.title),
                    severity=COALESCE(NULLIF(excluded.severity,''), incidents.severity),
                    kind=COALESCE(NULLIF(excluded.kind,''), incidents.kind),
                    service_id=COALESCE(NULLIF(excluded.service_id,''), incidents.service_id),
                    owner=COALESCE(NULLIF(excluded.owner,''), incidents.owner),
                    resolved_at=COALESCE(NULLIF(excluded.resolved_at,''), incidents.resolved_at),
                    closed_at=COALESCE(NULLIF(excluded.closed_at,''), incidents.closed_at),
                    ack_at=COALESCE(NULLIF(excluded.ack_at,''), incidents.ack_at),
                    previous_incident_id=COALESCE(NULLIF(excluded.previous_incident_id,''), incidents.previous_incident_id),
                    updated_at=excluded.updated_at
                """,
                (
                    data["id"],
                    data["thread_id"],
                    data.get("scenario_id") or "",
                    data["alert_service"],
                    data["alert_message"],
                    data["actor_role"],
                    data["status"],
                    data.get("root_service") or "",
                    data.get("diagnosis") or "",
                    data.get("proposed_action") or "none",
                    json.dumps(data.get("proposed_args") or {}, ensure_ascii=False),
                    json.dumps(data.get("timeline") or [], ensure_ascii=False),
                    json.dumps(data.get("result") or {}, ensure_ascii=False),
                    json.dumps(data.get("evidence") or {}, ensure_ascii=False),
                    env,
                    data.get("kind") or ("fault" if env == "sandbox" else "unavailable"),
                    data.get("title") or "",
                    data.get("severity") or "",
                    data.get("service_id") or "",
                    data.get("owner") or "",
                    lifecycle,
                    data.get("resolved_at") or "",
                    data.get("closed_at") or "",
                    data.get("ack_at") or "",
                    data.get("previous_incident_id") or "",
                    json.dumps(data.get("notes") or [], ensure_ascii=False),
                    data.get("created_at") or now,
                    now,
                ),
            )
            self._conn.commit()

    def update_incident(self, incident_id: str, **fields: Any) -> Optional[Dict[str, Any]]:
        """按白名单局部更新故障单字段，返回更新后的完整故障单。"""
        sets: List[str] = []
        params: List[Any] = []
        json_fields = {
            "proposed_args": "proposed_args_json",
            "timeline": "timeline_json",
            "result": "result_json",
            "evidence": "evidence_json",
        }
        for key, value in fields.items():
            column = _INCIDENT_FIELD_TO_COLUMN.get(key)
            if not column:
                continue
            if key in json_fields:
                sets.append(f"{json_fields[key]}=?")
                params.append(json.dumps(value or ({} if key in ("proposed_args", "result", "evidence") else []), ensure_ascii=False))
            elif key == "notes":
                sets.append("notes_json=?")
                params.append(json.dumps(value or [], ensure_ascii=False))
            else:
                sets.append(f"{column}=?")
                params.append(value)
        if not sets:
            return self.get_incident(incident_id)
        sets.append("updated_at=?")
        params.append(_now_iso())
        params.append(incident_id)
        with self._lock:
            self._conn.execute(f"UPDATE incidents SET {', '.join(sets)} WHERE id=?", params)
            self._conn.commit()
            return self.get_incident(incident_id)

    def get_incident(self, incident_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            return self._decode_incident(row) if row else None

    def list_incidents(
        self,
        limit: int = 20,
        environment: Optional[str] = None,
        status: Optional[str] = None,
        lifecycle: Optional[str] = None,
        service_id: Optional[str] = None,
        kind: Optional[str] = None,
        since: Optional[str] = None,
        until: Optional[str] = None,
        offset: int = 0,
    ) -> List[Dict[str, Any]]:
        where: List[str] = []
        params: List[Any] = []
        if environment:
            where.append("environment=?")
            params.append(environment)
        if status:
            where.append("status=?")
            params.append(status)
        if lifecycle:
            where.append("lifecycle=?")
            params.append(lifecycle)
        if service_id:
            where.append("service_id=?")
            params.append(service_id)
        if kind:
            where.append("kind=?")
            params.append(kind)
        if since:
            where.append("created_at>=?")
            params.append(since)
        if until:
            where.append("created_at<=?")
            params.append(until)
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM incidents{clause} ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?",
                (*params, int(limit), int(offset)),
            ).fetchall()
            return [self._decode_incident(r) for r in rows]

    def count_incidents(self, **filters: Any) -> int:
        rows = self.list_incidents(limit=100000, **filters)
        return len(rows)

    def _decode_incident(self, row: sqlite3.Row) -> Dict[str, Any]:
        d = dict(row)
        d["proposed_args"] = json.loads(d.pop("proposed_args_json") or "{}")
        d["timeline"] = json.loads(d.pop("timeline_json") or "[]")
        d["result"] = json.loads(d.pop("result_json") or "{}")
        d["evidence"] = json.loads(d.pop("evidence_json") or "{}")
        d["notes"] = json.loads(d.pop("notes_json", None) or "[]")
        d["environment"] = d.get("environment") or "sandbox"
        if not d.get("lifecycle"):
            d["lifecycle"] = derive_lifecycle(str(d.get("status") or ""), d["environment"])
        return d

    # ---- 审批单 ----

    def create_approval(self, item: Dict[str, Any]) -> Dict[str, Any]:
        now = _now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO approvals (
                    id, incident_id, thread_id, service, tool_name, tool_args_json,
                    expected_version, idempotency_key, status, requested_by,
                    decided_by, decision_note, receipt_json, expires_at, environment, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    item["id"],
                    item["incident_id"],
                    item["thread_id"],
                    item["service"],
                    item["tool_name"],
                    json.dumps(item["tool_args"], ensure_ascii=False),
                    int(item["expected_version"]),
                    item["idempotency_key"],
                    item.get("status", "pending"),
                    item.get("requested_by", "ops-copilot"),
                    None,
                    "",
                    "{}",
                    item.get("expires_at") or "",
                    item.get("environment") or "sandbox",
                    now,
                    now,
                ),
            )
            self._conn.commit()
            return self.get_approval(item["id"])  # type: ignore

    def claim_approval(self, approval_id: str) -> bool:
        """原子抢占 pending 审批单：并发请求/人工误双击时只有一方能抢到。"""
        with self._lock:
            cur = self._conn.execute(
                "UPDATE approvals SET status='deciding', updated_at=? WHERE id=? AND status='pending'",
                (_now_iso(), approval_id),
            )
            self._conn.commit()
            return cur.rowcount == 1

    def release_approval_claim(self, approval_id: str, note: str = "") -> Optional[Dict[str, Any]]:
        """释放抢占（恢复异常时回退到 pending，允许人工重新决策，绝不静默吞错）。"""
        now = _now_iso()
        with self._lock:
            self._conn.execute(
                "UPDATE approvals SET status='pending', decision_note=?, updated_at=? WHERE id=? AND status='deciding'",
                (note, now, approval_id),
            )
            self._conn.commit()
            return self.get_approval(approval_id)

    def expire_due_approvals(self, now: Optional[str] = None, environment: Optional[str] = None) -> List[Dict[str, Any]]:
        """把所有已超过 TTL 的 pending 审批单批量置为 expired_timeout，返回过期清单。"""
        now = now or _now_iso()
        with self._lock:
            sql = "SELECT * FROM approvals WHERE status='pending' AND expires_at != '' AND expires_at <= ?"
            params: List[Any] = [now]
            if environment:
                sql += " AND environment=?"
                params.append(environment)
            rows = self._conn.execute(sql, params).fetchall()
            expired = [self._decode_approval(r) for r in rows]
            if expired:
                self._conn.executemany(
                    "UPDATE approvals SET status='expired_timeout', decision_note=?, updated_at=? WHERE id=? AND status='pending'",
                    [("审批单超过有效期自动失效，未执行任何变更", now, a["id"]) for a in expired],
                )
                self._conn.commit()
            return expired

    def update_approval(
        self,
        approval_id: str,
        status: str,
        decided_by: Optional[str] = None,
        decision_note: str = "",
        receipt: Optional[Dict[str, Any]] = None,
        tool_args: Optional[Dict[str, Any]] = None,
    ) -> Optional[Dict[str, Any]]:
        now = _now_iso()
        with self._lock:
            cur = self.get_approval(approval_id)
            if not cur:
                return None
            new_args = tool_args if tool_args is not None else cur["tool_args"]
            new_receipt = receipt if receipt is not None else cur["receipt"]
            self._conn.execute(
                """
                UPDATE approvals
                SET status=?, decided_by=?, decision_note=?, receipt_json=?, tool_args_json=?, updated_at=?
                WHERE id=?
                """,
                (
                    status,
                    decided_by or cur.get("decided_by"),
                    decision_note,
                    json.dumps(new_receipt, ensure_ascii=False),
                    json.dumps(new_args, ensure_ascii=False),
                    now,
                    approval_id,
                ),
            )
            self._conn.commit()
            return self.get_approval(approval_id)

    def get_approval(self, approval_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
            return self._decode_approval(row) if row else None

    def get_approval_by_incident(self, incident_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM approvals WHERE incident_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 1",
                (incident_id,),
            ).fetchone()
            return self._decode_approval(row) if row else None

    def list_approvals(self, limit: int = 30, status: str = "", environment: Optional[str] = None) -> List[Dict[str, Any]]:
        where: List[str] = []
        params: List[Any] = []
        if status:
            where.append("status=?")
            params.append(status)
        if environment:
            where.append("environment=?")
            params.append(environment)
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM approvals{clause} ORDER BY created_at DESC, rowid DESC LIMIT ?",
                (*params, limit),
            ).fetchall()
            return [self._decode_approval(r) for r in rows]

    def _decode_approval(self, row: sqlite3.Row) -> Dict[str, Any]:
        d = dict(row)
        d["tool_args"] = json.loads(d.pop("tool_args_json") or "{}")
        d["receipt"] = json.loads(d.pop("receipt_json") or "{}")
        d["environment"] = d.get("environment") or "sandbox"
        return d

    # ---- 幂等回执 ----

    def get_idempotent_receipt(self, key: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT receipt_json FROM idempotency_receipts WHERE idempotency_key = ?", (key,)
            ).fetchone()
            return json.loads(row["receipt_json"]) if row else None

    def save_idempotent_receipt(self, key: str, tool_name: str, service: str, receipt: Dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR IGNORE INTO idempotency_receipts (idempotency_key, tool_name, service, receipt_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (key, tool_name, service, json.dumps(receipt, ensure_ascii=False), _now_iso()),
            )
            self._conn.commit()

    # ---- 审计日志（追加式） ----

    def append_audit(
        self,
        actor: str,
        role: str,
        event: str,
        detail: Dict[str, Any],
        incident_id: str = "",
        approval_id: str = "",
        environment: str = "sandbox",
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO audit_logs (incident_id, approval_id, actor, role, event, detail_json, environment, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    incident_id,
                    approval_id,
                    actor,
                    role,
                    event,
                    json.dumps(detail or {}, ensure_ascii=False),
                    environment or "sandbox",
                    _now_iso(),
                ),
            )
            self._conn.commit()

    def list_audit_logs(
        self,
        limit: int = 50,
        environment: Optional[str] = None,
        since: Optional[str] = None,
        until: Optional[str] = None,
        event: Optional[str] = None,
        contains: Optional[str] = None,
        incident_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        where: List[str] = []
        params: List[Any] = []
        if environment:
            where.append("environment=?")
            params.append(environment)
        if since:
            where.append("created_at>=?")
            params.append(since)
        if until:
            where.append("created_at<=?")
            params.append(until)
        if event:
            where.append("event=?")
            params.append(event)
        if contains:
            where.append("(detail_json LIKE ? OR actor LIKE ? OR event LIKE ?)")
            like = f"%{contains}%"
            params.extend([like, like, like])
        if incident_id:
            where.append("incident_id=?")
            params.append(incident_id)
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM audit_logs{clause} ORDER BY id DESC LIMIT ?", (*params, int(limit))
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["detail"] = json.loads(d.pop("detail_json") or "{}")
            out.append(d)
        return out
