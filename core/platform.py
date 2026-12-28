# -*- coding: utf-8 -*-
"""平台扩展存储（PlatformStore = AuditStore + 真实监测 / 系统设置 / 调度租约）。

所有真实监测表都以 environment='real' 语义隔离：演练集群数据只存在内存靶场与
sandbox 事件中，绝不会写入 monitor_services / check_samples。
"""
import json
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from .audit import AuditStore, _now_iso
from .lifecycle import OPEN_LIFECYCLES
from .settings import DEFAULTS, merged_settings, validate_section

SERVICE_COLUMNS = [
    "id", "name", "description", "env_label", "url", "method", "expected_status",
    "interval_seconds", "timeout_ms", "latency_threshold_ms", "failure_threshold",
    "recovery_threshold", "enabled", "dependencies_json", "status", "status_since",
    "consecutive_failures", "consecutive_successes", "consecutive_slow", "consecutive_fast",
    "last_checked_at", "last_latency_ms", "last_http_status", "last_failure_kind",
    "last_error", "created_at", "updated_at",
]

SERVICE_EDITABLE = {
    "name", "description", "env_label", "url", "method", "expected_status",
    "interval_seconds", "timeout_ms", "latency_threshold_ms", "failure_threshold",
    "recovery_threshold", "enabled", "dependencies",
}

RUNTIME_RESET_FIELDS = (
    "status", "status_since", "consecutive_failures", "consecutive_successes",
    "consecutive_slow", "consecutive_fast", "last_checked_at", "last_latency_ms",
    "last_http_status", "last_failure_kind", "last_error",
)


def _parse_iso(iso: str) -> Optional[datetime]:
    if not iso:
        return None
    try:
        return datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


class PlatformStore(AuditStore):
    def __init__(self, db_path: str = ":memory:") -> None:
        super().__init__(db_path)
        self._init_platform_schema()

    def _init_platform_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS monitor_services (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    env_label TEXT NOT NULL DEFAULT '生产',
                    url TEXT NOT NULL,
                    method TEXT NOT NULL DEFAULT 'GET',
                    expected_status INTEGER NOT NULL DEFAULT 200,
                    interval_seconds INTEGER NOT NULL DEFAULT 30,
                    timeout_ms INTEGER NOT NULL DEFAULT 5000,
                    latency_threshold_ms INTEGER NOT NULL DEFAULT 800,
                    failure_threshold INTEGER NOT NULL DEFAULT 3,
                    recovery_threshold INTEGER NOT NULL DEFAULT 2,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    dependencies_json TEXT NOT NULL DEFAULT '[]',
                    status TEXT NOT NULL DEFAULT 'pending',
                    status_since TEXT NOT NULL DEFAULT '',
                    consecutive_failures INTEGER NOT NULL DEFAULT 0,
                    consecutive_successes INTEGER NOT NULL DEFAULT 0,
                    consecutive_slow INTEGER NOT NULL DEFAULT 0,
                    consecutive_fast INTEGER NOT NULL DEFAULT 0,
                    last_checked_at TEXT NOT NULL DEFAULT '',
                    last_latency_ms INTEGER,
                    last_http_status INTEGER,
                    last_failure_kind TEXT NOT NULL DEFAULT '',
                    last_error TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS check_samples (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    service_id TEXT NOT NULL,
                    checked_at TEXT NOT NULL,
                    ok INTEGER NOT NULL,
                    slow INTEGER NOT NULL DEFAULT 0,
                    latency_ms INTEGER,
                    http_status INTEGER,
                    failure_kind TEXT NOT NULL DEFAULT '',
                    error TEXT NOT NULL DEFAULT '',
                    consecutive_failures INTEGER NOT NULL DEFAULT 0,
                    consecutive_successes INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_samples_service_time ON check_samples(service_id, checked_at);
                CREATE TABLE IF NOT EXISTS settings (
                    section TEXT NOT NULL,
                    key TEXT NOT NULL,
                    value_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (section, key)
                );
                CREATE TABLE IF NOT EXISTS scheduler_lease (
                    id INTEGER PRIMARY KEY,
                    owner TEXT NOT NULL,
                    expires_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS runtime_state (
                    key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )
            self._conn.commit()

    # ---------- 运行态小对象（如演练靶场快照，供重启恢复） ----------

    def get_runtime_state(self, key: str) -> Any:
        with self._lock:
            row = self._conn.execute("SELECT value_json FROM runtime_state WHERE key=?", (key,)).fetchone()
        if not row:
            return None
        try:
            return json.loads(row["value_json"])
        except Exception:
            return None

    def set_runtime_state(self, key: str, value: Any) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO runtime_state(key, value_json, updated_at) VALUES (?,?,?) "
                "ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, updated_at=excluded.updated_at",
                (key, json.dumps(value, ensure_ascii=False), _now_iso()),
            )
            self._conn.commit()

    # ---------- 系统设置 ----------

    def get_stored_settings(self) -> Dict[str, Dict[str, Any]]:
        out: Dict[str, Dict[str, Any]] = {}
        with self._lock:
            rows = self._conn.execute("SELECT section, key, value_json FROM settings").fetchall()
        for r in rows:
            try:
                val = json.loads(r["value_json"])
            except Exception:
                continue
            out.setdefault(r["section"], {})[r["key"]] = val
        return out

    def get_settings(self) -> Dict[str, Dict[str, Any]]:
        return merged_settings(self.get_stored_settings())

    def get_setting(self, section: str, key: str) -> Any:
        return self.get_settings().get(section, {}).get(key, DEFAULTS.get(section, {}).get(key))

    def set_settings_section(self, section: str, values: Dict[str, Any], *, allow_mcp: bool = False) -> Dict[str, Any]:
        clean = validate_section(section, values, allow_mcp=allow_mcp)
        now = _now_iso()
        with self._lock:
            for key, value in clean.items():
                self._conn.execute(
                    "INSERT INTO settings(section, key, value_json, updated_at) VALUES (?,?,?,?) "
                    "ON CONFLICT(section, key) DO UPDATE SET value_json=excluded.value_json, updated_at=excluded.updated_at",
                    (section, key, json.dumps(value, ensure_ascii=False), now),
                )
            self._conn.commit()
        return clean

    def replace_mcp_settings(self, mode: str, endpoint: str) -> Dict[str, Any]:
        clean = validate_section("mcp", {"mode": mode, "endpoint": endpoint}, allow_mcp=True)
        now = _now_iso()
        with self._lock:
            for key in ("mode", "endpoint"):
                self._conn.execute(
                    "INSERT INTO settings(section, key, value_json, updated_at) VALUES ('mcp', ?, ?, ?) "
                    "ON CONFLICT(section, key) DO UPDATE SET value_json=excluded.value_json, updated_at=excluded.updated_at",
                    (key, json.dumps(clean.get(key, ""), ensure_ascii=False), now),
                )
            self._conn.commit()
        return clean

    # ---------- 监测服务 ----------

    def _decode_service(self, row: sqlite3.Row) -> Dict[str, Any]:
        d = dict(row)
        try:
            d["dependencies"] = json.loads(d.pop("dependencies_json", None) or "[]")
        except Exception:
            d["dependencies"] = []
        d["enabled"] = bool(d.get("enabled"))
        return d

    def list_services(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM monitor_services ORDER BY created_at ASC, rowid ASC").fetchall()
        return [self._decode_service(r) for r in rows]

    def get_service(self, service_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM monitor_services WHERE id=?", (service_id,)).fetchone()
        return self._decode_service(row) if row else None

    def create_service(self, data: Dict[str, Any]) -> Dict[str, Any]:
        now = _now_iso()
        sid = data.get("id") or "svc-" + uuid.uuid4().hex[:8]
        enabled = 1 if data.get("enabled", True) else 0
        status = "pending" if enabled else "paused"
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO monitor_services (
                    id, name, description, env_label, url, method, expected_status,
                    interval_seconds, timeout_ms, latency_threshold_ms, failure_threshold,
                    recovery_threshold, enabled, dependencies_json, status, status_since,
                    created_at, updated_at
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    sid, data["name"], data.get("description") or "", data.get("env_label") or "生产",
                    data["url"], data.get("method") or "GET", int(data.get("expected_status") or 200),
                    int(data.get("interval_seconds") or 30), int(data.get("timeout_ms") or 5000),
                    int(data.get("latency_threshold_ms") or 800), int(data.get("failure_threshold") or 3),
                    int(data.get("recovery_threshold") or 2), enabled,
                    json.dumps(data.get("dependencies") or [], ensure_ascii=False),
                    status, now if enabled else "", now, now,
                ),
            )
            self._conn.commit()
        return self.get_service(sid)  # type: ignore

    def update_service(self, service_id: str, fields: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        sets: List[str] = []
        params: List[Any] = []
        for key, value in fields.items():
            if key not in SERVICE_EDITABLE:
                continue
            if key == "dependencies":
                sets.append("dependencies_json=?")
                params.append(json.dumps(list(value or []), ensure_ascii=False))
            elif key == "enabled":
                sets.append("enabled=?")
                params.append(1 if value else 0)
            else:
                sets.append(f"{key}=?")
                params.append(value)
        if not sets:
            return self.get_service(service_id)
        sets.append("updated_at=?")
        params.append(_now_iso())
        params.append(service_id)
        with self._lock:
            self._conn.execute(f"UPDATE monitor_services SET {', '.join(sets)} WHERE id=?", params)
            self._conn.commit()
        return self.get_service(service_id)

    def reset_service_runtime(self, service_id: str, status: str) -> Optional[Dict[str, Any]]:
        """重置健康判定运行时状态（用于编辑探测配置、恢复监测、重新建档）。"""
        now = _now_iso()
        with self._lock:
            self._conn.execute(
                """
                UPDATE monitor_services SET status=?, status_since=?, consecutive_failures=0,
                    consecutive_successes=0, consecutive_slow=0, consecutive_fast=0,
                    last_checked_at='', last_latency_ms=NULL, last_http_status=NULL,
                    last_failure_kind='', last_error='', updated_at=?
                WHERE id=?
                """,
                (status, "" if status == "pending" else now, now, service_id),
            )
            self._conn.commit()
        return self.get_service(service_id)

    def set_service_status(self, service_id: str, status: str, status_since: Optional[str] = None) -> Optional[Dict[str, Any]]:
        now = _now_iso()
        with self._lock:
            self._conn.execute(
                "UPDATE monitor_services SET status=?, status_since=?, updated_at=? WHERE id=?",
                (status, now if status_since is None else status_since, now, service_id),
            )
            self._conn.commit()
        return self.get_service(service_id)

    def delete_service(self, service_id: str) -> Optional[Dict[str, Any]]:
        svc = self.get_service(service_id)
        if not svc:
            return None
        with self._lock:
            self._conn.execute("DELETE FROM check_samples WHERE service_id=?", (service_id,))
            self._conn.execute("DELETE FROM monitor_services WHERE id=?", (service_id,))
            self._conn.commit()
        return svc

    def claim_check_start(self, service_id: str, claimed_at: str, expected_previous: str, force: bool = False) -> bool:
        """原子占位一次检测：更新 last_checked_at 作为调度游标，避免重复调度。"""
        with self._lock:
            if force:
                cur = self._conn.execute(
                    "UPDATE monitor_services SET last_checked_at=?, updated_at=? WHERE id=? AND enabled=1",
                    (claimed_at, claimed_at, service_id),
                )
            else:
                cur = self._conn.execute(
                    "UPDATE monitor_services SET last_checked_at=?, updated_at=? "
                    "WHERE id=? AND enabled=1 AND COALESCE(last_checked_at,'')=?",
                    (claimed_at, claimed_at, service_id, expected_previous or ""),
                )
            self._conn.commit()
            return cur.rowcount == 1

    def apply_check_result(self, service_id: str, state: Dict[str, Any], sample: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        now = _now_iso()
        with self._lock:
            cur = self.get_service(service_id)
            if not cur:
                return None
            prev_status = cur.get("status")
            status_since = cur.get("status_since") or ""
            if state["status"] != prev_status or not status_since:
                status_since = sample.get("checked_at") or now
            self._conn.execute(
                """
                UPDATE monitor_services SET status=?, status_since=?, consecutive_failures=?,
                    consecutive_successes=?, consecutive_slow=?, consecutive_fast=?,
                    last_latency_ms=?, last_http_status=?, last_failure_kind=?, last_error=?, updated_at=?
                WHERE id=?
                """,
                (
                    state["status"], status_since, int(state["consecutive_failures"]),
                    int(state["consecutive_successes"]), int(state["consecutive_slow"]),
                    int(state["consecutive_fast"]), sample.get("latency_ms"), sample.get("http_status"),
                    sample.get("failure_kind") or "", (sample.get("error") or "")[:200], now, service_id,
                ),
            )
            self._conn.execute(
                """
                INSERT INTO check_samples(service_id, checked_at, ok, slow, latency_ms, http_status, failure_kind, error, consecutive_failures, consecutive_successes)
                VALUES (?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    service_id, sample.get("checked_at") or now, 1 if sample.get("ok") else 0,
                    1 if sample.get("slow") else 0, sample.get("latency_ms"), sample.get("http_status"),
                    sample.get("failure_kind") or "", (sample.get("error") or "")[:200],
                    int(state["consecutive_failures"]), int(state["consecutive_successes"]),
                ),
            )
            self._conn.commit()
        return self.get_service(service_id)

    # ---------- 检测记录与统计（全部来自真实历史样本） ----------

    def recent_samples(self, service_id: str, limit: int = 50, before_id: Optional[int] = None) -> List[Dict[str, Any]]:
        with self._lock:
            if before_id:
                rows = self._conn.execute(
                    "SELECT * FROM check_samples WHERE service_id=? AND id<? ORDER BY id DESC LIMIT ?",
                    (service_id, before_id, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM check_samples WHERE service_id=? ORDER BY id DESC LIMIT ?",
                    (service_id, limit),
                ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["ok"] = bool(d["ok"])
            d["slow"] = bool(d["slow"])
            out.append(d)
        return out

    def samples_since(self, service_id: str, since_iso: str) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT checked_at, ok, slow, latency_ms, http_status, failure_kind FROM check_samples "
                "WHERE service_id=? AND checked_at>=? ORDER BY checked_at ASC, id ASC",
                (service_id, since_iso),
            ).fetchall()
        return [dict(r) for r in rows]

    def availability(self, service_id: str, since_iso: str) -> Dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS total, COALESCE(SUM(ok),0) AS ok_count, COALESCE(SUM(slow),0) AS slow_count "
                "FROM check_samples WHERE service_id=? AND checked_at>=?",
                (service_id, since_iso),
            ).fetchone()
        total = int(row["total"] or 0)
        ok = int(row["ok_count"] or 0)
        return {
            "total": total,
            "ok": ok,
            "slow": int(row["slow_count"] or 0),
            "availability_pct": round(ok / total * 100, 2) if total > 0 else None,
        }

    def latency_stats(self, service_id: str, since_iso: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT latency_ms FROM check_samples WHERE service_id=? AND checked_at>=? AND ok=1 AND latency_ms IS NOT NULL ORDER BY latency_ms ASC",
                (service_id, since_iso),
            ).fetchall()
        vals = [int(r["latency_ms"]) for r in rows]
        if not vals:
            return None
        n = len(vals)
        return {
            "samples": n,
            "min_ms": vals[0],
            "avg_ms": round(sum(vals) / n, 1),
            "p95_ms": vals[min(n - 1, int(round(0.95 * (n - 1))))],
            "max_ms": vals[-1],
        }

    def trend(self, service_id: str, limit: int = 32) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT checked_at, ok, slow, latency_ms, http_status, failure_kind FROM check_samples "
                "WHERE service_id=? ORDER BY id DESC LIMIT ?",
                (service_id, limit),
            ).fetchall()
        return [dict(r) for r in reversed(rows)]

    def count_samples(self, service_id: Optional[str] = None) -> int:
        with self._lock:
            if service_id:
                return int(self._conn.execute("SELECT COUNT(*) FROM check_samples WHERE service_id=?", (service_id,)).fetchone()[0])
            return int(self._conn.execute("SELECT COUNT(*) FROM check_samples").fetchone()[0])

    def prune_samples(self, retention_days: int, now: Optional[datetime] = None) -> int:
        now = now or datetime.now(timezone.utc)
        cutoff = (now - timedelta(days=int(retention_days))).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._lock:
            cur = self._conn.execute("DELETE FROM check_samples WHERE checked_at < ?", (cutoff,))
            self._conn.commit()
            return cur.rowcount

    # ---------- 调度租约（多进程部署时只允许一个进程调度） ----------

    def acquire_scheduler_lease(self, owner: str, ttl_seconds: float = 10.0, now: Optional[float] = None) -> bool:
        import time as _time

        now = now if now is not None else _time.time()
        expires = now + ttl_seconds
        with self._lock:
            self._conn.execute("INSERT OR IGNORE INTO scheduler_lease(id, owner, expires_at) VALUES (1, ?, 0)", (owner,))
            cur = self._conn.execute(
                "UPDATE scheduler_lease SET owner=?, expires_at=? WHERE id=1 AND (owner=? OR expires_at < ?)",
                (owner, expires, owner, now),
            )
            self._conn.commit()
            if cur.rowcount == 1:
                return True
            row = self._conn.execute("SELECT owner, expires_at FROM scheduler_lease WHERE id=1").fetchone()
            return bool(row and row["owner"] == owner and row["expires_at"] > now)

    def release_scheduler_lease(self, owner: str) -> None:
        with self._lock:
            self._conn.execute("UPDATE scheduler_lease SET expires_at=0 WHERE id=1 AND owner=?", (owner,))
            self._conn.commit()

    def scheduler_lease_info(self) -> Dict[str, Any]:
        with self._lock:
            row = self._conn.execute("SELECT owner, expires_at FROM scheduler_lease WHERE id=1").fetchone()
        return dict(row) if row else {}

    # ---------- 故障事件辅助查询 ----------

    def open_incidents(self, service_id: str, kind: Optional[str] = None, environment: str = "real") -> List[Dict[str, Any]]:
        items = self.list_incidents(limit=500, service_id=service_id, environment=environment)
        out = []
        for inc in items:
            if kind and inc.get("kind") != kind:
                continue
            if inc.get("lifecycle") in OPEN_LIFECYCLES and not inc.get("resolved_at"):
                out.append(inc)
        return out

    def last_incident_for_service(self, service_id: str, kind: Optional[str] = None, environment: str = "real") -> Optional[Dict[str, Any]]:
        items = self.list_incidents(limit=500, service_id=service_id, environment=environment)
        for inc in items:
            if kind and inc.get("kind") != kind:
                continue
            return inc
        return None
