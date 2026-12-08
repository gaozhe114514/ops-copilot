# -*- coding: utf-8 -*-
"""基于 SQLite WAL 的 LangGraph 持久化 Checkpointer（零额外依赖，支持跨进程重启恢复 interrupt 审批）。"""
import sqlite3
from pathlib import Path
from threading import RLock
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

from langgraph.checkpoint.base import (
    BaseCheckpointSaver,
    ChannelVersions,
    Checkpoint,
    CheckpointMetadata,
    CheckpointTuple,
    WRITES_IDX_MAP,
    get_checkpoint_id,
    get_checkpoint_metadata,
)


class SQLiteCheckpointer(BaseCheckpointSaver):
    """持久化 LangGraph 状态图检查点到 SQLite WAL，替代进程内 MemorySaver。"""

    def __init__(self, db_path: str) -> None:
        super().__init__()
        self.db_path = db_path
        self._lock = RLock()
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=NORMAL;")
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock, self._conn:
            self._conn.executescript("""
                CREATE TABLE IF NOT EXISTS lg_checkpoints (
                    thread_id TEXT NOT NULL,
                    checkpoint_ns TEXT NOT NULL DEFAULT '',
                    checkpoint_id TEXT NOT NULL,
                    parent_checkpoint_id TEXT,
                    type TEXT NOT NULL,
                    checkpoint BLOB NOT NULL,
                    metadata_type TEXT NOT NULL,
                    metadata BLOB NOT NULL,
                    PRIMARY KEY (thread_id, checkpoint_ns, checkpoint_id)
                );

                CREATE TABLE IF NOT EXISTS lg_blobs (
                    thread_id TEXT NOT NULL,
                    checkpoint_ns TEXT NOT NULL DEFAULT '',
                    channel TEXT NOT NULL,
                    version TEXT NOT NULL,
                    type TEXT NOT NULL,
                    blob BLOB NOT NULL,
                    PRIMARY KEY (thread_id, checkpoint_ns, channel, version)
                );

                CREATE TABLE IF NOT EXISTS lg_writes (
                    thread_id TEXT NOT NULL,
                    checkpoint_ns TEXT NOT NULL DEFAULT '',
                    checkpoint_id TEXT NOT NULL,
                    task_id TEXT NOT NULL,
                    idx INTEGER NOT NULL,
                    channel TEXT NOT NULL,
                    type TEXT NOT NULL,
                    value BLOB NOT NULL,
                    task_path TEXT NOT NULL DEFAULT '',
                    PRIMARY KEY (thread_id, checkpoint_ns, checkpoint_id, task_id, idx)
                );
            """)

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except Exception:
                pass

    def _load_blobs(
        self, thread_id: str, checkpoint_ns: str, versions: ChannelVersions
    ) -> Dict[str, Any]:
        if not versions:
            return {}
        channel_values: Dict[str, Any] = {}
        with self._lock:
            for k, v in versions.items():
                row = self._conn.execute(
                    "SELECT type, blob FROM lg_blobs WHERE thread_id=? AND checkpoint_ns=? AND channel=? AND version=?",
                    (thread_id, checkpoint_ns, k, str(v)),
                ).fetchone()
                if row and row[0] != "empty":
                    channel_values[k] = self.serde.loads_typed((row[0], row[1]))
        return channel_values

    def _load_writes(
        self, thread_id: str, checkpoint_ns: str, checkpoint_id: str
    ) -> List[Tuple[str, str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT task_id, channel, type, value FROM lg_writes "
                "WHERE thread_id=? AND checkpoint_ns=? AND checkpoint_id=? ORDER BY task_id, idx",
                (thread_id, checkpoint_ns, checkpoint_id),
            ).fetchall()
        return [(r[0], r[1], self.serde.loads_typed((r[2], r[3]))) for r in rows]

    def get_tuple(self, config: Dict[str, Any]) -> Optional[CheckpointTuple]:
        thread_id: str = config["configurable"]["thread_id"]
        checkpoint_ns: str = config["configurable"].get("checkpoint_ns", "")
        checkpoint_id = get_checkpoint_id(config)
        with self._lock:
            if checkpoint_id:
                row = self._conn.execute(
                    "SELECT checkpoint_id, parent_checkpoint_id, type, checkpoint, metadata_type, metadata "
                    "FROM lg_checkpoints WHERE thread_id=? AND checkpoint_ns=? AND checkpoint_id=?",
                    (thread_id, checkpoint_ns, checkpoint_id),
                ).fetchone()
            else:
                row = self._conn.execute(
                    "SELECT checkpoint_id, parent_checkpoint_id, type, checkpoint, metadata_type, metadata "
                    "FROM lg_checkpoints WHERE thread_id=? AND checkpoint_ns=? "
                    "ORDER BY checkpoint_id DESC LIMIT 1",
                    (thread_id, checkpoint_ns),
                ).fetchone()
        if not row:
            return None

        cid, parent_cid, c_type, c_blob, m_type, m_blob = row
        checkpoint_: Checkpoint = self.serde.loads_typed((c_type, c_blob))
        metadata_: CheckpointMetadata = self.serde.loads_typed((m_type, m_blob))
        return CheckpointTuple(
            config={
                "configurable": {
                    "thread_id": thread_id,
                    "checkpoint_ns": checkpoint_ns,
                    "checkpoint_id": cid,
                }
            },
            checkpoint={
                **checkpoint_,
                "channel_values": self._load_blobs(
                    thread_id, checkpoint_ns, checkpoint_.get("channel_versions") or {}
                ),
            },
            metadata=metadata_,
            pending_writes=self._load_writes(thread_id, checkpoint_ns, cid),
            parent_config=(
                {
                    "configurable": {
                        "thread_id": thread_id,
                        "checkpoint_ns": checkpoint_ns,
                        "checkpoint_id": parent_cid,
                    }
                }
                if parent_cid
                else None
            ),
        )

    def list(
        self,
        config: Optional[Dict[str, Any]],
        *,
        filter: Optional[Dict[str, Any]] = None,
        before: Optional[Dict[str, Any]] = None,
        limit: Optional[int] = None,
    ) -> Iterator[CheckpointTuple]:
        thread_id = (config or {}).get("configurable", {}).get("thread_id")
        checkpoint_ns = (config or {}).get("configurable", {}).get("checkpoint_ns", "")
        before_cid = get_checkpoint_id(before) if before else None

        sql = (
            "SELECT thread_id, checkpoint_ns, checkpoint_id, parent_checkpoint_id, "
            "type, checkpoint, metadata_type, metadata FROM lg_checkpoints WHERE 1=1"
        )
        params: List[Any] = []
        if thread_id is not None:
            sql += " AND thread_id=?"
            params.append(thread_id)
        if config is not None:
            sql += " AND checkpoint_ns=?"
            params.append(checkpoint_ns)
        if before_cid:
            sql += " AND checkpoint_id < ?"
            params.append(before_cid)
        sql += " ORDER BY checkpoint_id DESC"
        if limit is not None:
            sql += " LIMIT ?"
            params.append(int(limit))

        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()

        for tid, ns, cid, parent_cid, c_type, c_blob, m_type, m_blob in rows:
            metadata_: CheckpointMetadata = self.serde.loads_typed((m_type, m_blob))
            if filter and not all(metadata_.get(k) == v for k, v in filter.items()):
                continue
            checkpoint_: Checkpoint = self.serde.loads_typed((c_type, c_blob))
            yield CheckpointTuple(
                config={
                    "configurable": {
                        "thread_id": tid,
                        "checkpoint_ns": ns,
                        "checkpoint_id": cid,
                    }
                },
                checkpoint={
                    **checkpoint_,
                    "channel_values": self._load_blobs(
                        tid, ns, checkpoint_.get("channel_versions") or {}
                    ),
                },
                metadata=metadata_,
                pending_writes=self._load_writes(tid, ns, cid),
                parent_config=(
                    {
                        "configurable": {
                            "thread_id": tid,
                            "checkpoint_ns": ns,
                            "checkpoint_id": parent_cid,
                        }
                    }
                    if parent_cid
                    else None
                ),
            )

    def put(
        self,
        config: Dict[str, Any],
        checkpoint: Checkpoint,
        metadata: CheckpointMetadata,
        new_versions: ChannelVersions,
    ) -> Dict[str, Any]:
        c = checkpoint.copy()
        thread_id = config["configurable"]["thread_id"]
        checkpoint_ns = config["configurable"].get("checkpoint_ns", "")
        parent_cid = config["configurable"].get("checkpoint_id")
        values: Dict[str, Any] = c.pop("channel_values", {})  # type: ignore[misc]

        c_type, c_blob = self.serde.dumps_typed(c)
        m_type, m_blob = self.serde.dumps_typed(get_checkpoint_metadata(config, metadata))

        with self._lock, self._conn:
            for k, v in new_versions.items():
                if k in values:
                    b_type, b_blob = self.serde.dumps_typed(values[k])
                else:
                    b_type, b_blob = ("empty", b"")
                self._conn.execute(
                    "INSERT OR REPLACE INTO lg_blobs(thread_id, checkpoint_ns, channel, version, type, blob) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (thread_id, checkpoint_ns, k, str(v), b_type, sqlite3.Binary(b_blob)),
                )
            self._conn.execute(
                "INSERT OR REPLACE INTO lg_checkpoints("
                "thread_id, checkpoint_ns, checkpoint_id, parent_checkpoint_id, "
                "type, checkpoint, metadata_type, metadata"
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    thread_id,
                    checkpoint_ns,
                    checkpoint["id"],
                    parent_cid,
                    c_type,
                    sqlite3.Binary(c_blob),
                    m_type,
                    sqlite3.Binary(m_blob),
                ),
            )
        return {
            "configurable": {
                "thread_id": thread_id,
                "checkpoint_ns": checkpoint_ns,
                "checkpoint_id": checkpoint["id"],
            }
        }

    def put_writes(
        self,
        config: Dict[str, Any],
        writes: Sequence[Tuple[str, Any]],
        task_id: str,
        task_path: str = "",
    ) -> None:
        thread_id = config["configurable"]["thread_id"]
        checkpoint_ns = config["configurable"].get("checkpoint_ns", "")
        checkpoint_id = config["configurable"]["checkpoint_id"]
        with self._lock, self._conn:
            for idx, (channel, val) in enumerate(writes):
                w_idx = WRITES_IDX_MAP.get(channel, idx)
                v_type, v_blob = self.serde.dumps_typed(val)
                if w_idx >= 0:
                    self._conn.execute(
                        "INSERT OR IGNORE INTO lg_writes("
                        "thread_id, checkpoint_ns, checkpoint_id, task_id, idx, channel, type, value, task_path"
                        ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            thread_id,
                            checkpoint_ns,
                            checkpoint_id,
                            task_id,
                            w_idx,
                            channel,
                            v_type,
                            sqlite3.Binary(v_blob),
                            task_path,
                        ),
                    )
                else:
                    self._conn.execute(
                        "INSERT OR REPLACE INTO lg_writes("
                        "thread_id, checkpoint_ns, checkpoint_id, task_id, idx, channel, type, value, task_path"
                        ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            thread_id,
                            checkpoint_ns,
                            checkpoint_id,
                            task_id,
                            w_idx,
                            channel,
                            v_type,
                            sqlite3.Binary(v_blob),
                            task_path,
                        ),
                    )

    def delete_thread(self, thread_id: str) -> None:
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM lg_checkpoints WHERE thread_id=?", (thread_id,))
            self._conn.execute("DELETE FROM lg_blobs WHERE thread_id=?", (thread_id,))
            self._conn.execute("DELETE FROM lg_writes WHERE thread_id=?", (thread_id,))
