# -*- coding: utf-8 -*-
"""后台周期调度器（FastAPI lifespan 托管，不依赖浏览器保持打开）。

边界说明：
- 每个服务同一时刻最多一个检测任务（进程内 inflight 去重 + 数据库 last_checked_at 原子占位）；
- 同时检测数受 max_concurrency 信号量限制；
- 通过 SQLite scheduler_lease 租约保证多进程部署时同一时刻只有一个进程在调度（单进程部署无需额外配置）；
- 重启后从数据库恢复：enabled=1 的服务按 last_checked_at + interval 到期即自动恢复检测。
"""
import asyncio
import logging
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Set

from core.platform import PlatformStore

from .engine import MonitorEngine

log = logging.getLogger("opscopilot.monitor")
FMT = "%Y-%m-%dT%H:%M:%SZ"


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime(FMT)


class MonitorScheduler:
    def __init__(
        self,
        engine: MonitorEngine,
        store: PlatformStore,
        *,
        poll_seconds: float = 0.5,
        max_concurrency: int = 8,
        owner: Optional[str] = None,
    ) -> None:
        self.engine = engine
        self.store = store
        self.poll_seconds = poll_seconds
        self.max_concurrency = max_concurrency
        self.owner = owner or f"scheduler-{uuid.uuid4().hex[:8]}"
        self._task: Optional[asyncio.Task] = None
        self._tasks: Set[asyncio.Task] = set()
        self._inflight: Set[str] = set()
        self._sem: Optional[asyncio.Semaphore] = None
        self._last_prune = 0.0
        self.running = False
        self.last_tick_at = ""
        self.last_error = ""
        self.checks_started = 0

    def status(self) -> Dict[str, Any]:
        lease = self.store.scheduler_lease_info()
        return {
            "running": self.running,
            "owner": self.owner,
            "poll_seconds": self.poll_seconds,
            "max_concurrency": self.max_concurrency,
            "inflight": sorted(self._inflight),
            "last_tick_at": self.last_tick_at,
            "last_error": self.last_error,
            "checks_started": self.checks_started,
            "lease_owner": lease.get("owner", ""),
            "lease_expires_at": lease.get("expires_at", 0),
            "lease_held": lease.get("owner") == self.owner and float(lease.get("expires_at") or 0) > time.time(),
        }

    async def start(self) -> None:
        if self.running:
            return
        self._sem = asyncio.Semaphore(self.max_concurrency)
        self.running = True
        self._task = asyncio.create_task(self._loop(), name="opscopilot-monitor-scheduler")
        log.info("监测调度器已启动（owner=%s, poll=%.2fs, 并发上限=%d）", self.owner, self.poll_seconds, self.max_concurrency)

    async def stop(self) -> None:
        self.running = False
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            except Exception:
                pass
            self._task = None
        pending = list(self._tasks)
        for t in pending:
            t.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        self._tasks.clear()
        self._inflight.clear()
        try:
            self.store.release_scheduler_lease(self.owner)
        except Exception:
            pass
        log.info("监测调度器已停止")

    async def _loop(self) -> None:
        while True:
            try:
                await self.tick()
            except asyncio.CancelledError:
                raise
            except Exception as e:  # 调度循环永不因单次异常退出
                self.last_error = f"{type(e).__name__}: {e}"
                log.exception("监测调度循环异常: %s", e)
            await asyncio.sleep(self.poll_seconds)

    def _is_due(self, svc: Dict[str, Any], now: datetime) -> bool:
        last = str(svc.get("last_checked_at") or "")
        if not last:
            return True
        try:
            last_dt = datetime.strptime(last, FMT).replace(tzinfo=timezone.utc)
        except ValueError:
            return True
        return (now - last_dt).total_seconds() >= int(svc.get("interval_seconds") or 30)

    async def tick(self) -> int:
        now_ts = time.time()
        now_dt = datetime.now(timezone.utc)
        self.last_tick_at = _now_iso()
        lease_ttl = max(3.0, self.poll_seconds * 4 + 1.0)
        if not self.store.acquire_scheduler_lease(self.owner, lease_ttl, now=now_ts):
            return 0
        spawned = 0
        for svc in self.store.list_services():
            if not svc.get("enabled"):
                continue
            sid = svc["id"]
            if sid in self._inflight:
                continue
            if not self._is_due(svc, now_dt):
                continue
            self._spawn(sid, str(svc.get("last_checked_at") or ""), now_dt.strftime(FMT))
            spawned += 1
        if now_ts - self._last_prune >= 60.0:
            self._last_prune = now_ts
            try:
                retention = int(self.store.get_setting("general", "retention_days") or 7)
                self.store.prune_samples(retention)
            except Exception as e:
                log.warning("清理过期检测样本失败: %s", e)
        return spawned

    def _spawn(self, service_id: str, expected_previous: str, claimed_at: str) -> None:
        self._inflight.add(service_id)
        task = asyncio.create_task(self._run_one(service_id, expected_previous, claimed_at), name=f"check-{service_id}")
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _run_one(self, service_id: str, expected_previous: str, claimed_at: str) -> None:
        assert self._sem is not None
        try:
            async with self._sem:
                self.checks_started += 1
                res = await self.engine.run_check(
                    service_id,
                    force=False,
                    expected_previous=expected_previous,
                    claimed_at=claimed_at,
                    run_events=False,
                )
                if res and res.get("events") and self.engine.on_events:
                    # 事件处理（写事件、跑只读诊断、发通知）可能较慢，放到线程池，不阻塞其它服务的检测
                    await asyncio.to_thread(self.engine.on_events, res["service"], res["events"], res["check"])
        except asyncio.CancelledError:
            raise
        except Exception as e:
            self.last_error = f"{type(e).__name__}: {e}"
            log.exception("服务检测失败 service=%s: %s", service_id, e)
        finally:
            self._inflight.discard(service_id)
