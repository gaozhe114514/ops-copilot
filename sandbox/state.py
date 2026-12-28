# -*- coding: utf-8 -*-
"""高保真微服务故障演练靶场状态管理。

每个微服务维护：
- 当前版本 current_version / 上一稳定版本 previous_version
- 单调递增的 config_version（ETag），用于审批单版本绑定防漂移
- 实时指标（qps / error_rate_pct / p99_ms / cpu_pct / db_conn_pct / rate_limit_qps）
- 结构化日志与最近发布记录
"""
from copy import deepcopy
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from threading import RLock
from typing import Any, Dict, List, Optional


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class ServiceState:
    name: str
    owner: str
    current_version: str
    previous_version: str
    config_version: int = 1
    status: str = "healthy"  # healthy / degraded / critical
    qps: int = 420
    error_rate_pct: float = 0.1
    p99_ms: int = 85
    cpu_pct: float = 34.0
    db_conn_pct: float = 38.0
    rate_limit_qps: Optional[int] = None
    dependencies: List[str] = field(default_factory=list)
    deployments: List[Dict[str, Any]] = field(default_factory=list)
    logs: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _baseline_services() -> Dict[str, ServiceState]:
    now = _now_iso()
    return {
        "gateway-api": ServiceState(
            name="gateway-api",
            owner="平台网关组",
            current_version="v3.1.0",
            previous_version="v3.0.9",
            config_version=1,
            qps=980,
            error_rate_pct=0.08,
            p99_ms=42,
            cpu_pct=31.0,
            db_conn_pct=20.0,
            rate_limit_qps=2000,
            dependencies=["order-service", "payment-service", "search-service"],
            deployments=[
                {"version": "v3.1.0", "commit": "a81c20f", "author": "linlan", "at": now, "note": "优化上游连接复用"},
                {"version": "v3.0.9", "commit": "92d11e4", "author": "linlan", "at": "2026-12-05T10:00:00Z", "note": "常规健康检查加固"},
            ],
            logs=[
                {"ts": now, "level": "INFO", "msg": "gateway upstream health check passed"},
            ],
        ),
        "order-service": ServiceState(
            name="order-service",
            owner="交易研发组",
            current_version="v2.4.0",
            previous_version="v2.3.8",
            config_version=1,
            qps=420,
            error_rate_pct=0.10,
            p99_ms=92,
            cpu_pct=36.0,
            db_conn_pct=42.0,
            rate_limit_qps=1500,
            dependencies=["payment-service"],
            deployments=[
                {"version": "v2.4.0", "commit": "7c91e02", "author": "chenzhou", "at": "2026-12-06T06:30:00Z", "note": "订单列表查询走覆盖索引"},
                {"version": "v2.3.8", "commit": "51ab889", "author": "chenzhou", "at": "2026-12-02T07:00:00Z", "note": "修复优惠券精度舍入"},
            ],
            logs=[
                {"ts": now, "level": "INFO", "msg": "order-service worker pool healthy (active=18/64)"},
            ],
        ),
        "payment-service": ServiceState(
            name="payment-service",
            owner="支付清结算组",
            current_version="v1.9.2",
            previous_version="v1.9.1",
            config_version=1,
            qps=260,
            error_rate_pct=0.05,
            p99_ms=110,
            cpu_pct=28.0,
            db_conn_pct=35.0,
            rate_limit_qps=1000,
            dependencies=[],
            deployments=[
                {"version": "v1.9.2", "commit": "e4410bc", "author": "zhouming", "at": "2026-12-04T09:15:00Z", "note": "回调幂等锁超时调整为 3000ms"},
                {"version": "v1.9.1", "commit": "c0129fa", "author": "zhouming", "at": "2026-11-29T08:00:00Z", "note": "对账批次分页优化"},
            ],
            logs=[
                {"ts": now, "level": "INFO", "msg": "payment gateway channel latency normal (108ms)"},
            ],
        ),
        "search-service": ServiceState(
            name="search-service",
            owner="检索算法组",
            current_version="v4.2.0",
            previous_version="v4.1.5",
            config_version=1,
            qps=610,
            error_rate_pct=0.12,
            p99_ms=68,
            cpu_pct=41.0,
            db_conn_pct=25.0,
            rate_limit_qps=1800,
            dependencies=[],
            deployments=[
                {"version": "v4.2.0", "commit": "b771a01", "author": "zhaoming", "at": "2026-12-03T11:20:00Z", "note": "启用 LRU 热点查询缓存"},
                {"version": "v4.1.5", "commit": "8123de0", "author": "zhaoming", "at": "2026-11-28T11:00:00Z", "note": "词典热加载修复"},
            ],
            logs=[
                {"ts": now, "level": "INFO", "msg": "search-service index loaded, heap usage 44%"},
            ],
        ),
    }


class SandboxCluster:
    """线程安全的模拟微服务集群状态机。"""

    def __init__(self) -> None:
        self._lock = RLock()
        self._services: Dict[str, ServiceState] = _baseline_services()
        self._active_scenario: Optional[str] = None

    def reset(self) -> Dict[str, Any]:
        with self._lock:
            self._services = _baseline_services()
            self._active_scenario = None
            return self.snapshot()

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "active_scenario": self._active_scenario,
                "services": {k: v.to_dict() for k, v in self._services.items()},
            }

    def get_service(self, name: str) -> Optional[ServiceState]:
        with self._lock:
            svc = self._services.get(name)
            return deepcopy(svc) if svc else None

    def export_state(self) -> Dict[str, Any]:
        """导出可序列化的靶场快照（供进程重启后恢复到同一演练状态，旧审批不会误作用于基线集群）。"""
        with self._lock:
            return {
                "active_scenario": self._active_scenario,
                "services": {k: v.to_dict() for k, v in self._services.items()},
            }

    def restore(self, data: Dict[str, Any]) -> bool:
        """从快照恢复；结构不合法时保持基线状态并返回 False。"""
        try:
            names = set(ServiceState.__dataclass_fields__.keys())
            services: Dict[str, ServiceState] = {}
            for key, item in (data.get("services") or {}).items():
                fields = {n: item[n] for n in names if n in item}
                services[key] = ServiceState(**fields)
            if not services:
                return False
            with self._lock:
                self._services = services
                self._active_scenario = data.get("active_scenario")
            return True
        except Exception:
            return False

    def list_services(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [v.to_dict() for v in self._services.values()]

    def mutate(self, fn) -> Any:
        with self._lock:
            return fn(self._services)

    def set_active_scenario(self, scenario_id: Optional[str]) -> None:
        with self._lock:
            self._active_scenario = scenario_id

    # ---- 受控写操作（均会递增 config_version）----

    def rollback_release(self, service: str, target_version: str) -> Dict[str, Any]:
        with self._lock:
            svc = self._services.get(service)
            if not svc:
                raise ValueError(f"服务不存在: {service}")
            old_ver = svc.current_version
            svc.previous_version = old_ver
            svc.current_version = target_version
            svc.config_version += 1
            svc.status = "healthy"
            svc.error_rate_pct = 0.12
            svc.p99_ms = 95
            svc.cpu_pct = 36.0
            svc.db_conn_pct = 40.0
            now = _now_iso()
            svc.deployments.insert(0, {
                "version": target_version,
                "commit": "rollback",
                "author": "ops-copilot",
                "at": now,
                "note": f"应急回滚: {old_ver} -> {target_version}",
            })
            svc.logs.insert(0, {
                "ts": now,
                "level": "INFO",
                "msg": f"Rollback completed: {old_ver} -> {target_version}; error_rate recovered to 0.12%",
            })
            # 若下游支付恢复，同步恢复级联影响的 gateway-api
            if service == "payment-service" and self._services["gateway-api"].status != "healthy":
                gw = self._services["gateway-api"]
                gw.status = "healthy"
                gw.error_rate_pct = 0.11
                gw.p99_ms = 48
                gw.logs.insert(0, {"ts": now, "level": "INFO", "msg": "Upstream payment-service recovered; 5xx cleared"})
            return {
                "service": service,
                "action": "rollback_release",
                "from_version": old_ver,
                "to_version": target_version,
                "new_config_version": svc.config_version,
                "post_metrics": {
                    "status": svc.status,
                    "error_rate_pct": svc.error_rate_pct,
                    "p99_ms": svc.p99_ms,
                },
            }

    def set_rate_limit(self, service: str, max_qps: int) -> Dict[str, Any]:
        with self._lock:
            svc = self._services.get(service)
            if not svc:
                raise ValueError(f"服务不存在: {service}")
            if max_qps < 100 or max_qps > 10000:
                raise ValueError("限流阈值必须在 100 ~ 10000 QPS 之间")
            old_limit = svc.rate_limit_qps
            svc.rate_limit_qps = int(max_qps)
            svc.config_version += 1
            svc.status = "healthy"
            svc.qps = min(svc.qps, int(max_qps))
            svc.error_rate_pct = 0.25
            svc.p99_ms = 82
            svc.cpu_pct = 48.0
            svc.db_conn_pct = 45.0
            now = _now_iso()
            svc.logs.insert(0, {
                "ts": now,
                "level": "INFO",
                "msg": f"Rate limit updated {old_limit} -> {max_qps} QPS; traffic shedding active, p99 recovered to 82ms",
            })
            return {
                "service": service,
                "action": "set_rate_limit",
                "from_qps": old_limit,
                "to_qps": int(max_qps),
                "new_config_version": svc.config_version,
                "post_metrics": {
                    "status": svc.status,
                    "error_rate_pct": svc.error_rate_pct,
                    "p99_ms": svc.p99_ms,
                },
            }

    def restart_service(self, service: str) -> Dict[str, Any]:
        with self._lock:
            svc = self._services.get(service)
            if not svc:
                raise ValueError(f"服务不存在: {service}")
            svc.config_version += 1
            svc.status = "healthy"
            svc.error_rate_pct = 0.15
            svc.p99_ms = 76
            svc.cpu_pct = 38.0
            svc.db_conn_pct = 36.0
            now = _now_iso()
            svc.logs.insert(0, {
                "ts": now,
                "level": "INFO",
                "msg": f"Rolling restart completed for {service}; heap & connection pool reclaimed",
            })
            return {
                "service": service,
                "action": "restart_service",
                "new_config_version": svc.config_version,
                "post_metrics": {
                    "status": svc.status,
                    "error_rate_pct": svc.error_rate_pct,
                    "cpu_pct": svc.cpu_pct,
                    "db_conn_pct": svc.db_conn_pct,
                },
            }

    def bump_config_version(self, service: str, reason: str = "外部值班员手动变更配置") -> int:
        """模拟审批等待期间的配置版本漂移（用于测试 ETag 过期审批拦截）。"""
        with self._lock:
            svc = self._services.get(service)
            if not svc:
                raise ValueError(f"服务不存在: {service}")
            svc.config_version += 1
            svc.logs.insert(0, {
                "ts": _now_iso(),
                "level": "WARN",
                "msg": f"External config change bumped ETag to v{svc.config_version}: {reason}",
            })
            return svc.config_version
