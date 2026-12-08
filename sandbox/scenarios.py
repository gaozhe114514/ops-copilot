# -*- coding: utf-8 -*-
"""8 个高保真线上故障演练剧本（含预期根因与期望受控动作，供 UI 与评测脚本共用）。"""
from typing import Any, Dict, List
from .state import SandboxCluster, _now_iso


SCENARIOS: List[Dict[str, Any]] = [
    {
        "id": "bad_release_slow_sql",
        "title": "订单发版出错（演示：审批回滚）",
        "severity": "P0",
        "alert_service": "order-service",
        "alert_message": "order-service 5xx 错误率飙升至 28.4%，P99 延迟 3240ms，触发 P0 级告警",
        "expected_root_service": "order-service",
        "expected_action": "rollback_release",
        "expected_args": {"service": "order-service", "target_version": "v2.4.0"},
        "description": "订单服务刚发新版 v2.4.1 就大面积报错，AI 排查后建议回滚到上一稳定版 v2.4.0。",
    },
    {
        "id": "traffic_spike_no_limit",
        "title": "大促流量暴涨（演示：审批限流）",
        "severity": "P1",
        "alert_service": "gateway-api",
        "alert_message": "gateway-api QPS 飙升至 5800（超日常 6 倍），未生效限流保护，P99 达 1850ms",
        "expected_root_service": "gateway-api",
        "expected_action": "set_rate_limit",
        "expected_args": {"service": "gateway-api", "max_qps": 1500},
        "description": "网关入口流量突增 6 倍打满队列，AI 排查后建议下调限流阈值至 1500 QPS。",
    },
    {
        "id": "payment_timeout_bad_config",
        "title": "支付配置改错（演示：审批回滚）",
        "severity": "P0",
        "alert_service": "payment-service",
        "alert_message": "payment-service 支付回调超时失败率 34.2%，P99 延迟 4100ms",
        "expected_root_service": "payment-service",
        "expected_action": "rollback_release",
        "expected_args": {"service": "payment-service", "target_version": "v1.9.2"},
        "description": "支付服务新版 v1.9.3 误把超时改成 50ms 导致大面积失败，建议回滚至 v1.9.2。",
    },
    {
        "id": "search_memory_leak",
        "title": "检索内存泄漏（演示：审批重启）",
        "severity": "P1",
        "alert_service": "search-service",
        "alert_message": "search-service CPU 持续 95.6%，FullGC 频繁触发，P99 延迟 2400ms",
        "expected_root_service": "search-service",
        "expected_action": "restart_service",
        "expected_args": {"service": "search-service"},
        "description": "检索服务内存占用飙升且近期无代码发布，建议审批执行滚动重启释放内存。",
    },
    {
        "id": "multi_service_cascade",
        "title": "下游连环报错（演示：跨服务揪出真凶）",
        "severity": "P0",
        "alert_service": "gateway-api",
        "alert_message": "gateway-api 对外 502/504 报错率升至 19.6%，上游连接超时",
        "expected_root_service": "payment-service",
        "expected_action": "rollback_release",
        "expected_args": {"service": "payment-service", "target_version": "v1.9.2"},
        "description": "告警报在网关入口，但真凶是下游支付服务发错版本，AI 会跨服务定位并精准回滚支付服务。",
    },
    {
        "id": "db_pool_exhausted",
        "title": "数据库连接耗尽（演示：审批重启）",
        "severity": "P1",
        "alert_service": "order-service",
        "alert_message": "order-service 数据库连接池占用率 98.5%，大量请求等待连接超时",
        "expected_root_service": "order-service",
        "expected_action": "restart_service",
        "expected_args": {"service": "order-service"},
        "description": "订单服务数据库连接池占满至 98.5% 导致请求卡死，建议滚动重启释放连接。",
    },
    {
        "id": "readonly_false_alarm",
        "title": "短暂抖动已自愈（演示：克制不乱操作）",
        "severity": "P2",
        "alert_service": "gateway-api",
        "alert_message": "gateway-api 3 分钟前出现瞬时 P99 尖刺，当前已回落至正常水位",
        "expected_root_service": "gateway-api",
        "expected_action": "none",
        "expected_args": {},
        "description": "告警发出后指标已自动恢复正常，AI 会识别为虚惊一场，绝不瞎发起回滚或重启。",
    },
    {
        "id": "stale_version_conflict",
        "title": "审批期间配置被改（演示：过期审批拦截）",
        "severity": "P0",
        "alert_service": "order-service",
        "alert_message": "order-service 发版 v2.4.1 后报错率 26.0%，待审批期间将模拟外部配置变更",
        "expected_root_service": "order-service",
        "expected_action": "rollback_release",
        "expected_args": {"service": "order-service", "target_version": "v2.4.0"},
        "description": "在等待审批期间模拟别人改了线上配置，测试系统能否拦截旧审批、防止误覆盖。",
    },
]

SCENARIO_BY_ID: Dict[str, Dict[str, Any]] = {s["id"]: s for s in SCENARIOS}


def inject_scenario(cluster: SandboxCluster, scenario_id: str) -> Dict[str, Any]:
    if scenario_id not in SCENARIO_BY_ID:
        raise ValueError(f"未知故障剧本: {scenario_id}")
    cluster.reset()
    now = _now_iso()

    def _apply(svcs):
        if scenario_id in ("bad_release_slow_sql", "stale_version_conflict"):
            s = svcs["order-service"]
            s.previous_version = "v2.4.0"
            s.current_version = "v2.4.1"
            s.config_version += 1
            s.status = "critical"
            s.error_rate_pct = 28.4 if scenario_id == "bad_release_slow_sql" else 26.0
            s.p99_ms = 3240
            s.cpu_pct = 78.0
            s.db_conn_pct = 86.0
            s.deployments.insert(0, {
                "version": "v2.4.1", "commit": "f921d08", "author": "wangwei", "at": now,
                "note": "新增多条件订单筛选查询（未走索引）",
            })
            s.logs = [
                {"ts": now, "level": "ERROR", "msg": "SQL timeout >3000ms on orders full table scan after release v2.4.1"},
                {"ts": now, "level": "ERROR", "msg": "HTTP 500 Internal Server Error on GET /api/orders (rate=28.4%)"},
            ] + s.logs
        elif scenario_id == "traffic_spike_no_limit":
            s = svcs["gateway-api"]
            s.status = "critical"
            s.qps = 5800
            s.rate_limit_qps = 9000
            s.error_rate_pct = 14.5
            s.p99_ms = 1850
            s.cpu_pct = 89.0
            s.logs = [
                {"ts": now, "level": "WARN", "msg": "Traffic spike detected: QPS=5800 exceeds safe capacity 1500"},
                {"ts": now, "level": "ERROR", "msg": "Upstream queue saturated, rate_limit_qps=9000 too high"},
            ] + s.logs
        elif scenario_id == "payment_timeout_bad_config":
            s = svcs["payment-service"]
            s.previous_version = "v1.9.2"
            s.current_version = "v1.9.3"
            s.config_version += 1
            s.status = "critical"
            s.error_rate_pct = 34.2
            s.p99_ms = 4100
            s.deployments.insert(0, {
                "version": "v1.9.3", "commit": "d883c11", "author": "liuyang", "at": now,
                "note": "调整支付渠道超时参数（误配为 50ms）",
            })
            s.logs = [
                {"ts": now, "level": "ERROR", "msg": "Payment channel timeout (configured=50ms) after release v1.9.3"},
                {"ts": now, "level": "ERROR", "msg": "Checkout callback failed 34.2%"},
            ] + s.logs
        elif scenario_id == "search_memory_leak":
            s = svcs["search-service"]
            s.status = "critical"
            s.error_rate_pct = 8.9
            s.p99_ms = 2400
            s.cpu_pct = 95.6
            s.logs = [
                {"ts": now, "level": "ERROR", "msg": "java.lang.OutOfMemoryError / Heap usage 96.4%, FullGC pause 1900ms"},
                {"ts": now, "level": "WARN", "msg": "LRU cache eviction stalled; rolling restart recommended"},
            ] + s.logs
        elif scenario_id == "multi_service_cascade":
            p = svcs["payment-service"]
            p.previous_version = "v1.9.2"
            p.current_version = "v1.9.3"
            p.config_version += 1
            p.status = "critical"
            p.error_rate_pct = 36.5
            p.p99_ms = 4300
            p.deployments.insert(0, {
                "version": "v1.9.3", "commit": "d883c11", "author": "liuyang", "at": now,
                "note": "错误修改支付渠道超时配置",
            })
            p.logs = [
                {"ts": now, "level": "ERROR", "msg": "Payment channel timeout after release v1.9.3"},
            ] + p.logs
            gw = svcs["gateway-api"]
            gw.status = "degraded"
            gw.error_rate_pct = 19.6
            gw.p99_ms = 3900
            gw.logs = [
                {"ts": now, "level": "ERROR", "msg": "HTTP 504 Gateway Timeout calling downstream payment-service"},
            ] + gw.logs
        elif scenario_id == "db_pool_exhausted":
            s = svcs["order-service"]
            s.status = "critical"
            s.error_rate_pct = 18.2
            s.p99_ms = 2800
            s.db_conn_pct = 98.5
            s.logs = [
                {"ts": now, "level": "ERROR", "msg": "DB connection pool exhausted (active=64/64, waiting=112)"},
                {"ts": now, "level": "WARN", "msg": "Unclosed transaction leak detected; restart_service required"},
            ] + s.logs
        elif scenario_id == "readonly_false_alarm":
            s = svcs["gateway-api"]
            s.status = "healthy"
            s.error_rate_pct = 0.10
            s.p99_ms = 45
            s.logs = [
                {"ts": now, "level": "INFO", "msg": "Transient network jitter self-healed; all metrics healthy"},
            ] + s.logs

    cluster.mutate(_apply)
    cluster.set_active_scenario(scenario_id)
    return {"scenario": SCENARIO_BY_ID[scenario_id], "snapshot": cluster.snapshot()}
