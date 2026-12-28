# -*- coding: utf-8 -*-
"""真实监测证据的观测摘要、诚实诊断与人工处置建议（纯函数，只依据实际采集到的 HTTP 探测数据）。

重要约束：只有 HTTP 探测证据时，绝不把超时/异常状态码编造成内存泄漏、慢 SQL、连接池耗尽等具体根因。
"""
from typing import Any, Dict, List

from .evaluator import FAILURE_KIND_LABELS, failure_label


def _fmt_ms(value: Any) -> str:
    return f"{int(value)} ms" if value is not None else "—"


def _latest_failure_text(latest: Dict[str, Any], expected_status: int) -> str:
    kind = latest.get("failure_kind") or ""
    if kind == "http_status":
        return f"返回 HTTP {latest.get('http_status')}（预期 {expected_status}）"
    if kind == "timeout":
        return f"在超时上限内未返回响应（本次耗时 {_fmt_ms(latest.get('latency_ms'))}）"
    if kind == "network":
        return f"无法建立连接（{latest.get('error') or '网络错误'}）"
    if kind == "tls":
        return f"TLS 证书校验失败（{latest.get('error') or '证书错误'}）"
    return f"{failure_label(kind)}（{latest.get('error') or '未知错误'}）"


def build_observations(telemetry: Dict[str, Any]) -> Dict[str, Any]:
    svc = telemetry.get("service") or {}
    inc = telemetry.get("incident") or {}
    latest = telemetry.get("latest") or {}
    win = telemetry.get("window") or {}
    streak = telemetry.get("streak") or {}
    deps = telemetry.get("dependencies") or []
    name = svc.get("name") or "目标服务"
    kind = inc.get("kind") or "unavailable"
    expected = int(svc.get("expected_status") or 200)
    findings: List[Dict[str, str]] = []

    findings.append({"label": "检测目标", "value": str(svc.get("url") or "")})
    method = str(svc.get("method") or "GET").upper()
    findings.append({
        "label": "检测配置",
        "value": f"{method} · 预期 HTTP {expected} · 每 {svc.get('interval_seconds')} 秒 · 超时 {svc.get('timeout_ms')} ms · 响应超过 {svc.get('latency_threshold_ms')} ms 判为缓慢",
    })

    if kind == "slow":
        lat = latest.get("latency_ms")
        summary = (
            f"已确认「{name}」响应缓慢：连续 {streak.get('consecutive_slow') or svc.get('failure_threshold')} 次检测成功但响应时间超过 "
            f"{svc.get('latency_threshold_ms')} ms 阈值，最近一次 {_fmt_ms(lat)}，HTTP 状态码 {latest.get('http_status')}。"
        )
        findings.append({"label": "当前判定", "value": f"响应缓慢：连续 {streak.get('consecutive_slow') or 0} 次超过 {svc.get('latency_threshold_ms')} ms"})
        findings.append({"label": "最近一次检测", "value": f"HTTP {latest.get('http_status')} · {_fmt_ms(lat)} · {latest.get('checked_at')}"})
    else:
        cf = streak.get("consecutive_failures") or svc.get("failure_threshold")
        latest_text = _latest_failure_text(latest, expected)
        summary = f"已确认「{name}」不可用：连续 {cf} 次健康检查失败，最近一次{latest_text}。"
        findings.append({"label": "当前判定", "value": f"异常：连续 {cf} 次检测失败（确认阈值 {svc.get('failure_threshold')} 次）"})
        findings.append({"label": "最近一次检测", "value": f"{latest_text} · {latest.get('checked_at')}"})

    total = win.get("total") or 0
    if total > 0:
        avail = win.get("availability_pct")
        findings.append({
            "label": "统计窗口",
            "value": f"近 {win.get('window_hours', 24)} 小时 {total} 次检测：成功 {win.get('success', 0)} 次，失败 {win.get('failed', 0)} 次，响应缓慢 {win.get('slow', 0)} 次，实际可用率 {avail}%",
        })
    else:
        findings.append({"label": "统计窗口", "value": "暂无历史统计样本"})

    lat_stats = win.get("latency")
    if lat_stats:
        findings.append({
            "label": "响应时间统计",
            "value": f"最近 {_fmt_ms(latest.get('latency_ms'))} · 平均 {lat_stats.get('avg_ms')} ms · P95 {lat_stats.get('p95_ms')} ms · 最大 {lat_stats.get('max_ms')} ms（基于窗口内 {lat_stats.get('samples')} 个成功样本）",
        })
    else:
        findings.append({"label": "响应时间统计", "value": "窗口内暂无成功样本，无法计算"})

    breakdown = win.get("failure_breakdown") or {}
    if breakdown:
        parts = [f"{failure_label(k)} {v} 次" for k, v in sorted(breakdown.items(), key=lambda kv: -kv[1]) if k and v]
        findings.append({"label": "失败原因分布", "value": "；".join(parts)})
    elif kind == "slow":
        findings.append({"label": "失败原因分布", "value": "窗口内无检测失败，仅响应时间超过阈值"})

    if deps:
        dep_text = "、".join(f"{d.get('name')}（{d.get('status_label')}）" for d in deps)
        findings.append({"label": "已配置依赖", "value": dep_text})
    else:
        findings.append({"label": "已配置依赖", "value": "未配置依赖关系，无法判断上下游影响范围"})

    return {"summary": summary, "findings": findings}


def real_diagnosis_text(telemetry: Dict[str, Any]) -> str:
    """真实环境诊断结论：只说证据能支撑的事实与边界，不虚构根因。"""
    svc = telemetry.get("service") or {}
    inc = telemetry.get("incident") or {}
    latest = telemetry.get("latest") or {}
    win = telemetry.get("window") or {}
    streak = telemetry.get("streak") or {}
    name = svc.get("name") or "目标服务"
    kind = inc.get("kind") or "unavailable"

    if kind == "slow":
        lat_stats = win.get("latency") or {}
        p95 = lat_stats.get("p95_ms")
        return (
            f"已确认「{name}」响应缓慢：连续 {streak.get('consecutive_slow') or svc.get('failure_threshold')} 次检测成功但响应时间超过 "
            f"{svc.get('latency_threshold_ms')} ms 阈值，最近一次 {_fmt_ms(latest.get('latency_ms'))}"
            + (f"，窗口内 P95 为 {p95} ms" if p95 is not None else "")
            + "。当前仅有 HTTP 响应时间证据，不足以判断具体根因；建议进一步检查应用日志、依赖服务状态与主机资源使用情况。"
        )

    cf = streak.get("consecutive_failures") or svc.get("failure_threshold")
    fk = latest.get("failure_kind") or inc.get("trigger_reason") or ""
    timeout_ms = svc.get("timeout_ms")
    expected = int(svc.get("expected_status") or 200)
    if fk == "timeout":
        fact = (
            f"已确认「{name}」响应超时：连续 {cf} 次健康检查失败，最近一次在 {timeout_ms} ms 超时上限内未返回响应"
            f"（本次等待 {_fmt_ms(latest.get('latency_ms'))}）。"
        )
    elif fk == "http_status":
        fact = (
            f"已确认「{name}」健康检查状态异常：连续 {cf} 次检测失败，最近一次返回 HTTP {latest.get('http_status')}，"
            f"预期 HTTP {expected}。"
        )
    elif fk in ("network", "tls"):
        fact = (
            f"已确认「{name}」健康检查失败：连续 {cf} 次{failure_label(fk)}"
            f"（最近错误摘要：{latest.get('error') or '无'}）。"
        )
    else:
        fact = f"已确认「{name}」健康检查异常：连续 {cf} 次检测失败（{failure_label(fk)}）。"
    return fact + "当前仅有 HTTP 健康检查证据，不足以判断具体根因；建议进一步检查应用日志、依赖服务状态与主机资源使用情况。"


def real_suggestions(telemetry: Dict[str, Any]) -> List[str]:
    svc = telemetry.get("service") or {}
    inc = telemetry.get("incident") or {}
    latest = telemetry.get("latest") or {}
    kind = inc.get("kind") or "unavailable"
    fk = latest.get("failure_kind") or ""
    tips: List[str] = []
    if kind == "slow":
        tips.append("查看应用慢请求日志与资源使用率（CPU、内存、连接池、磁盘 I/O），确认是否存在排队或资源饱和")
        tips.append("检查依赖的数据库、缓存与下游接口的响应时间是否同时升高")
    elif fk == "timeout":
        tips.append("确认服务进程是否仍在处理请求，查看应用日志有无长时间阻塞或线程池耗尽迹象")
        tips.append("检查网络链路、负载均衡/反向代理的超时配置以及依赖服务响应时间")
    elif fk == "http_status":
        tips.append(f"查看应用日志中与 HTTP {latest.get('http_status')} 相关的错误记录，确认健康检查逻辑或其依赖组件状态")
        tips.append("确认依赖的数据库、缓存等基础组件是否可用")
    elif fk in ("network", "tls"):
        tips.append("确认目标服务进程存活、端口监听正常，且防火墙或安全组未拦截探测来源")
        tips.append("TLS 失败时检查证书有效期、证书链完整性与域名匹配" if fk == "tls" else "检查域名解析结果与网络可达性")
    else:
        tips.append("查看应用最近日志与错误堆栈，确认进程是否正常处理请求")
    tips.append("确认近期是否有发布或配置变更（当前版本未接入发布记录，需要人工核实）")
    tips.append("服务恢复后本事件会自动更新；如已人工介入处理，可补充说明并归档")
    return tips
