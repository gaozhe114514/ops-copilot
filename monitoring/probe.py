# -*- coding: utf-8 -*-
"""单次 HTTP/HTTPS 健康探测：真实网络请求，只记录状态码、耗时、失败分类与脱敏错误摘要。"""
import ssl
import time
from datetime import datetime, timezone
from typing import Any, Dict

import httpx

from .targets import TargetBlocked, TargetInvalid, validate_target

USER_AGENT = "OpsCopilot-Monitor/2.0"


def _iso_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _classify_exception(e: Exception) -> str:
    if isinstance(e, httpx.TimeoutException):
        return "timeout"
    if isinstance(e, httpx.ConnectError):
        cause = e.__cause__
        text = str(e).lower()
        if isinstance(cause, ssl.SSLError) or "ssl" in text or "certificate" in text:
            return "tls"
        return "network"
    if isinstance(e, (httpx.NetworkError, httpx.RemoteProtocolError, httpx.ReadError, httpx.WriteError)):
        return "network"
    if isinstance(e, (httpx.InvalidURL, httpx.UnsupportedProtocol)):
        return "invalid"
    return "network"


def _short_error(e: Exception) -> str:
    text = " ".join(str(e).split())
    return text[:160] if text else type(e).__name__


async def probe_once(
    url: str,
    method: str = "GET",
    timeout_ms: int = 5000,
    expected_status: int = 200,
) -> Dict[str, Any]:
    """执行一次真实探测。任何异常都被归类返回，不向上抛出（调用方据此记录失败样本）。"""
    checked_at = _iso_now()
    method = (method or "GET").upper()
    if method not in ("GET", "HEAD"):
        return {"ok": False, "latency_ms": None, "http_status": None, "failure_kind": "invalid",
                "error": "只支持 GET / HEAD 探测", "checked_at": checked_at, "resolved_ips": []}
    try:
        target = validate_target(url)
    except (TargetBlocked, TargetInvalid) as e:
        return {"ok": False, "latency_ms": None, "http_status": None,
                "failure_kind": getattr(e, "code", "blocked"), "error": str(e), "checked_at": checked_at, "resolved_ips": []}

    timeout_s = max(0.05, float(timeout_ms) / 1000.0)
    timeout = httpx.Timeout(timeout_s, connect=timeout_s, read=timeout_s, write=timeout_s, pool=timeout_s)
    started = time.perf_counter()
    try:
        async with httpx.AsyncClient(follow_redirects=False, trust_env=False, timeout=timeout) as client:
            async with client.stream(method, target["url"], headers={"User-Agent": USER_AGENT, "Accept": "*/*"}) as resp:
                latency_ms = int(round((time.perf_counter() - started) * 1000))
                status = int(resp.status_code)
                ok = status == int(expected_status)
                return {
                    "ok": ok,
                    "latency_ms": latency_ms,
                    "http_status": status,
                    "failure_kind": "" if ok else "http_status",
                    "error": "" if ok else f"返回 HTTP {status}，预期 {expected_status}",
                    "checked_at": checked_at,
                    "resolved_ips": target["resolved_ips"],
                }
    except Exception as e:  # noqa: BLE001 —— 任何网络异常都要归类成可展示的失败样本
        latency_ms = int(round((time.perf_counter() - started) * 1000))
        kind = _classify_exception(e)
        return {
            "ok": False,
            "latency_ms": latency_ms,
            "http_status": None,
            "failure_kind": kind,
            "error": _short_error(e),
            "checked_at": checked_at,
            "resolved_ips": target["resolved_ips"],
        }
