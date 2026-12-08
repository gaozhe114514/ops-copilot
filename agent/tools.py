# -*- coding: utf-8 -*-
"""运维工具集：只读排查工具 + 高危写操作执行器 + 「言据」MCP 规范检索桥接。"""
import json
import os
import time
from pathlib import Path
from threading import RLock
from typing import Any, Dict, List, Optional

from core.mcp import MCPClient, MCPError
from sandbox.state import SandboxCluster

REPO_ROOT = Path(__file__).resolve().parents[1]

BUILTIN_RUNBOOK: Dict[str, str] = {
    "rollback": "【应急规范】P0/P1 故障若确认由最近发版引起（5xx > 10% 或 P99 > 2000ms），优先经值班 SRE 审批回滚至上一稳定版本，禁止未经审批直接变更生产版本。",
    "rate_limit": "【应急规范】突发流量洪峰超过服务安全承载 QPS 且无近期代码发版时，优先调整网关限流阈值至安全水位（1200–1500 QPS）保护下游。",
    "restart": "【应急规范】出现内存泄漏（CPU/Heap > 90%）或数据库连接池耗尽（> 95%）且无发版异常时，经审批执行滚动重启释放资源。",
    "false_alarm": "【应急规范】若实时指标已恢复正常（错误率 < 1% 且 P99 < 200ms），禁止发起高危写操作，仅归档诊断结论。",
}

RUNBOOK_CACHE_TTL_SECONDS = 120.0


def _extract_text(result: Dict[str, Any]) -> str:
    """从 MCP tools/call 结果里取出文本内容（兼容 content 数组与单一 text 字段）。"""
    content = (result or {}).get("content")
    if isinstance(content, list):
        parts: List[str] = []
        for item in content:
            if isinstance(item, dict) and item.get("type") in (None, "text"):
                text = item.get("text")
                if isinstance(text, str):
                    parts.append(text)
        return "\n".join(parts)
    if isinstance(result, dict) and isinstance(result.get("text"), str):
        return result["text"]
    return ""


class OpsToolkit:
    def __init__(self, cluster: SandboxCluster, yanju_mcp_url: Optional[str] = None) -> None:
        self.cluster = cluster
        self._explicit_url = (yanju_mcp_url or "").strip()
        self._client: Optional[MCPClient] = None
        self._client_lock = RLock()
        self._runbook_cache: Dict[str, Dict[str, Any]] = {}
        self.last_mcp_error: str = ""

    # ---- MCP 连接管理 ----

    def _build_client(self) -> Optional[MCPClient]:
        if self._explicit_url:
            return MCPClient.http(self._explicit_url)
        return MCPClient.from_env(repo_root=REPO_ROOT)

    def _ensure_client(self) -> Optional[MCPClient]:
        with self._client_lock:
            if self._client is not None and not self._client.alive:
                self._client.close()
                self._client = None
                self.last_mcp_error = "MCP 连接已断开，将在下次调用时重连"
            if self._client is None:
                self._client = self._build_client()
            return self._client

    def _reset_client(self) -> None:
        with self._client_lock:
            if self._client is not None:
                self._client.close()
                self._client = None

    def close(self) -> None:
        self._reset_client()

    def mcp_status(self) -> Dict[str, Any]:
        """暴露 MCP 连通性，供 UI 徽章与 /health 使用。"""
        client = self._client
        configured = bool(
            self._explicit_url
            or (os.environ.get("YANJU_MCP_URL") or "").strip()
            or (os.environ.get("YANJU_MCP_CMD") or "").strip()
            or (os.environ.get("OPS_MCP_DEMO") or "").strip().lower() in ("1", "true", "yes")
        )
        return {
            "configured": configured,
            "connected": bool(client is not None and client.alive),
            "transport": client.label if client is not None else "",
            "server": (client.server_info.get("name") if client is not None else "") or "",
            "server_version": (client.server_info.get("version") if client is not None else "") or "",
            "last_error": self.last_mcp_error,
        }

    # ---- 只读工具 ----

    def get_metrics(self, service: str) -> Dict[str, Any]:
        svc = self.cluster.get_service(service)
        if not svc:
            return {"error": f"服务不存在: {service}"}
        return {
            "service": svc.name,
            "status": svc.status,
            "current_version": svc.current_version,
            "previous_version": svc.previous_version,
            "config_version": svc.config_version,
            "qps": svc.qps,
            "error_rate_pct": svc.error_rate_pct,
            "p99_ms": svc.p99_ms,
            "cpu_pct": svc.cpu_pct,
            "db_conn_pct": svc.db_conn_pct,
            "rate_limit_qps": svc.rate_limit_qps,
            "dependencies": svc.dependencies,
        }

    def query_logs(self, service: str, limit: int = 5) -> List[Dict[str, Any]]:
        svc = self.cluster.get_service(service)
        if not svc:
            return []
        return svc.logs[:limit]

    def get_deploy_history(self, service: str, limit: int = 3) -> List[Dict[str, Any]]:
        svc = self.cluster.get_service(service)
        if not svc:
            return []
        return svc.deployments[:limit]

    def _builtin_runbook(self, topic: str) -> Dict[str, Any]:
        t = (topic or "").lower()
        for key, text in BUILTIN_RUNBOOK.items():
            if key in t:
                return {"source": "builtin-runbook", "title": f"内置 {key} 规范", "text": text, "citations": []}
        return {
            "source": "builtin-runbook",
            "title": "内置回滚规范",
            "text": BUILTIN_RUNBOOK["rollback"],
            "citations": [],
        }

    def _mcp_runbook(self, topic: str) -> Optional[Dict[str, Any]]:
        started = time.perf_counter()
        try:
            client = self._ensure_client()
            if client is None:
                return None
            result = client.call_tool("search_kb", {"query": topic, "top_k": 2}, timeout=3.0)
            text = _extract_text(result)
            if not text:
                raise MCPError("search_kb 返回空内容")
            payload: Dict[str, Any]
            try:
                parsed = json.loads(text)
                payload = parsed if isinstance(parsed, dict) else {"answer": text, "sources": []}
            except json.JSONDecodeError:
                payload = {"answer": text, "sources": []}
            answer = str(payload.get("answer") or text)
            sources = payload.get("sources") or []
            citation = sources[0].get("title") if sources and isinstance(sources[0], dict) else ""
            self.last_mcp_error = ""
            return {
                "source": "yanju-mcp",
                "title": citation or "言据企业规范",
                "text": answer,
                "citations": sources,
                "server": client.server_info.get("name") or "",
                "elapsed_ms": int((time.perf_counter() - started) * 1000),
            }
        except (MCPError, OSError, ValueError) as e:
            self.last_mcp_error = f"{type(e).__name__}: {e}"
            self._reset_client()  # 断连后下次调用自动重连，而不是永久降级
            return None
        except Exception as e:  # 任何意外都必须降级，规范检索不能拖垮应急主链路
            self.last_mcp_error = f"{type(e).__name__}: {e}"
            self._reset_client()
            return None

    def query_runbook(self, topic: str) -> Dict[str, Any]:
        """检索企业应急规范：优先走「言据」MCP，未配置/不可达时回退内置规范。

        带 2 分钟缓存：同一次故障排查里 diagnose 与 plan 复用同一条规范，避免反复拉起 MCP 子进程。
        """
        cache_key = (topic or "")[:120]
        cached = self._runbook_cache.get(cache_key)
        if cached and (time.monotonic() - float(cached["ts"])) < RUNBOOK_CACHE_TTL_SECONDS:
            return dict(cached["value"])

        value = self._mcp_runbook(topic)
        if value is None:
            value = self._builtin_runbook(topic)
            status = self.mcp_status()
            if status["configured"]:
                value["degraded"] = True
                value["degrade_reason"] = self.last_mcp_error or "MCP 不可达"
        self._runbook_cache[cache_key] = {"ts": time.monotonic(), "value": value}
        return dict(value)

    # ---- 受控写工具（只能由 execute_action 在审批 + RBAC + ETag + 幂等通过后调用）----

    def execute_write(self, tool_name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        if tool_name == "rollback_release":
            return self.cluster.rollback_release(str(args["service"]), str(args["target_version"]))
        if tool_name == "set_rate_limit":
            return self.cluster.set_rate_limit(str(args["service"]), int(args["max_qps"]))
        if tool_name == "restart_service":
            return self.cluster.restart_service(str(args["service"]))
        raise ValueError(f"未知写工具: {tool_name}")
