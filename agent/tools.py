# -*- coding: utf-8 -*-
"""运维工具集：只读排查工具 + 高危写操作执行器 + 可选「言据」MCP 规范检索桥接。"""
import os
from typing import Any, Dict, List, Optional
import httpx

from sandbox.state import SandboxCluster


BUILTIN_RUNBOOK: Dict[str, str] = {
    "rollback": "【应急规范】P0/P1 故障若确认由最近发版引起（5xx > 10% 或 P99 > 2000ms），优先经值班 SRE 审批回滚至上一稳定版本，禁止未经审批直接变更生产版本。",
    "rate_limit": "【应急规范】突发流量洪峰超过服务安全承载 QPS 且无近期代码发版时，优先调整网关限流阈值至安全水位（1200–1500 QPS）保护下游。",
    "restart": "【应急规范】出现内存泄漏（CPU/Heap > 90%）或数据库连接池耗尽（> 95%）且无发版异常时，经审批执行滚动重启释放资源。",
    "false_alarm": "【应急规范】若实时指标已恢复正常（错误率 < 1% 且 P99 < 200ms），禁止发起高危写操作，仅归档诊断结论。",
}


class OpsToolkit:
    def __init__(self, cluster: SandboxCluster, yanju_mcp_url: Optional[str] = None) -> None:
        self.cluster = cluster
        self.yanju_mcp_url = (yanju_mcp_url or os.environ.get("YANJU_MCP_URL", "")).strip()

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

    def query_runbook(self, topic: str) -> Dict[str, Any]:
        """优先尝试调用「言据」MCP search_kb 获取企业应急规范，未配置或不可达时回退内置规范。"""
        if self.yanju_mcp_url:
            try:
                resp = httpx.post(
                    self.yanju_mcp_url,
                    json={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": "search_kb", "arguments": {"query": topic, "top_k": 2}},
                    },
                    timeout=2.5,
                )
                if resp.status_code == 200:
                    data = resp.json()
                    content = ((data.get("result") or {}).get("content") or [{}])[0].get("text", "")
                    if content:
                        return {"source": "yanju-mcp", "text": content[:500]}
            except Exception:
                pass
        t = (topic or "").lower()
        for key, text in BUILTIN_RUNBOOK.items():
            if key in t:
                return {"source": "builtin-runbook", "text": text}
        return {"source": "builtin-runbook", "text": BUILTIN_RUNBOOK["rollback"]}

    # ---- 受控写工具（只能由 execute_action 在审批 + RBAC + ETag + 幂等通过后调用）----

    def execute_write(self, tool_name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        if tool_name == "rollback_release":
            return self.cluster.rollback_release(str(args["service"]), str(args["target_version"]))
        if tool_name == "set_rate_limit":
            return self.cluster.set_rate_limit(str(args["service"]), int(args["max_qps"]))
        if tool_name == "restart_service":
            return self.cluster.restart_service(str(args["service"]))
        raise ValueError(f"未知写工具: {tool_name}")
