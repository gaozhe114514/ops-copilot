# -*- coding: utf-8 -*-
"""内置「言据」模拟 MCP Server（stdio 传输，零第三方依赖）。

用途：让「对接企业故障 SLA 知识库」这条能力在**没有真实言据实例、没有 API Key**
的环境下也能一键复现、可被单测覆盖，而不是一句写在 README 里的空话。

启动方式（由 core.mcp 客户端按行分隔 JSON-RPC 驱动）：
    python -u -m mcp_servers.yanju_mock

暴露工具：
    search_kb(query, top_k=2) -> 返回最相关的应急规范条文与出处（JSON 文本）
    kb_stats()               -> 返回知识库文档数与版本，供健康检查使用

替换为真实「言据」服务：把 YANJU_MCP_URL / YANJU_MCP_CMD 指向真实 MCP Server 即可，
客户端不关心 Server 是本模拟器还是线上实例。
"""
import json
import sys
from typing import Any, Dict, List

SERVER_INFO = {"name": "yanju-mock", "version": "2026.3.0"}
PROTOCOL_VERSION = "2025-06-18"
SUPPORTED_VERSIONS = {"2024-11-05", "2025-03-26", "2025-06-18"}

KB_DOCS: List[Dict[str, Any]] = [
    {
        "doc_id": "sla-p0-rollback",
        "title": "P0 故障响应与回滚窗口规范",
        "version": "v2026.3",
        "updated": "2026-11-20",
        "keywords": ["回滚", "rollback", "发版", "发布", "p0", "5xx", "500", "错误率", "超时", "timeout", "慢查询"],
        "answer": (
            "【P0 故障应急与回滚窗口】P0 故障要求 5 分钟内响应、30 分钟内定位、2 小时内恢复。"
            "若确认故障由最近一次发版引入（5xx 错误率 > 10% 或 P99 > 2000ms），"
            "须由值班 SRE 发起回滚审批，并经当班负责人**双人复核**后方可执行；"
            "回滚目标版本必须是发布记录中存在过的稳定版本，禁止跳版或回滚到未验证版本。"
            "回滚完成后需进入 10 分钟观察窗口，错误率回落至 1% 以下且 P99 < 200ms 方可关闭故障。"
        ),
    },
    {
        "doc_id": "sla-traffic-limit",
        "title": "突发流量与限流阈值调整规范",
        "version": "v2026.2",
        "updated": "2026-10-08",
        "keywords": ["限流", "qps", "流量", "洪峰", "rate", "limit", "容量", "打满", "网关"],
        "answer": (
            "【突发流量保护】确认是突发流量而非代码缺陷（近期无发版、依赖服务健康）时，"
            "优先通过下调网关限流阈值保护下游，阈值不得低于服务安全承载容量的 120%，"
            "常规取值区间为 1200–1500 QPS。限流变更必须经审批，调整后观察 5 分钟；"
            "若下调限流后错误率未回落，应立刻停损并转人工排查，禁止连续叠加变更。"
        ),
    },
    {
        "doc_id": "sla-restart",
        "title": "内存泄漏 / 连接池耗尽的滚动重启规范",
        "version": "v2026.1",
        "updated": "2026-09-15",
        "keywords": ["内存", "oom", "fullgc", "gc", "连接池", "重启", "restart", "泄漏", "heap", "cpu"],
        "answer": (
            "【滚动重启】出现 FullGC 频繁（CPU > 90%）或数据库连接池耗尽（> 95%）且近期无发版时，"
            "可申请滚动重启释放资源。重启前应尽量抓取一次堆转储与连接池快照用于复盘；"
            "分批执行，单批不超过实例总数的 25%，每批之间观察 3 分钟，"
            "重启后 10 分钟内错误率需回落至 1% 以下。"
        ),
    },
    {
        "doc_id": "sla-false-alarm",
        "title": "误报抑制与只读优先原则",
        "version": "v2026.3",
        "updated": "2026-11-20",
        "keywords": ["误报", "抖动", "自愈", "只读", "false", "alarm", "恢复", "正常", "尖刺"],
        "answer": (
            "【只读优先】实时指标已恢复正常（错误率 < 1% 且 P99 < 200ms）时，禁止发起任何高危写操作，"
            "仅归档诊断结论并记录证据链。故障应急的第一原则是「先看清、再动手」："
            "只读排查可自动执行，任何改变服务状态的写操作都必须挂起等待人工审批。"
        ),
    },
    {
        "doc_id": "sla-change-control",
        "title": "变更审批、版本绑定与幂等规范",
        "version": "v2026.3",
        "updated": "2026-11-20",
        "keywords": ["审批", "变更", "版本", "漂移", "etag", "幂等", "有效期", "idempot", "重复", "审批单"],
        "answer": (
            "【变更受控】每一项高危变更对应一张审批单，审批单必须绑定目标服务当前配置版本（ETag）与唯一幂等键。"
            "审批单有效期 15 分钟，超时自动作废；审批等待期间若目标服务配置被他人变更，"
            "该审批单立即失效（409 版本冲突），必须重新发起。"
            "同一幂等键重复提交只返回首次执行回执，严禁重复执行线上变更。"
        ),
    },
]


def _score(doc: Dict[str, Any], query: str) -> int:
    q = (query or "").lower()
    score = 0
    for kw in doc["keywords"]:
        if kw.lower() in q:
            score += 3
    for ch in set(doc["title"]):
        if ch.strip() and ch in q:
            score += 1
    return score


def search_kb(query: str, top_k: int = 2) -> Dict[str, Any]:
    ranked = sorted(KB_DOCS, key=lambda d: (_score(d, query), d["doc_id"]), reverse=True)
    hits = [d for d in ranked if _score(d, query) > 0][: max(1, int(top_k))]
    if not hits:
        hits = ranked[:1]
    sources = [
        {"doc_id": d["doc_id"], "title": d["title"], "version": d["version"], "updated": d["updated"]}
        for d in hits
    ]
    return {
        "answer": "\n\n".join(d["answer"] for d in hits),
        "sources": sources,
        "matched_by": "keyword-overlap",
        "query": query,
    }


TOOLS: List[Dict[str, Any]] = [
    {
        "name": "search_kb",
        "description": "检索企业故障分级 SLA 与应急变更规范（回滚/限流/重启/误报/审批）。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "检索关键词，如告警摘要、动作类型"},
                "top_k": {"type": "integer", "description": "返回条文数，默认 2", "minimum": 1, "maximum": 5},
            },
            "required": ["query"],
        },
    },
    {
        "name": "kb_stats",
        "description": "返回知识库文档数量与版本，用于连通性健康检查。",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def _call_tool(name: str, args: Dict[str, Any]) -> Dict[str, Any]:
    if name == "search_kb":
        query = str(args.get("query") or "")
        top_k = args.get("top_k", 2)
        try:
            top_k = max(1, min(5, int(top_k)))
        except (TypeError, ValueError):
            top_k = 2
        payload = search_kb(query, top_k)
        return {"content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}]}
    if name == "kb_stats":
        payload = {
            "documents": len(KB_DOCS),
            "version": SERVER_INFO["version"],
            "docs": [d["doc_id"] for d in KB_DOCS],
        }
        return {"content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}]}
    raise KeyError(f"未知工具: {name}")


def handle(msg: Dict[str, Any]) -> Dict[str, Any]:
    method = msg.get("method")
    req_id = msg.get("id")
    params = msg.get("params") or {}

    if req_id is None:
        return {}  # 通知无需响应

    try:
        if method == "initialize":
            requested = str(params.get("protocolVersion") or PROTOCOL_VERSION)
            version = requested if requested in SUPPORTED_VERSIONS else PROTOCOL_VERSION
            result = {
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": SERVER_INFO,
                "instructions": "企业故障分级 SLA 与应急变更规范知识库（模拟实例）。",
            }
        elif method == "tools/list":
            result = {"tools": TOOLS}
        elif method == "tools/call":
            result = _call_tool(str(params.get("name") or ""), params.get("arguments") or {})
        elif method == "ping":
            result = {}
        else:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}
    except KeyError as e:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": str(e)}}
    except Exception as e:  # 模拟器自身异常也必须以 JSON-RPC error 返回
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32603, "message": f"{type(e).__name__}: {e}"}}

    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(msg, dict):
            continue
        reply = handle(msg)
        if reply:
            sys.stdout.write(json.dumps(reply, ensure_ascii=False) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
