# -*- coding: utf-8 -*-
"""最小可用的 MCP（Model Context Protocol）客户端。

只实现值守场景真正需要的三个动作：`initialize` / `tools/list` / `tools/call`，
但严格遵循 JSON-RPC 2.0 与 MCP 的初始化握手顺序，因此既能对接内置模拟服务，
也能直接对接任何符合规范的「言据」MCP Server（stdio 或 Streamable HTTP）。

支持两种传输：
- stdio：`YANJU_MCP_CMD="python -u -m mcp_servers.yanju_mock"`，按行分隔 JSON-RPC；
- HTTP：`YANJU_MCP_URL="http://127.0.0.1:8848/mcp"`，POST JSON-RPC，兼容 SSE 响应与 `mcp-session-id`。

所有失败都以 MCPError 抛出，由调用方降级到内置规范，绝不让规范检索拖垮故障应急主链路。
"""
import json
import os
import queue
import shlex
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

PROTOCOL_VERSION = "2025-06-18"
CLIENT_INFO = {"name": "ops-copilot", "version": "0.2.0"}
DEFAULT_TIMEOUT = 3.0


class MCPError(RuntimeError):
    """MCP 通信或服务端错误。"""


class _StdioTransport:
    """按行分隔 JSON-RPC 的 stdio 传输，带读线程与超时，避免子进程卡死主线程。"""

    def __init__(self, argv: List[str], cwd: Optional[str] = None) -> None:
        creationflags = 0
        if os.name == "nt":
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        self._proc = subprocess.Popen(
            argv,
            cwd=cwd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            creationflags=creationflags,
        )
        self._queue: "queue.Queue[Optional[str]]" = queue.Queue()
        self._lock = threading.RLock()
        self._stderr: List[str] = []
        threading.Thread(target=self._read_stdout, daemon=True).start()
        threading.Thread(target=self._read_stderr, daemon=True).start()

    def _read_stdout(self) -> None:
        try:
            assert self._proc.stdout is not None
            for line in self._proc.stdout:
                self._queue.put(line)
        except Exception:
            pass
        finally:
            self._queue.put(None)

    def _read_stderr(self) -> None:
        try:
            assert self._proc.stderr is not None
            for line in self._proc.stderr:
                if len(self._stderr) < 50:
                    self._stderr.append(line.rstrip())
        except Exception:
            pass

    def send(self, payload: Dict[str, Any]) -> None:
        try:
            assert self._proc.stdin is not None
            self._proc.stdin.write(json.dumps(payload, ensure_ascii=False) + "\n")
            self._proc.stdin.flush()
        except Exception as e:  # 子进程已退出 / 管道关闭
            raise MCPError(f"stdio 写入失败: {e}") from e

    def recv(self, deadline: float, expect_id: Optional[int]) -> Dict[str, Any]:
        while True:
            remain = deadline - time.monotonic()
            if remain <= 0:
                raise MCPError("等待 MCP 响应超时")
            try:
                line = self._queue.get(timeout=remain)
            except queue.Empty:
                raise MCPError("等待 MCP 响应超时")
            if line is None:
                detail = "；".join(self._stderr[-3:]) if self._stderr else "无 stderr 输出"
                raise MCPError(f"MCP 子进程已退出（{detail}）")
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue  # 服务端日志混入 stdout 时忽略非 JSON 行
            if expect_id is not None and msg.get("id") != expect_id:
                continue  # 跳过通知或其他请求的响应
            return msg

    @property
    def alive(self) -> bool:
        return self._proc.poll() is None

    def close(self) -> None:
        try:
            if self._proc.stdin:
                self._proc.stdin.close()
        except Exception:
            pass
        try:
            self._proc.terminate()
            self._proc.wait(timeout=2)
        except Exception:
            try:
                self._proc.kill()
            except Exception:
                pass


class _HttpTransport:
    """Streamable HTTP 传输：POST JSON-RPC，兼容 application/json 与 text/event-stream 响应。"""

    def __init__(self, url: str, headers: Optional[Dict[str, str]] = None) -> None:
        import httpx  # 延迟导入：只有启用 HTTP 传输时才需要

        self._url = url
        self._httpx = httpx
        self._headers = {"Accept": "application/json, text/event-stream", **(headers or {})}
        self._session_id: Optional[str] = None
        self._client = httpx.Client(timeout=DEFAULT_TIMEOUT)

    def send(self, payload: Dict[str, Any]) -> None:
        self._pending = payload

    def recv(self, deadline: float, expect_id: Optional[int]) -> Dict[str, Any]:
        payload = getattr(self, "_pending", None)
        if payload is None:
            raise MCPError("HTTP 传输缺少请求体")
        headers = dict(self._headers)
        if self._session_id:
            headers["mcp-session-id"] = self._session_id
        remain = max(1.0, deadline - time.monotonic())
        try:
            resp = self._client.post(self._url, json=payload, headers=headers, timeout=remain)
        except Exception as e:
            raise MCPError(f"HTTP 请求失败: {e}") from e
        sid = resp.headers.get("mcp-session-id")
        if sid:
            self._session_id = sid
        if resp.status_code >= 400:
            raise MCPError(f"HTTP {resp.status_code}: {resp.text[:200]}")
        ctype = resp.headers.get("content-type", "")
        if "text/event-stream" in ctype:
            for line in resp.text.splitlines():
                line = line.strip()
                if not line.startswith("data:"):
                    continue
                try:
                    msg = json.loads(line[5:].strip())
                except json.JSONDecodeError:
                    continue
                if expect_id is None or msg.get("id") == expect_id:
                    return msg
            raise MCPError("SSE 响应中未找到匹配的 JSON-RPC 结果")
        try:
            return resp.json()
        except Exception as e:
            raise MCPError(f"HTTP 响应不是合法 JSON: {e}") from e

    @property
    def alive(self) -> bool:
        return True

    def close(self) -> None:
        try:
            self._client.close()
        except Exception:
            pass


class MCPClient:
    """面向单个 MCP Server 的轻量客户端；线程安全，可被多次复用。"""

    def __init__(self, transport: Any, label: str = "mcp") -> None:
        self._transport = transport
        self.label = label
        self._lock = threading.RLock()
        self._next_id = 0
        self._initialized = False
        self.server_info: Dict[str, Any] = {}

    # ---- 构造 ----

    @classmethod
    def from_env(cls, repo_root: Optional[Path] = None) -> Optional["MCPClient"]:
        """按环境变量构造客户端；未配置返回 None（调用方回退内置规范）。"""
        url = (os.environ.get("YANJU_MCP_URL") or "").strip()
        if url:
            token = (os.environ.get("YANJU_MCP_TOKEN") or "").strip()
            return cls.http(url, token=token)
        cmd = (os.environ.get("YANJU_MCP_CMD") or "").strip()
        demo = (os.environ.get("OPS_MCP_DEMO") or "").strip().lower() in ("1", "true", "yes")
        if not cmd and demo:
            cmd = f'"{sys.executable}" -u -m mcp_servers.yanju_mock'
        if not cmd:
            return None
        argv = shlex.split(cmd, posix=(os.name != "nt"))
        if os.name == "nt":
            # Windows 下 shlex(posix=False) 会保留引号，逐项剥离
            argv = [a[1:-1] if len(a) > 1 and a[0] == a[-1] == '"' else a for a in argv]
        return cls.stdio(argv, cwd=str(repo_root) if repo_root else None)

    @classmethod
    def http(cls, url: str, token: str = "") -> "MCPClient":
        headers: Dict[str, str] = {}
        t = (token or "").strip()
        if t:
            headers["Authorization"] = f"Bearer {t}"
            headers["X-Access-Token"] = t
            headers["X-API-Key"] = t
        return cls(_HttpTransport(url, headers=headers), label=f"http:{url}")

    @classmethod
    def stdio(cls, argv: List[str], cwd: Optional[str] = None) -> "MCPClient":
        return cls(_StdioTransport(argv, cwd=cwd), label="stdio:" + " ".join(argv))

    # ---- 协议 ----

    def _rpc(self, method: str, params: Optional[Dict[str, Any]], timeout: float = DEFAULT_TIMEOUT) -> Dict[str, Any]:
        with self._lock:
            self._next_id += 1
            req_id = self._next_id
            self._transport.send({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}})
            msg = self._transport.recv(time.monotonic() + timeout, expect_id=req_id)
        if "error" in msg:
            err = msg["error"] or {}
            raise MCPError(f"{err.get('message') or err.get('code') or 'MCP 服务端返回错误'}")
        result = msg.get("result")
        return result if isinstance(result, dict) else {}

    def _notify(self, method: str, params: Optional[Dict[str, Any]] = None) -> None:
        with self._lock:
            self._transport.send({"jsonrpc": "2.0", "method": method, "params": params or {}})

    def initialize(self) -> Dict[str, Any]:
        result = self._rpc("initialize", {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": CLIENT_INFO,
        })
        self._notify("notifications/initialized")
        self._initialized = True
        self.server_info = result.get("serverInfo") or {}
        return result

    def list_tools(self) -> List[Dict[str, Any]]:
        if not self._initialized:
            self.initialize()
        result = self._rpc("tools/list", {})
        tools = result.get("tools") or []
        return [t for t in tools if isinstance(t, dict)]

    def call_tool(self, name: str, arguments: Dict[str, Any], timeout: float = DEFAULT_TIMEOUT) -> Dict[str, Any]:
        if not self._initialized:
            self.initialize()
        return self._rpc("tools/call", {"name": name, "arguments": arguments}, timeout=timeout)

    @property
    def alive(self) -> bool:
        return bool(self._transport.alive)

    def close(self) -> None:
        try:
            self._transport.close()
        except Exception:
            pass
