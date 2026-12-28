# -*- coding: utf-8 -*-
"""测试辅助：隔离的本地可控 HTTP 靶标（正常 / 超时 / 错误 / 缓慢 / 恢复）与 Webhook 接收器。"""
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List
from urllib.parse import urlsplit


class _TargetHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:  # 静默测试日志
        return

    def _handle(self, head: bool) -> None:
        state: Dict[str, Any] = self.server.state  # type: ignore[attr-defined]
        state["requests"] = int(state.get("requests") or 0) + 1
        path = urlsplit(self.path).path
        if path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/health")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        delay = float(state.get("delay") or 0)
        if delay > 0:
            time.sleep(delay)
        status = int(state.get("status") or 200)
        body = b"ok"
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(0 if head else len(body)))
        self.end_headers()
        if not head:
            try:
                self.wfile.write(body)
            except Exception:
                pass

    def do_GET(self) -> None:
        self._handle(False)

    def do_HEAD(self) -> None:
        self._handle(True)


class ControlledTarget:
    """一个只监听 127.0.0.1 随机端口的可控健康检查靶标。"""

    def __init__(self) -> None:
        self.state: Dict[str, Any] = {"status": 200, "delay": 0.0, "requests": 0}
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _TargetHandler)
        self.server.daemon_threads = True
        self.server.state = self.state  # type: ignore[attr-defined]
        self.port = self.server.server_address[1]
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/health"

    def set_mode(self, mode: str) -> None:
        if mode == "ok":
            self.state.update({"status": 200, "delay": 0.0})
        elif mode == "error":
            self.state.update({"status": 503, "delay": 0.0})
        elif mode == "timeout":
            self.state.update({"status": 200, "delay": 2.2})
        elif mode == "slow":
            self.state.update({"status": 200, "delay": 0.9})
        else:
            raise ValueError(mode)

    def requests(self) -> int:
        return int(self.state.get("requests") or 0)

    def stop(self) -> None:
        try:
            self.server.shutdown()
            self.server.server_close()
        except Exception:
            pass
        self._thread.join(timeout=2)


class _WebhookHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception:
            payload = {"raw": raw.decode("utf-8", "replace")}
        self.server.received.append(payload)  # type: ignore[attr-defined]
        body = json.dumps({"code": 0, "msg": "success"}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _OpenAIHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception:
            payload = {}
        self.server.received.append(payload)  # type: ignore[attr-defined]
        plan = {
            "root_service": "order-service",
            "diagnosis": "大模型诊断：订单服务发版后慢查询，建议回滚至上一稳定版本。",
            "proposed_action": "rollback_release",
            "proposed_args": {"service": "order-service", "target_version": "v2.4.0"},
        }
        body = json.dumps({
            "id": "chatcmpl-local-test",
            "object": "chat.completion",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": json.dumps(plan, ensure_ascii=False)}, "finish_reason": "stop"}],
        }, ensure_ascii=False).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class MiniOpenAIServer:
    """本地 OpenAI 兼容接口桩：验证模型配置真的生效，不访问外网。"""

    def __init__(self) -> None:
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _OpenAIHandler)
        self.server.daemon_threads = True
        self.server.received = []  # type: ignore[attr-defined]
        self.port = self.server.server_address[1]
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/v1"

    @property
    def received(self) -> List[Dict[str, Any]]:
        return self.server.received  # type: ignore[attr-defined]

    def stop(self) -> None:
        try:
            self.server.shutdown()
            self.server.server_close()
        except Exception:
            pass
        self._thread.join(timeout=2)


class WebhookReceiver:
    def __init__(self) -> None:
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _WebhookHandler)
        self.server.daemon_threads = True
        self.server.received = []  # type: ignore[attr-defined]
        self.port = self.server.server_address[1]
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/hook"

    @property
    def received(self) -> List[Dict[str, Any]]:
        return self.server.received  # type: ignore[attr-defined]

    def stop(self) -> None:
        try:
            self.server.shutdown()
            self.server.server_close()
        except Exception:
            pass
        self._thread.join(timeout=2)
