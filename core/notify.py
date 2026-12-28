# -*- coding: utf-8 -*-
"""通知渠道：飞书群机器人 Webhook（管理员通过环境变量 OPS_FEISHU_WEBHOOK 预配置）。

- Webhook 地址只从环境变量读取，不落库、不回显、不写审计；
- 是否启用由系统设置 notifications.feishu_enabled 控制，修改即时生效；
- 发送失败只记录脱敏审计，不影响监测、诊断、审批主链路。
"""
import os
from datetime import datetime, timezone
from threading import Lock
from typing import Any, Dict, List, Optional

import httpx


class Notifier:
    def __init__(self, store: Any) -> None:
        self.store = store
        self._lock = Lock()
        self.last_result: Dict[str, Any] = {}

    @staticmethod
    def webhook_url() -> str:
        return (os.environ.get("OPS_FEISHU_WEBHOOK") or "").strip()

    def configured(self) -> bool:
        url = self.webhook_url()
        return url.startswith("http://") or url.startswith("https://")

    def enabled(self) -> bool:
        try:
            return bool(self.store.get_setting("notifications", "feishu_enabled"))
        except Exception:
            return False

    def status(self) -> Dict[str, Any]:
        return {
            "channel": "feishu",
            "configured": self.configured(),
            "enabled": self.enabled(),
            "env_var": "OPS_FEISHU_WEBHOOK",
            "last_result": dict(self.last_result),
        }

    def send(
        self,
        title: str,
        lines: Optional[List[str]] = None,
        *,
        event: str = "",
        environment: str = "real",
        force: bool = False,
    ) -> Dict[str, Any]:
        if not force and not self.enabled():
            return {"ok": False, "skipped": True, "reason": "通知渠道未启用"}
        url = self.webhook_url()
        if not (url.startswith("http://") or url.startswith("https://")):
            return {"ok": False, "skipped": True, "reason": "管理员尚未配置飞书 Webhook（环境变量 OPS_FEISHU_WEBHOOK）"}
        env_label = {"real": "真实监测", "sandbox": "故障演练", "system": "系统"}.get(environment, environment)
        body_lines = [f"【值守 OpsCopilot】{title}", f"来源：{env_label}"]
        for line in lines or []:
            if line:
                body_lines.append(str(line))
        text = "\n".join(body_lines)[:1800]
        result: Dict[str, Any] = {"ok": False, "title": title, "event": event}
        try:
            resp = httpx.post(
                url,
                json={"msg_type": "text", "content": {"text": text}},
                timeout=3.0,
                trust_env=False,
            )
            data: Any = None
            try:
                data = resp.json()
            except Exception:
                data = None
            code = None
            if isinstance(data, dict):
                code = data.get("code", data.get("StatusCode"))
            if resp.status_code == 200 and (code in (0, None)):
                result = {"ok": True, "title": title, "event": event, "http_status": resp.status_code}
            else:
                result = {
                    "ok": False, "title": title, "event": event,
                    "error": f"HTTP {resp.status_code}，响应码 {code if code is not None else '未知'}",
                }
        except Exception as e:  # 通知失败不影响主链路
            result = {"ok": False, "title": title, "event": event, "error": f"{type(e).__name__}: {str(e)[:120]}"}
        result["at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._lock:
            self.last_result = dict(result)
        try:
            self.store.append_audit(
                actor="通知系统", role="system",
                event="notification_sent" if result.get("ok") else "notification_failed",
                detail={"channel": "feishu", "event": event, "title": title, "ok": bool(result.get("ok")), "error": result.get("error", "")},
                environment="system",
            )
        except Exception:
            pass
        return result
