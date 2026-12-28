# -*- coding: utf-8 -*-
"""系统设置：默认值、校验规则与运行时生效钩子。

只暴露真实生效的设置项；每项都有持久化（SQLite settings 表）与运行时应用逻辑。
密钥类配置（大模型 API Key、MCP Token、飞书 Webhook）不在此存储，只从环境变量读取。
"""
import os
from copy import deepcopy
from typing import Any, Dict, List, Tuple

DEFAULTS: Dict[str, Dict[str, Any]] = {
    "general": {"home_view": "overview", "time_display": "local", "retention_days": 7},
    "monitoring": {
        "interval_seconds": 30,
        "timeout_ms": 5000,
        "failure_threshold": 3,
        "recovery_threshold": 2,
        "latency_threshold_ms": 800,
    },
    "model": {"mode": "rule", "base_url": "https://api.openai.com/v1", "model": "gpt-4o-mini"},
    "mcp": {"mode": "off", "endpoint": ""},
    "approval": {"ttl_seconds": 900},
    "notifications": {"feishu_enabled": False},
}

HOME_VIEWS = {"overview", "monitor", "incidents"}
TIME_DISPLAY = {"local", "utc"}
MODEL_MODES = {"rule", "llm"}


class SettingsError(ValueError):
    pass


def _as_int(section: str, key: str, value: Any, lo: int, hi: int) -> int:
    if isinstance(value, bool):
        raise SettingsError(f"{section}.{key} 必须是整数")
    try:
        num = int(str(value).strip())
    except (TypeError, ValueError):
        raise SettingsError(f"{section}.{key} 必须是整数")
    if not lo <= num <= hi:
        raise SettingsError(f"{section}.{key} 必须在 {lo} ~ {hi} 之间")
    return num


def _as_bool(section: str, key: str, value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in ("true", "false", "1", "0", "on", "off"):
        return value.strip().lower() in ("true", "1", "on")
    raise SettingsError(f"{section}.{key} 必须是布尔值")


def validate_section(section: str, values: Dict[str, Any], *, allow_mcp: bool = False) -> Dict[str, Any]:
    """校验并归一化某一类设置；只接受该分类已定义的键，未知键一律拒绝。"""
    if section not in DEFAULTS:
        raise SettingsError(f"未知设置分类: {section}")
    if not isinstance(values, dict):
        raise SettingsError("设置内容必须是键值对象")
    defaults = DEFAULTS[section]
    unknown = [k for k in values if k not in defaults]
    if unknown:
        raise SettingsError(f"{section} 不接受设置项: {', '.join(unknown)}")
    out: Dict[str, Any] = {}
    for key, raw in values.items():
        if section == "general":
            if key == "home_view":
                if raw not in HOME_VIEWS:
                    raise SettingsError("默认首页只能是运行概览 / 服务监测 / 故障事件")
                out[key] = raw
            elif key == "time_display":
                if raw not in TIME_DISPLAY:
                    raise SettingsError("时间显示只能是浏览器本地时间或 UTC")
                out[key] = raw
            elif key == "retention_days":
                out[key] = _as_int(section, key, raw, 1, 90)
        elif section == "monitoring":
            bounds = {
                "interval_seconds": (1, 3600),
                "timeout_ms": (100, 60000),
                "failure_threshold": (1, 10),
                "recovery_threshold": (1, 10),
                "latency_threshold_ms": (50, 60000),
            }
            lo, hi = bounds[key]
            out[key] = _as_int(section, key, raw, lo, hi)
        elif section == "model":
            if key == "mode":
                if raw not in MODEL_MODES:
                    raise SettingsError("诊断模式只能是离线规则诊断或大模型诊断")
                out[key] = raw
            elif key == "base_url":
                url = str(raw or "").strip()
                if len(url) > 300 or not (url.startswith("http://") or url.startswith("https://")):
                    raise SettingsError("模型服务地址必须以 http:// 或 https:// 开头")
                out[key] = url
            elif key == "model":
                name = str(raw or "").strip()
                if not name or len(name) > 120:
                    raise SettingsError("模型名称不能为空且不超过 120 个字符")
                out[key] = name
        elif section == "mcp":
            if not allow_mcp:
                raise SettingsError("知识库连接请通过连接测试接口保存")
            if key == "mode":
                if raw not in ("off", "demo", "http", "stdio"):
                    raise SettingsError("知识库连接模式非法")
                out[key] = raw
            elif key == "endpoint":
                ep = str(raw or "").strip()
                if len(ep) > 500:
                    raise SettingsError("服务地址过长")
                out[key] = ep
        elif section == "approval":
            if key == "ttl_seconds":
                out[key] = _as_int(section, key, raw, 30, 86400)
        elif section == "notifications":
            if key == "feishu_enabled":
                out[key] = _as_bool(section, key, raw)
    return out


def merged_settings(stored: Dict[str, Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    out = deepcopy(DEFAULTS)
    for section, values in (stored or {}).items():
        if section in out and isinstance(values, dict):
            for k, v in values.items():
                if k in out[section]:
                    out[section][k] = v
    return out


def secrets_status() -> Dict[str, bool]:
    """只报告密钥类环境变量是否已配置，绝不返回内容。"""
    return {
        "llm_api_key": bool((os.environ.get("OPS_LLM_API_KEY") or "").strip()),
        "mcp_token": bool((os.environ.get("YANJU_MCP_TOKEN") or "").strip()),
        "mcp_stdio_configured": bool((os.environ.get("YANJU_MCP_CMD") or "").strip()),
        "feishu_webhook": bool((os.environ.get("OPS_FEISHU_WEBHOOK") or "").strip()),
        "monitor_allow_private": (os.environ.get("OPS_MONITOR_ALLOW_PRIVATE") or "").strip().lower() in ("1", "true", "yes", "on"),
    }
