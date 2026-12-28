# -*- coding: utf-8 -*-
"""双模式故障规划器：默认离线确定性规则引擎 + 可选 OpenAI 兼容 LLM 规划器（异常自动降级）。"""
import json
import os
import re
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional

ALLOWED_ACTIONS = {"rollback_release", "set_rate_limit", "restart_service", "none"}
DEFAULT_LLM_BASE_URL = "https://api.openai.com/v1"
DEFAULT_LLM_MODEL = "gpt-4o-mini"
DEFAULT_LLM_TIMEOUT = 10.0

# 运行时配置覆盖（由系统设置 model 分类持久化后应用；为 None 时沿用环境变量，保持单测隔离）
_RUNTIME_CONFIG: Optional[Dict[str, Any]] = None


def set_runtime_config(cfg: Optional[Dict[str, Any]]) -> None:
    global _RUNTIME_CONFIG
    _RUNTIME_CONFIG = dict(cfg) if cfg is not None else None


def runtime_config() -> Optional[Dict[str, Any]]:
    return dict(_RUNTIME_CONFIG) if _RUNTIME_CONFIG is not None else None


def planner_status() -> Dict[str, Any]:
    """返回当前规划器模式与配置状态（不泄露密钥）。"""
    api_key = (os.environ.get("OPS_LLM_API_KEY") or "").strip()
    if _RUNTIME_CONFIG is not None:
        requested = str(_RUNTIME_CONFIG.get("mode") or "rule").strip().lower()
        model_name = str(_RUNTIME_CONFIG.get("model") or DEFAULT_LLM_MODEL).strip()
        base_url = str(_RUNTIME_CONFIG.get("base_url") or DEFAULT_LLM_BASE_URL).strip()
        use_llm = bool(api_key) and requested == "llm"
        mode = "llm" if use_llm else "rule"
        if requested == "llm" and not api_key:
            mode = "rule"
    else:
        mode_env = (os.environ.get("OPS_LLM_MODE") or "").strip().lower()
        use_llm = bool(api_key) and mode_env != "rule"
        requested = "llm" if use_llm else "rule"
        model_name = (os.environ.get("OPS_LLM_MODEL") or DEFAULT_LLM_MODEL).strip() if use_llm else "deterministic-rule-v1"
        base_url = (os.environ.get("OPS_LLM_BASE_URL") or DEFAULT_LLM_BASE_URL).strip() if use_llm else ""
        mode = "llm" if use_llm else "rule"
    return {
        "mode": mode,
        "requested_mode": requested,
        "configured": bool(api_key),
        "key_configured": bool(api_key),
        "model": model_name if (use_llm or _RUNTIME_CONFIG is not None) else "deterministic-rule-v1",
        "base_url": base_url,
        "degrade_reason": "未配置环境变量 OPS_LLM_API_KEY，已使用离线规则诊断" if (requested == "llm" and not api_key) else "",
        "provider": "openai-compatible",
    }


def test_llm_connection(
    llm_caller: Optional[Callable[..., str]] = None,
    base_url: Optional[str] = None,
    model: Optional[str] = None,
) -> Dict[str, Any]:
    """用一次最小请求测试模型服务连通性；密钥只来自环境变量。可传入表单里尚未保存的地址与模型。"""
    import time as _time

    api_key = (os.environ.get("OPS_LLM_API_KEY") or "").strip()
    if not api_key:
        return {"ok": False, "error": "未配置环境变量 OPS_LLM_API_KEY，无法调用大模型", "model": "", "latency_ms": 0}
    cfg = _RUNTIME_CONFIG or {}
    base_url = str(base_url or cfg.get("base_url") or os.environ.get("OPS_LLM_BASE_URL") or DEFAULT_LLM_BASE_URL).strip()
    model = str(model or cfg.get("model") or os.environ.get("OPS_LLM_MODEL") or DEFAULT_LLM_MODEL).strip()
    if not (base_url.startswith("http://") or base_url.startswith("https://")):
        return {"ok": False, "error": "模型服务地址必须以 http:// 或 https:// 开头", "model": model, "latency_ms": 0}
    caller = llm_caller or _call_openai_compat
    started = _time.perf_counter()
    try:
        raw = caller("你是连通性测试助手，只输出 JSON。", '请原样返回 JSON：{"ok": true}', api_key, base_url, model, 8.0)
        elapsed = int((_time.perf_counter() - started) * 1000)
        if raw is None:
            raise ValueError("模型返回空响应")
        return {"ok": True, "model": model, "base_url": base_url, "latency_ms": elapsed, "message": "模型服务连接成功"}
    except Exception as e:  # 不泄露密钥或请求头
        return {"ok": False, "model": model, "base_url": base_url, "latency_ms": int((_time.perf_counter() - started) * 1000),
                "error": f"{type(e).__name__}: {str(e)[:160]}"}


def deterministic_plan(alert_service: str, evidence: Dict[str, Any]) -> Dict[str, Any]:
    """确定性根因定位与变更决策器（零 API Key 离线 100% 可复现）。"""
    services_metrics: Dict[str, Dict[str, Any]] = evidence.get("metrics") or {}
    services_logs: Dict[str, List[Dict[str, Any]]] = evidence.get("logs") or {}
    services_deploys: Dict[str, List[Dict[str, Any]]] = evidence.get("deployments") or {}

    candidates = [alert_service] + [
        s for s in services_metrics.keys() if s != alert_service
    ]
    critical_downstreams = [
        s for s in candidates
        if s != alert_service and services_metrics.get(s, {}).get("status") == "critical"
    ]
    root = critical_downstreams[0] if critical_downstreams else alert_service
    m = services_metrics.get(root) or {}
    logs_text = " ".join(str(x.get("msg") or "") for x in (services_logs.get(root) or [])).lower()
    deploys = services_deploys.get(root) or []
    latest_deploy = deploys[0] if deploys else {}

    if m.get("status") == "healthy" and float(m.get("error_rate_pct", 0)) < 1.0 and int(m.get("p99_ms", 0)) < 200:
        return {
            "root_service": root,
            "diagnosis": f"{root} 当前实时指标正常（错误率 {m.get('error_rate_pct')}%、P99 {m.get('p99_ms')}ms），判定为短暂抖动已自愈，无需发起高危变更。",
            "proposed_action": "none",
            "proposed_args": {},
            "planner_source": "rule",
        }

    if int(m.get("qps", 0)) >= 3000 or "traffic spike" in logs_text or "rate_limit_qps" in logs_text:
        return {
            "root_service": root,
            "diagnosis": f"{root} 遭遇突发流量洪峰（当前 QPS={m.get('qps')}，限流阈值={m.get('rate_limit_qps')}），导致 P99 飙升至 {m.get('p99_ms')}ms；建议立即下调限流阈值至 1500 QPS 保护上游。",
            "proposed_action": "set_rate_limit",
            "proposed_args": {"service": root, "max_qps": 1500},
            "planner_source": "rule",
        }

    if "after release" in logs_text or (
        latest_deploy.get("version") == m.get("current_version")
        and m.get("previous_version")
        and ("timeout" in logs_text or "full table scan" in logs_text or "500" in logs_text)
        and "connection pool exhausted" not in logs_text
        and "outofmemory" not in logs_text
    ):
        target_v = str(m.get("previous_version") or "v1.0.0")
        cascade_note = (
            f"（告警虽出现在 {alert_service}，但追踪下游依赖发现根因为 {root}）"
            if root != alert_service else ""
        )
        return {
            "root_service": root,
            "diagnosis": (
                f"{root} 发布 {m.get('current_version')}（{latest_deploy.get('note', '近期变更')}）后错误率飙升至 "
                f"{m.get('error_rate_pct')}%、P99 {m.get('p99_ms')}ms{cascade_note}；建议回滚至上一稳定版本 {target_v}。"
            ),
            "proposed_action": "rollback_release",
            "proposed_args": {"service": root, "target_version": target_v},
            "planner_source": "rule",
        }

    if (
        float(m.get("cpu_pct", 0)) >= 90.0
        or float(m.get("db_conn_pct", 0)) >= 92.0
        or "outofmemory" in logs_text
        or "connection pool exhausted" in logs_text
    ):
        reason = "内存泄漏与 FullGC 频发" if float(m.get("cpu_pct", 0)) >= 90.0 else "数据库连接池泄漏耗尽"
        return {
            "root_service": root,
            "diagnosis": f"{root} 出现{reason}（CPU={m.get('cpu_pct')}%，连接池={m.get('db_conn_pct')}%，近期无代码发布），建议执行滚动重启释放资源。",
            "proposed_action": "restart_service",
            "proposed_args": {"service": root},
            "planner_source": "rule",
        }

    return {
        "root_service": root,
        "diagnosis": f"{root} 存在性能波动，暂未命中自动变更规则，建议人工持续观察。",
        "proposed_action": "none",
        "proposed_args": {},
        "planner_source": "rule",
    }


def _extract_json_obj(text: str) -> Dict[str, Any]:
    s = (text or "").strip()
    m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", s, re.S)
    if m:
        s = m.group(1)
    start = s.find("{")
    end = s.rfind("}")
    if start != -1 and end > start:
        s = s[start:end + 1]
    parsed = json.loads(s)
    if not isinstance(parsed, dict):
        raise ValueError("LLM 输出不是 JSON 对象")
    return parsed


def _call_openai_compat(
    system_prompt: str,
    user_prompt: str,
    api_key: str,
    base_url: str,
    model: str,
    timeout: float,
) -> str:
    endpoint = base_url.rstrip("/") + "/chat/completions"
    body = json.dumps({
        "model": model,
        "temperature": 0.0,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
    }, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8", errors="replace"))
    choices = data.get("choices") or []
    if not choices:
        raise ValueError("LLM 响应缺少 choices")
    msg = choices[0].get("message") or {}
    return str(msg.get("content") or "")


def plan_incident(
    alert_service: str,
    alert_message: str,
    evidence: Dict[str, Any],
    visible_tools: List[str],
    llm_caller: Optional[Callable[[str, str, str, str, str, float], str]] = None,
) -> Dict[str, Any]:
    """统一规划入口：已配置 LLM Key 时调用大模型，否则或异常时自动降级确定性规则引擎。"""
    st = planner_status()
    if st["mode"] != "llm":
        return deterministic_plan(alert_service, evidence)

    api_key = (os.environ.get("OPS_LLM_API_KEY") or "").strip()
    base_url = st["base_url"]
    model = st["model"]
    try:
        timeout = float(os.environ.get("OPS_LLM_TIMEOUT", str(DEFAULT_LLM_TIMEOUT)))
    except ValueError:
        timeout = DEFAULT_LLM_TIMEOUT

    write_tools = [t for t in visible_tools if t in ("rollback_release", "set_rate_limit", "restart_service")]
    system_prompt = (
        "你是企业级运维应急 Agent「值守（OpsCopilot）」。"
        "请根据提供的微服务实时指标、错误日志、发布记录与应急规范，定位真正根因服务并给出受控变更建议。\n"
        "严格输出 JSON 对象，包含字段：\n"
        "- root_service: string（真正异常的根因服务名）\n"
        "- diagnosis: string（简洁中文根因分析与建议）\n"
        f"- proposed_action: string（仅限 {sorted(set(write_tools) | {'none'})} 之一；无权或无需变更时填 \"none\"）\n"
        "- proposed_args: object（rollback_release 需 {service, target_version}；set_rate_limit 需 {service, max_qps}；restart_service 需 {service}；none 填 {}）"
    )
    user_prompt = json.dumps({
        "alert_service": alert_service,
        "alert_message": alert_message,
        "visible_write_tools": write_tools,
        "evidence": evidence,
    }, ensure_ascii=False)

    caller = llm_caller or _call_openai_compat
    try:
        raw = caller(system_prompt, user_prompt, api_key, base_url, model, timeout)
        parsed = _extract_json_obj(raw)
        action = str(parsed.get("proposed_action") or "none").strip()
        if action not in ALLOWED_ACTIONS:
            raise ValueError(f"LLM 返回非法动作: {action}")
        root = str(parsed.get("root_service") or alert_service).strip()
        diagnosis = str(parsed.get("diagnosis") or "").strip()
        if not diagnosis:
            raise ValueError("LLM 返回空诊断结论")
        args = parsed.get("proposed_args")
        if not isinstance(args, dict):
            args = {}
        return {
            "root_service": root,
            "diagnosis": diagnosis,
            "proposed_action": action,
            "proposed_args": args,
            "planner_source": f"llm:{model}",
        }
    except Exception as e:
        fallback = deterministic_plan(alert_service, evidence)
        fallback["planner_source"] = "rule_fallback"
        fallback["fallback_reason"] = f"{type(e).__name__}: {e}"
        return fallback
