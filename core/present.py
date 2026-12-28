# -*- coding: utf-8 -*-
"""后端展示层：把状态码、工具名、服务名、审计事件翻译为自然中文，并做敏感字段脱敏。

界面只消费这里输出的 summary / label，不直接铺开 JSON 或后端变量名。
"""
import re
from typing import Any, Dict, List, Optional

from core.lifecycle import LIFECYCLE_LABELS, lifecycle_label

SANDBOX_SERVICE_CN = {
    "gateway-api": "网关服务",
    "order-service": "订单服务",
    "payment-service": "支付服务",
    "search-service": "检索服务",
}

TOOL_LABELS = {
    "rollback_release": "回滚版本",
    "set_rate_limit": "调整限流",
    "restart_service": "滚动重启",
    "none": "无需变更",
    "get_metrics": "查询服务指标",
    "query_logs": "查询运行日志",
    "get_deploy_history": "查询发布记录",
    "query_runbook": "检索应急规范",
}

ENVIRONMENT_LABELS = {"real": "真实监测", "sandbox": "故障演练", "system": "系统"}

ROLE_LABELS = {
    "intern": "实习研发（只读）",
    "sre": "值班 SRE",
    "admin": "值班负责人",
    "system": "系统",
    "simulator": "演练系统",
}

ACTOR_LABELS = {
    "sre-user": "值班 SRE",
    "admin-user": "值班负责人",
    "intern-user": "实习研发",
    "oncall-sre": "值班 SRE",
    "sre": "值班 SRE",
    "admin": "值班负责人",
    "intern": "实习研发",
    "system": "值守系统",
    "simulator": "演练系统",
    "external-sre": "外部值班员",
    "ops-copilot": "值守系统",
    "operator": "运维操作员",
    "monitoring": "监测系统",
    "监测系统": "监测系统",
    "通知系统": "通知系统",
    "系统": "值守系统",
}

APPROVAL_STATUS_LABELS = {
    "pending": "待审批",
    "deciding": "审批中",
    "executed": "已执行",
    "rejected": "已拒绝",
    "expired_version": "版本冲突",
    "expired_timeout": "已超时",
    "failed": "执行失败",
}

APPROVAL_CATEGORIES = {
    "pending": "pending",
    "deciding": "pending",
    "executed": "executed",
    "rejected": "rejected",
    "expired_timeout": "expired",
    "expired_version": "version_conflict",
    "failed": "failed",
}

APPROVAL_CATEGORY_LABELS = {
    "pending": "待审批",
    "executed": "已执行",
    "rejected": "已拒绝",
    "expired": "已超时",
    "version_conflict": "版本冲突",
    "failed": "执行失败",
}

SEVERITY_LABELS = {"P0": "P0 · 紧急", "P1": "P1 · 严重", "P2": "P2 · 一般", "P3": "P3 · 提示"}


def svc_cn(name: Any) -> str:
    text = str(name or "")
    return SANDBOX_SERVICE_CN.get(text, text or "未知服务")


def tool_cn(name: Any) -> str:
    text = str(name or "")
    return TOOL_LABELS.get(text, text or "未知操作")


def env_label(env: Any) -> str:
    return ENVIRONMENT_LABELS.get(str(env or "sandbox"), str(env or ""))


def actor_label(actor: Any, role: Any = "") -> str:
    a = str(actor or "")
    if a in ACTOR_LABELS:
        return ACTOR_LABELS[a]
    if a and not re.search(r"[\u4e00-\u9fff]", a) and a.endswith("-user"):
        return a.replace("-user", "")
    return a or ACTOR_LABELS.get(str(role or ""), str(role or "系统"))


def severity_label(code: Any) -> str:
    return SEVERITY_LABELS.get(str(code or ""), str(code or "未分级"))


def approval_status_label(apr: Dict[str, Any]) -> str:
    st = str(apr.get("status") or "")
    receipt = apr.get("receipt") or {}
    if st == "failed":
        code = receipt.get("code") or ""
        if code == "sandbox_reset":
            return "演练重置失效"
        if code == "graph_state_lost":
            return "检查点失效"
        if code == "approval_expired":
            return "已超时"
    return APPROVAL_STATUS_LABELS.get(st, st or "未知")


def present_approval(store: Any, apr: Dict[str, Any], incident: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """为审批单补充中文标签、变更差异、影响说明与风险说明（不修改原记录）。"""
    out = dict(apr)
    inc = incident if incident is not None else (store.get_incident(apr.get("incident_id", "")) or {})
    evidence = inc.get("evidence") or {}
    metrics = evidence.get("metrics") or {}
    root_svc = inc.get("root_service") or apr.get("service") or ""
    metric = metrics.get(root_svc) or metrics.get(apr.get("service")) or {}
    tool = str(apr.get("tool_name") or "")
    args = apr.get("tool_args") or {}
    svc = str(apr.get("service") or args.get("service") or "")
    receipt = apr.get("receipt") or {}
    execution = receipt.get("execution") or {}

    if tool == "rollback_release":
        target = execution.get("to_version") or args.get("target_version") or "上一稳定版本"
        current = execution.get("from_version") or metric.get("current_version")
        diff = f"{current} → {target}" if current and current != target else f"回滚至 {target}"
        impact = "将服务切回稳定版本，回滚后由监控复检错误率与延迟是否恢复。"
        risk = "高风险：切换线上运行版本，影响该服务全部流量。"
    elif tool == "set_rate_limit":
        to_qps = execution.get("to_qps") or args.get("max_qps")
        from_qps = execution.get("from_qps") if execution.get("from_qps") is not None else metric.get("rate_limit_qps")
        diff = f"限流阈值 {from_qps if from_qps is not None else '当前值'} → {to_qps} QPS"
        impact = "下调限流阈值会主动丢弃超出部分的请求，以保护服务与下游不被流量打满。"
        risk = "中风险：被限流的请求将直接失败或降级。"
    elif tool == "restart_service":
        diff = "滚动重启实例，释放异常内存与连接池"
        impact = "逐批重启实例以释放内存与数据库连接，重启期间在途请求可能失败。"
        risk = "高风险：重启会造成实例短暂不可用。"
    else:
        diff = "未知变更"
        impact = ""
        risk = ""

    st = str(apr.get("status") or "")
    out.update({
        "status_label": approval_status_label(apr),
        "category": APPROVAL_CATEGORIES.get(st, "failed"),
        "category_label": APPROVAL_CATEGORY_LABELS.get(APPROVAL_CATEGORIES.get(st, "failed"), "其他"),
        "tool_label": tool_cn(tool),
        "service_label": svc_cn(svc),
        "service_name": svc_cn(svc),
        "change_summary": diff,
        "impact_text": impact,
        "risk_text": risk,
        "incident_title": inc.get("title") or inc.get("diagnosis") or apr.get("incident_id"),
        "incident_environment": inc.get("environment") or "sandbox",
        "incident_lifecycle": inc.get("lifecycle") or "",
        "incident_lifecycle_label": lifecycle_label(inc.get("lifecycle") or ""),
        "decision_note_label": humanize_text(apr.get("decision_note") or ""),
        "receipt_code": receipt.get("code") or "",
        "receipt_message_label": humanize_text(receipt.get("message") or ""),
    })
    return out


def present_incident_brief(inc: Dict[str, Any]) -> Dict[str, Any]:
    lc = inc.get("lifecycle") or ""
    return {
        "id": inc.get("id"),
        "title": inc.get("title") or f"{svc_cn(inc.get('alert_service'))} 故障事件",
        "severity": inc.get("severity") or "",
        "severity_label": severity_label(inc.get("severity")),
        "service_id": inc.get("service_id") or "",
        "service_name": svc_cn(inc.get("root_service") or inc.get("alert_service")),
        "alert_service": svc_cn(inc.get("alert_service")),
        "root_service": svc_cn(inc.get("root_service")),
        "environment": inc.get("environment") or "sandbox",
        "environment_label": env_label(inc.get("environment")),
        "kind": inc.get("kind") or "fault",
        "status": inc.get("status") or "",
        "lifecycle": lc,
        "lifecycle_label": lifecycle_label(lc),
        "created_at": inc.get("created_at") or "",
        "updated_at": inc.get("updated_at") or "",
        "resolved_at": inc.get("resolved_at") or "",
        "closed_at": inc.get("closed_at") or "",
        "owner": inc.get("owner") or "",
        "proposed_action": inc.get("proposed_action") or "none",
        "proposed_action_label": tool_cn(inc.get("proposed_action") or "none"),
        "diagnosis": inc.get("diagnosis") or "",
        "scenario_id": inc.get("scenario_id") or "",
    }


# ---------------- 审计中文摘要 ----------------

AUDIT_CATEGORY_LABELS = {
    "service": "服务配置",
    "monitor": "监测检测",
    "incident": "故障事件",
    "diagnosis": "Agent 排查",
    "approval": "审批与执行",
    "security": "安全拦截",
    "drill": "故障演练",
    "settings": "系统配置",
    "notification": "通知",
}

_EVENT_CATEGORY = {
    "service_added": "service", "service_updated": "service", "service_paused": "service", "service_resumed": "service", "service_deleted": "service",
    "check_anomaly_confirmed": "monitor",
    "real_incident_created": "incident", "incident_recovering": "incident", "incident_recovery_failed": "incident",
    "incident_recovered": "incident", "incident_acknowledged": "incident", "incident_note_added": "incident", "incident_closed": "incident",
    "diagnosis_started": "diagnosis", "diagnosis_completed": "diagnosis", "real_diagnosis_failed": "diagnosis",
    "real_incident_diagnosed": "diagnosis", "incident_closed_readonly": "diagnosis", "approval_resume_failed": "diagnosis",
    "approval_requested": "approval", "approval_rejected": "approval", "approval_expired": "approval",
    "approval_abandoned": "approval", "version_conflict_blocked": "approval", "write_action_executed": "approval",
    "write_action_failed": "approval", "write_args_rejected": "approval", "idempotent_replay": "approval",
    "terminal_decision_replay": "approval", "approval_invalidated_on_reset": "drill",
    "rbac_write_tool_hidden": "security", "rbac_approval_blocked": "security", "readonly_env_write_blocked": "security",
    "fault_injected": "drill", "sandbox_reset": "drill", "external_config_bumped": "drill",
    "mcp_configured": "settings", "settings_changed": "settings",
    "notification_sent": "notification", "notification_failed": "notification",
}

_SENSITIVE_KEY = re.compile(r"(token|secret|password|passwd|webhook|api[_-]?key|authorization|cookie|credential)", re.I)


def mask_value(value: Any, key: str = "") -> Any:
    """递归脱敏并对超长字符串截断，避免审计展开时泄露凭据或撑爆界面。"""
    if _SENSITIVE_KEY.search(key or ""):
        return "（已脱敏）" if value not in (None, "", False) else value
    if isinstance(value, dict):
        return {str(k): mask_value(v, str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [mask_value(v, key) for v in value[:50]]
    if isinstance(value, str):
        if re.match(r"^https?://[^/\s]+", value) and _SENSITIVE_KEY.search(key or ""):
            return "（已脱敏）"
        return value[:300] + ("…" if len(value) > 300 else "")
    return value


def _s(value: Any) -> str:
    return str(value or "")


SETTING_KEY_LABELS = {
    "home_view": "默认首页", "time_display": "时间显示", "retention_days": "数据保留天数",
    "interval_seconds": "默认检测间隔", "timeout_ms": "默认超时时间", "failure_threshold": "连续失败阈值",
    "recovery_threshold": "连续恢复阈值", "latency_threshold_ms": "响应时间告警阈值",
    "mode": "诊断模式", "base_url": "服务地址", "model": "模型名称", "ttl_seconds": "审批有效期",
    "feishu_enabled": "飞书通知开关",
}
MCP_MODE_LABELS = {"off": "关闭", "demo": "内置演示模式", "http": "HTTP 模式", "stdio": "本地 stdio 模式"}
DRILL_SCENARIO_LABELS = {
    "bad_release_slow_sql": "订单发版出错", "traffic_spike_no_limit": "大促流量暴涨",
    "payment_timeout_bad_config": "支付配置改错", "search_memory_leak": "检索内存泄漏",
    "multi_service_cascade": "下游连环报错", "db_pool_exhausted": "数据库连接耗尽",
    "readonly_false_alarm": "短暂抖动已自愈", "stale_version_conflict": "审批期间配置被改",
}


def audit_summary(row: Dict[str, Any]) -> str:
    event = str(row.get("event") or "")
    d = row.get("detail") or {}
    if event == "service_added":
        return f"添加监测服务「{_s(d.get('name'))}」（{_s(d.get('url'))}）"
    if event == "service_updated":
        changed = d.get("changed_fields") or []
        return f"修改监测服务「{_s(d.get('name'))}」" + (f"，变更项：{'、'.join(changed)}" if changed else "，配置未发生变化")
    if event == "service_paused":
        return f"暂停监测「{_s(d.get('name'))}」"
    if event == "service_resumed":
        return f"恢复监测「{_s(d.get('name'))}」"
    if event == "service_deleted":
        return f"删除监测服务「{_s(d.get('name'))}」"
    if event == "check_anomaly_confirmed":
        name = _s(d.get("service_name"))
        if d.get("kind") == "slow":
            return f"「{name}」连续 {d.get('consecutive_slow') or 0} 次检测响应缓慢，确认异常"
        return f"「{name}」连续 {d.get('consecutive_failures') or 0} 次检测失败（{d.get('failure_kind') or '未知原因'}），确认异常"
    if event == "real_incident_created":
        return f"自动创建故障事件：{_s(d.get('title'))}"
    if event == "diagnosis_started":
        return f"已启动只读诊断：{_s(d.get('service_name'))}"
    if event == "diagnosis_completed":
        return "多 Agent 只读诊断完成，已生成处置建议"
    if event == "real_diagnosis_failed":
        return "只读诊断执行失败，需要人工排查"
    if event == "real_incident_diagnosed":
        return f"真实监测只读诊断完成：{svc_cn(d.get('root_service'))} 仅输出处置建议"
    if event == "incident_recovering":
        return f"「{_s(d.get('service_name'))}」检测已首次成功，进入恢复确认观察"
    if event == "incident_recovery_failed":
        return f"「{_s(d.get('service_name'))}」恢复确认期内再次失败，回到待人工处理"
    if event == "incident_recovered":
        return f"「{_s(d.get('service_name'))}」恢复确认完成：{_s(d.get('rule')) or '检测恢复正常'}"
    if event == "incident_acknowledged":
        return f"确认处理故障事件（负责人：{_s(d.get('owner'))}）"
    if event == "incident_note_added":
        return f"补充事件说明：{_s(d.get('note'))[:60]}"
    if event == "incident_closed":
        return f"归档故障事件{('：' + _s(d.get('note'))[:60]) if d.get('note') else ''}"
    if event == "approval_requested":
        return f"提交高危变更审批：{tool_cn(d.get('tool_name'))} · {svc_cn(d.get('service'))}"
    if event == "approval_rejected":
        return f"拒绝变更审批：{tool_cn(d.get('tool_name'))}" + (f"（{_s(d.get('note'))[:60]}）" if d.get("note") else "")
    if event == "approval_expired":
        return f"审批单超过有效期自动作废：{tool_cn(d.get('tool_name'))} · {svc_cn(d.get('service'))}"
    if event == "approval_invalidated_on_reset":
        return f"演练环境已重置，旧审批单失效：{tool_cn(d.get('tool_name'))} · {svc_cn(d.get('service'))}"
    if event == "approval_abandoned":
        return "检查点不可恢复，审批单已自动作废"
    if event == "version_conflict_blocked":
        return f"拦截过期审批：{svc_cn(d.get('service'))} 配置版本已漂移（审批绑定 v{_s(d.get('expected_version'))}，当前 v{_s(d.get('live_version'))}）"
    if event == "write_action_executed":
        return f"受控变更执行成功：{tool_cn(d.get('tool_name'))} · {svc_cn(d.get('service'))}"
    if event == "write_action_failed":
        return f"受控变更执行失败：{tool_cn(d.get('tool_name'))} · {svc_cn(d.get('service'))}"
    if event == "write_args_rejected":
        return f"拦截审批参数修改：{_s(d.get('reason'))[:80]}"
    if event == "rbac_write_tool_hidden":
        return f"权限隔离：当前角色只读，已隐藏写工具「{tool_cn(d.get('blocked_action'))}」"
    if event == "rbac_approval_blocked":
        return f"权限拦截：角色无权批准或执行「{tool_cn(d.get('tool_name'))}」"
    if event == "readonly_env_write_blocked":
        return "真实监测环境禁止写操作，已拦截"
    if event == "idempotent_replay":
        return "重复提交命中幂等键，返回首次执行回执（未二次变更）"
    if event == "terminal_decision_replay":
        return "对已终结审批单的重复操作已回放原结论"
    if event == "approval_resume_failed":
        return "图恢复执行异常，审批单已回退待处理"
    if event == "incident_closed_readonly":
        return f"只读诊断结案：{svc_cn(d.get('root_service'))}"
    if event == "fault_injected":
        sid = _s(d.get("scenario_id"))
        return f"注入故障剧本：{DRILL_SCENARIO_LABELS.get(sid, sid)}"
    if event == "sandbox_reset":
        return "重置故障演练环境"
    if event == "external_config_bumped":
        return f"模拟外部配置漂移：{svc_cn(d.get('service'))} 配置版本 +1"
    if event == "mcp_configured":
        mode = _s(d.get("mode"))
        return f"配置言据知识库连接：{MCP_MODE_LABELS.get(mode, mode)}（{'连接成功' if d.get('ok') else '连接失败'}）"
    if event == "settings_changed":
        changed = [SETTING_KEY_LABELS.get(k, k) for k in (d.get("changed") or [])]
        return f"修改系统设置：{_s(d.get('section_label')) or _s(d.get('section'))}" + (f"（修改项：{'、'.join(changed)}）" if changed else "")
    if event == "notification_sent":
        return f"发送通知成功：{_s(d.get('title'))}"
    if event == "notification_failed":
        return f"发送通知失败：{_s(d.get('title'))}"
    return event


def present_audit(row: Dict[str, Any]) -> Dict[str, Any]:
    event = str(row.get("event") or "")
    cat = _EVENT_CATEGORY.get(event, "settings")
    env = row.get("environment") or "sandbox"
    actor = row.get("actor") or ""
    role = row.get("role") or ""
    raw = mask_value(row.get("detail") or {})
    out = {
        "id": row.get("id"),
        "created_at": row.get("created_at") or "",
        "actor": actor,
        "actor_label": actor_label(actor, role),
        "role": role,
        "role_label": ROLE_LABELS.get(role, role),
        "event": event,
        "category": cat,
        "category_label": AUDIT_CATEGORY_LABELS.get(cat, "其他"),
        "environment": env,
        "environment_label": env_label(env),
        "incident_id": row.get("incident_id") or "",
        "approval_id": row.get("approval_id") or "",
        "summary": audit_summary({**row, "detail": raw}),
        "raw_detail": raw,
    }
    out["summary"] = audit_summary({**row, "detail": row.get("detail") or {}})
    return out


# ---------------- 事件详情的界面友好视图 ----------------

NODE_LABELS = {
    "commander_triage": "指挥官分诊",
    "observability_agent": "观测专家取证",
    "change_runbook_agent": "变更与规范专家取证",
    "topology_agent": "拓扑专家取证",
    "blackboard_merge": "共享证据黑板汇聚",
    "proposer_agent": "蓝方止血提案",
    "red_team_agent": "红队安全审查",
    "approval_gate": "人工审批挂起",
    "execute_action": "受控执行与复检",
    "finish_readonly": "只读结案",
    "monitor": "监测确认异常",
}

VERDICT_LABELS = {
    "pass": "审查通过",
    "revise": "驳回修正",
    "blocked_rbac": "权限拦截",
    "readonly_pass": "只读放行",
    "blocked_readonly_env": "真实环境拦截",
    "": "待审查",
}

RISK_LABELS = {"high": "高", "medium": "中", "low": "低"}


def humanize_text(text: Any) -> str:
    """把旧式 Markdown 反引号、英文服务名 / 工具名 / 状态码替换为自然中文；具体英文标识可保留为次级信息。"""
    s = str(text or "").replace("`", "")
    for en in sorted(SANDBOX_SERVICE_CN, key=len, reverse=True):
        s = s.replace(en, SANDBOX_SERVICE_CN[en])
    for en in sorted(TOOL_LABELS, key=len, reverse=True):
        if en != "none":
            s = s.replace(en, TOOL_LABELS[en])
    for code in sorted([k for k in VERDICT_LABELS if k], key=len, reverse=True):
        s = s.replace(code, VERDICT_LABELS[code])
    s = s.replace("ETag", "配置版本").replace("Runbook", "应急规范")
    s = s.replace("builtin-runbook", "内置规范").replace("yanju-mcp", "言据知识库").replace("yanju-mock", "言据模拟服务")
    s = s.replace("HITL 审批", "人工审批").replace("HITL", "人工审批").replace("RBAC 权限红线", "角色权限红线").replace("RBAC 可见工具", "角色可见工具").replace("RBAC", "角色权限")
    for raw, cn in (("healthy", "正常"), ("degraded", "降级"), ("critical", "严重异常")):
        s = re.sub(rf"状态恢复为\s*{raw}", f"状态恢复为「{cn}」", s)
        s = re.sub(rf"复检状态\s*{raw}", f"复检状态「{cn}」", s)
    s = re.sub(r"（参数：\{[^}]*\}）", "", s)
    s = re.sub(r"\{'[^}]*\}", "（参数已折叠）", s)
    s = s.replace("（风险=high）", "（风险：高）").replace("（风险=medium）", "（风险：中）").replace("（风险=low）", "（风险：低）")
    s = s.replace("风险等级=high", "风险等级：高").replace("风险等级=medium", "风险等级：中").replace("风险等级=low", "风险等级：低")
    s = re.sub(r"\s{2,}", " ", s).replace(" 。", "。").replace(" ，", "，").strip()
    return s


def present_timeline(inc: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for step in inc.get("timeline") or []:
        node = str(step.get("node") or "")
        out.append({
            "node": node,
            "node_label": NODE_LABELS.get(node, node),
            "summary": humanize_text(step.get("summary") or ""),
            "ms": step.get("ms") or 0,
            "at": step.get("at") or "",
        })
    return out


def war_room_view(inc: Dict[str, Any]) -> List[Dict[str, Any]]:
    evidence = inc.get("evidence") or {}
    wr = evidence.get("war_room") or {}
    roster = wr.get("roster") or {}
    out: List[Dict[str, Any]] = []
    for msg in wr.get("messages") or []:
        aid = str(msg.get("agent_id") or "")
        meta = roster.get(aid) or {}
        verdict = str(msg.get("verdict") or "")
        tools = [tool_cn(t) if t in TOOL_LABELS else ("真实健康检查记录" if t == "health_checks" else ("已配置依赖关系" if t == "dependencies_config" else t)) for t in (msg.get("tools_used") or [])]
        out.append({
            "agent_id": aid,
            "agent_name": meta.get("name") or msg.get("agent_name") or aid,
            "team": meta.get("team") or msg.get("team") or "",
            "phase": msg.get("phase") or "",
            "content": humanize_text(msg.get("content") or ""),
            "tools": tools,
            "ms": msg.get("ms") or 0,
            "verdict": verdict,
            "verdict_label": VERDICT_LABELS.get(verdict, verdict),
        })
    return out


def present_incident_detail(store: Any, inc: Dict[str, Any], apr: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    brief = present_incident_brief(inc)
    evidence = dict(inc.get("evidence") or {})
    wr = evidence.get("war_room") or {}
    if apr is None:
        apr = store.get_approval_by_incident(inc["id"]) if store else None
    out = dict(brief)
    out.update({
        "thread_id": inc.get("thread_id") or "",
        "alert_service": inc.get("alert_service") or "",
        "alert_service_label": svc_cn(inc.get("alert_service")),
        "root_service_key": inc.get("root_service") or "",
        "alert_service_key": inc.get("alert_service") or "",
        "service_raw": inc.get("root_service") or inc.get("alert_service") or "",
        "diagnosis_label": humanize_text(inc.get("diagnosis") or ""),
        "proposed_args": inc.get("proposed_args") or {},
        "result": inc.get("result") or {},
        "evidence": evidence,
        "notes": inc.get("notes") or [],
        "timeline": present_timeline(inc),
        "ack_at": inc.get("ack_at") or "",
        "war_room_view": war_room_view(inc),
        "visible_tools_labels": [tool_cn(t) if t in TOOL_LABELS else t for t in (evidence.get("visible_tools") or [])],
        "war_room_meta": {
            "dispatched_agents": wr.get("dispatched_agents") or [],
            "debate_rounds": int(wr.get("debate_rounds") or 0),
            "red_team_verdict": wr.get("red_team_verdict") or "",
            "red_team_verdict_label": VERDICT_LABELS.get(wr.get("red_team_verdict") or "", ""),
            "readonly_environment": bool(wr.get("readonly_environment") or (inc.get("environment") == "real")),
        },
        "approval": present_approval(store, apr, incident=inc) if apr else None,
    })
    return out
